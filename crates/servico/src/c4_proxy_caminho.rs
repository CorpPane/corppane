//! , etapa 3: proxy reverso do app na hospedagem por caminho (`https://<host>/<app>/…`).
//!
//! Chamado por `c4_caminho::atender` depois da normalização do caminho, para um nome que é app
//! hospedado (`apps_hospedados`). O app recebe o caminho **com** o prefixo (`RATOEIRA_BASE=/<app>`;
//! nada é tirado) no laço local (`127.0.0.1:<porta_local>`).
//!
//! Ordem (tudo falha fechado; o erro sai com a moldura fechada de quem chama):
//! 1. app `no_ar` (senão `404`); transporte que não é `tcp_loopback` →
//!    `501 hospedagem.caminho_transporte_pendente`; `Upgrade` (etapa 4) → `verificar_upgrade_websocket`
//!    (app com `websocket`, `Origin` igual ao host único) e handshake RFC 6455, nunca rota pública;
//! 2. trava de mutação `C4-05.1` (`verificar_mutacao_proxy`) com o caminho relativo ao app e a
//!    origem do host único;
//! 3. rota de `rotas_publicas` casada (caminho relativo ao app, método declarado) → sem sessão,
//!    sem identidade e sem cookie nenhum; senão sessão `__Secure-app_<app>` (`Path=/<app>/`) do
//!    host, presa ao app, e acesso atual da pessoa (`C4-12`). Sem sessão: `GET`/`HEAD` → `303`
//!    para o lançador do portal; o resto → `401`;
//! 4. entrada: sem `x-nucleo-*`, `x-ratoeira-*`, `DPoP`, `Authorization` (só o não-`Bearer` em webhook),
//!    `Forwarded`/`X-Forwarded-*`/`X-Real-IP` do cliente e salto a salto; `Cookie` só com os nomes
//!    de `cookies_proprios`, nunca `__Host-*` (no host único é de todos os apps) nem sessão do
//!    núcleo; `x-ratoeira-identidade` no formato do `APPS.md` da Ratoeira, assinada com o segredo
//!    do app (TTL 60 s; etapa 4: o `x-nucleo-identidade` não vai, ver `CABECALHO_IDENTIDADE_RATOEIRA`),
//!    `x-nucleo-ip-cliente` e `X-Forwarded-{Host,Proto,Prefix}`;
//! 5. saída: sem salto a salto; `Set-Cookie` sem `Domain`, sem `__Host-*` e sem nome do núcleo,
//!    com `Path` sempre dentro de `/<app>/`; cabeçalhos `RespostaNormal` da tabela `C4-06.4` (a CSP
//!    do núcleo soma à do app, não a troca); `Cache-Control` do app só se já é privado.
//!
//! 6. WebSocket: depois do `101` do app, túnel com os dois lados; reconfere sessão, app no ar e
//!    acesso a cada 30 s e fecha em 12 h.
//!
//! `/_ratoeira/*` (ponte do `window.ratoeira`) fica em `c4_ponte_ratoeira`.
//!
//! Faltam (respondem `501`): transporte `uds` e app manual (`apps_manuais`).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::request::Parts;
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version, header,
};
use axum::response::{IntoResponse, Response};
use http_body_util::Limited;
use hyper_util::rt::TokioIo;
use nucleo_subir::c4::ciclo_vida_e_ponte::escopo_cofre_app;
use nucleo_subir::c4::dominios_e_proxy::{
    ClasseRotaCsp, ContextoMutacaoProxy, RotaPublicaProxy, TipoHostIsolado, TipoRotaPublicaProxy,
    caminho_casa_prefixo, gerar_cabecalhos_seguros, nome_cookie_sessao_caminho,
    verificar_mutacao_proxy, verificar_upgrade_websocket,
};
use nucleo_subir::c4::manifesto_e_acesso::{
    CABECALHO_IP_CLIENTE, ModoEntradaProxyApp, RotaPublicaApp, filtrar_cabecalhos_entrada_app,
};
use zeroize::Zeroizing;

use crate::Srv;
use crate::api::ErroApi;
use crate::c4_ponte::AlvoCaminho;
use crate::i2_comum::erro_c4;
use crate::util;

/// Teto do corpo que vai ao app (o mesmo do envio de arquivo do portal).
const LIMITE_CORPO_APP: usize = 64 * 1024 * 1024;
/// Prazo para abrir a conexão com o app no laço local.
const PRAZO_CONEXAO: Duration = Duration::from_secs(5);
/// Prazo até o app devolver os cabeçalhos da resposta.
const PRAZO_RESPOSTA: Duration = Duration::from_secs(60);

/// Cabeçalhos salto a salto (RFC 9110 §7.6.1) e os que o cliente não pode ditar ao app.
const SALTO_A_SALTO: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
const ENCAMINHAMENTO_DO_CLIENTE: &[&str] = &[
    "host",
    "forwarded",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-host",
];

fn nao_encontrado() -> ErroApi {
    ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false)
}

fn sem_sessao() -> ErroApi {
    ErroApi::novo(
        401,
        "acesso.nao_autenticado",
        "Sessão do app inválida, expirada ou revogada.",
        false,
    )
}

fn pendente(codigo: &str, msg: &str) -> ErroApi {
    ErroApi::novo(501, codigo, msg, false)
}

fn upstream_indisponivel() -> ErroApi {
    ErroApi::novo(
        502,
        "app.upstream_indisponivel",
        "O app não respondeu.",
        true,
    )
}

/// Cookie que nunca cruza o proxy por caminho, nos dois sentidos: os de sessão do núcleo
/// (`__Host-*`, `__Secure-{app,pub,previa}_*`, `__Secure-motor_midia`) e todo `__Host-*`, que exige
/// `Path=/` e, no host único, seria de todos os apps.
pub(crate) fn cookie_proibido_no_caminho(nome: &str) -> bool {
    let l = nome.trim().to_ascii_lowercase();
    l.starts_with("__host-")
        || l.starts_with("__secure-app_")
        || l.starts_with("__secure-pub_")
        || l.starts_with("__secure-previa_")
        || l == "__secure-motor_midia"
}

/// `Cookie` que vai ao app: só os nomes de `cookies_proprios`, nunca os proibidos.
pub(crate) fn cookies_para_o_app(cab: &HeaderMap, proprios: &[String]) -> Option<String> {
    let mut mantidos: Vec<&str> = Vec::new();
    for v in cab.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for par in s.split(';') {
            let par = par.trim();
            let Some((nome, _)) = par.split_once('=') else {
                continue;
            };
            let nome = nome.trim();
            if !nome.is_empty()
                && !cookie_proibido_no_caminho(nome)
                && proprios.iter().any(|c| c == nome)
            {
                mantidos.push(par);
            }
        }
    }
    (!mantidos.is_empty()).then(|| mantidos.join("; "))
}

/// `Set-Cookie` do app confinado ao prefixo dele: `None` (descartado) com `Domain`, nome
/// proibido ou controle; `Path` fora de `/<app>/` (ou ausente) vira `Path=/<app>/`.
pub(crate) fn set_cookie_confinado(valor: &str, app: &str) -> Option<String> {
    if valor.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut partes = valor.split(';');
    let primeira = partes.next()?.trim();
    let (nome, _) = primeira.split_once('=')?;
    if nome.trim().is_empty() || cookie_proibido_no_caminho(nome) {
        return None;
    }
    let prefixo = format!("/{app}/");
    let mut saida = vec![primeira.to_owned()];
    let mut tem_path = false;
    for attr in partes {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let chave = attr.split('=').next().unwrap_or("").trim();
        if chave.eq_ignore_ascii_case("domain") {
            return None;
        }
        if chave.eq_ignore_ascii_case("path") {
            let p = attr.split_once('=').map(|(_, v)| v.trim()).unwrap_or("");
            let dentro = p == format!("/{app}") || p.starts_with(&prefixo);
            if dentro && !p.contains("..") {
                saida.push(format!("Path={p}"));
            } else {
                saida.push(format!("Path={prefixo}"));
            }
            tem_path = true;
            continue;
        }
        saida.push(attr.to_owned());
    }
    if !tem_path {
        saida.push(format!("Path={prefixo}"));
    }
    Some(saida.join("; "))
}

/// `Cache-Control` do app só passa se já impede cache compartilhado; senão `private, no-cache`.
fn cache_control_seguro(cab: &HeaderMap, em_rota_publica: bool) -> String {
    let v = cab
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let l = v.to_ascii_lowercase();
    let privado = l
        .split(',')
        .map(str::trim)
        .any(|t| t == "no-store" || t == "private" || t == "no-cache");
    if privado || (em_rota_publica && !v.is_empty()) {
        v.to_owned()
    } else {
        "private, no-cache".to_owned()
    }
}

/// Tira os salto a salto e os nomeados em `Connection`.
fn tirar_salto_a_salto(h: &mut HeaderMap) {
    let nomeados: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    for n in SALTO_A_SALTO
        .iter()
        .copied()
        .chain(nomeados.iter().map(String::as_str))
    {
        h.remove(n);
    }
}

struct Sessao {
    pessoa: String,
    /// O valor do cookie, para o túnel WebSocket reconferir a sessão enquanto dura.
    sid: Zeroizing<String>,
    /// Hash da sessão web do portal que abriu esta (`origem_tipo = web`): a revogação do C3 a
    /// derruba por `EstadoWeb::derrubar`, e o túnel WebSocket cai junto, na hora.
    origem_web: Option<String>,
}

/// Sessão `__Secure-app_<app>` do host único, presa ao app.
async fn sessao_do_app(
    srv: &Srv,
    nucleo: &crate::nucleo::NucleoDominio,
    cab: &HeaderMap,
    host: &str,
    app: &str,
) -> Result<Sessao, ErroApi> {
    let sid = crate::c4_ponte::cookie(cab, &nome_cookie_sessao_caminho(false, app))
        .ok_or_else(sem_sessao)?;
    let epoca = crate::c4_ponte::epoca_global(srv)?;
    let s = nucleo
        .c4
        .validar_sessao_isolada(&sid, host, epoca, util::agora_unix())
        .await
        .map_err(|e| {
            if e.status >= 500 {
                erro_c4(e)
            } else {
                sem_sessao()
            }
        })?;
    let Some(pessoa) = s.pessoa else {
        return Err(sem_sessao());
    };
    if s.tipo_alvo != "app" || s.alvo_slug != app {
        return Err(sem_sessao());
    }
    let origem_web = (s.origem_tipo == "web").then_some(s.sessao_origem_ref);
    Ok(Sessao {
        pessoa,
        sid: Zeroizing::new(sid),
        origem_web,
    })
}

/// TTL do `x-ratoeira-identidade` (o mesmo do `APPS.md`).
const TTL_IDENTIDADE_RATOEIRA_S: i64 = 60;

/// Quem vai no `x-ratoeira-identidade`.
pub(crate) struct DadosIdentidadeRatoeira<'a> {
    pub email: &'a str,
    pub nome: &'a str,
    /// Nome do app, sem barra.
    pub app: &'a str,
    pub papel_app: &'a str,
    /// Conta Linux da pessoa no host (`usuario` da Ratoeira), quando tem ambiente próprio.
    pub usuario: Option<&'a str>,
    /// `uid` dessa conta no host (`/etc/passwd`), só se `usuario` veio.
    pub uid: Option<u32>,
}

/// `x-ratoeira-identidade` no formato do `APPS.md`: `{email, nome, app: "/<app>", papel, exp}`
/// e, com conta Linux, `usuario` e `uid`. Público no crate para o teste conferir com o
/// algoritmo que os apps usam.
pub(crate) fn assinar_identidade_ratoeira(
    d: &DadosIdentidadeRatoeira<'_>,
    agora: i64,
    segredo: &[u8],
) -> Result<String, ErroApi> {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let mut corpo = serde_json::json!({
        "email": d.email,
        "nome": d.nome,
        "app": format!("/{}", d.app),
        "papel": d.papel_app,
        "exp": agora.saturating_add(TTL_IDENTIDADE_RATOEIRA_S),
    });
    if let Some(u) = d.usuario {
        corpo["usuario"] = serde_json::Value::String(u.to_owned());
        if let Some(uid) = d.uid {
            corpo["uid"] = serde_json::Value::from(uid);
        }
    }
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload = b64.encode(corpo.to_string().as_bytes());
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(segredo)
        .map_err(|_| ErroApi::interno("proxy caminho: chave HMAC"))?;
    m.update(payload.as_bytes());
    let assinatura = b64.encode(m.finalize().into_bytes());
    Ok(format!("{payload}.{assinatura}"))
}

/// `x-ratoeira-identidade` da pessoa no app, assinada com o segredo do app aberto no cofre.
async fn identidade_ratoeira(
    nucleo: &crate::nucleo::NucleoDominio,
    app: &str,
    s: &Sessao,
) -> Result<String, ErroApi> {
    let papel_app = nucleo
        .c4
        .resolver_acesso_app_efetivo(app, &s.pessoa)
        .await
        .map_err(|e| match e.status {
            401 => sem_sessao(),
            404 => nao_encontrado(),
            _ => erro_c4(e),
        })?;
    let conta = nucleo
        .c4
        .conta_para_identidade(&s.pessoa)
        .await
        .map_err(erro_c4)?
        .ok_or_else(sem_sessao)?;
    let segredo_indisponivel = || {
        ErroApi::novo(
            503,
            "app.segredo_indisponivel",
            "Segredo de identidade do app indisponível.",
            true,
        )
    };
    let (cifrado, _) = nucleo
        .c4
        .obter_segredo_hmac_app(app)
        .await
        .map_err(erro_c4)?
        .ok_or_else(segredo_indisponivel)?;
    let cifrado = Zeroizing::new(cifrado);
    let escopo = escopo_cofre_app(app).map_err(erro_c4)?;
    let segredo = Zeroizing::new(
        nucleo
            .cofre
            .abrir_no_escopo(&escopo, &cifrado)
            .ok_or_else(segredo_indisponivel)?,
    );
    let agora = util::agora_unix();
    let usuario = conta.usuario_so.as_deref().filter(|u| usuario_so_valido(u));
    let uid = match usuario {
        Some(u) => uid_no_host(u).await.filter(|uid| {
            conta
                .uid_so
                .is_none_or(|gravado| gravado == i64::from(*uid))
        }),
        None => None,
    };
    assinar_identidade_ratoeira(
        &DadosIdentidadeRatoeira {
            email: &conta.email,
            nome: &conta.nome,
            app,
            papel_app: &papel_app,
            usuario,
            uid,
        },
        agora,
        segredo.as_bytes(),
    )
}

/// Nome de conta Linux que pode ir ao app: `[a-z_][a-z0-9_-]{0,31}`, nunca `root`.
fn usuario_so_valido(u: &str) -> bool {
    let mut b = u.bytes();
    u.len() <= 32
        && u != "root"
        && b.next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// `uid` de `usuario` numa cópia de `/etc/passwd` (`nome:senha:uid:…`). Só conta de pessoa
/// (`uid` ≥ 1000, fora o `nobody` 65534); a primeira linha com o nome vale, como no `getpwnam`.
pub(crate) fn uid_em_passwd(passwd: &str, usuario: &str) -> Option<u32> {
    let linha = passwd
        .lines()
        .find(|l| l.split(':').next() == Some(usuario))?;
    let uid: u32 = linha.split(':').nth(2)?.parse().ok()?;
    (1000..65534).contains(&uid).then_some(uid)
}

/// `uid` da conta Linux no host, pelo `/etc/passwd` (contas de diretório, LDAP/NSS, não entram:
/// sem a linha, o `uid` não vai).
async fn uid_no_host(usuario: &str) -> Option<u32> {
    let passwd = tokio::fs::read_to_string("/etc/passwd").await.ok()?;
    uid_em_passwd(&passwd, usuario)
}

/// Só o `x-ratoeira-identidade` vai ao app no modo caminho (medido nos apps da Ratoeira):
/// há apps que, ao ver o `x-nucleo-identidade`, validam só com o segredo do núcleo e dão 401 ao
/// processo que tem só o `ratoeira-segredo`; nenhum app aceita o do núcleo
/// sem `NUCLEO_*` no ambiente, e quem põe esse ambiente é o runtime de apps, que ainda não existe.
/// Quando existir, ele escolhe o contrato e este ponto passa a mandar o `x-nucleo-identidade`.
/// Cabeçalho de identidade do contrato de apps da Ratoeira (`APPS.md`).
pub(crate) const CABECALHO_IDENTIDADE_RATOEIRA: &str = "x-ratoeira-identidade";

/// A cada quanto o túnel WebSocket reconfere sessão, app no ar e acesso da pessoa.
const REVALIDAR_WS: Duration = Duration::from_secs(30);
/// Vida máxima de um túnel WebSocket (o cliente reconecta e passa pelas travas de novo).
const TETO_WS: Duration = Duration::from_secs(12 * 3600);

fn handshake_invalido(msg: &str) -> ErroApi {
    ErroApi::novo(400, "app.ws_handshake_invalido", msg, false)
}

/// Handshake RFC 6455 (`C4-14.1`): `GET`, `Upgrade: websocket`, `Connection` com `upgrade`,
/// `Sec-WebSocket-Version: 13` e `Sec-WebSocket-Key` de 16 bytes em base64.
fn conferir_handshake_ws(partes: &Parts) -> Result<(), ErroApi> {
    use base64::Engine as _;
    if partes.method != Method::GET {
        return Err(handshake_invalido("WebSocket só por GET."));
    }
    let h = &partes.headers;
    let upgrade_ok = texto(h, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conexao_ok = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    let versao_ok = texto(h, "sec-websocket-version").is_some_and(|v| v == "13");
    let chave_ok = texto(h, "sec-websocket-key").is_some_and(|k| {
        k.len() == 24
            && base64::engine::general_purpose::STANDARD
                .decode(k.as_bytes())
                .is_ok_and(|b| b.len() == 16)
    });
    if upgrade_ok && conexao_ok && versao_ok && chave_ok {
        Ok(())
    } else {
        Err(handshake_invalido(
            "Cabeçalhos do WebSocket ausentes ou inválidos (Upgrade/Connection/Key/Version=13).",
        ))
    }
}

/// Sessão ainda válida, app ainda no ar e pessoa ainda com acesso (o túnel cai se não).
async fn tunel_ainda_vale(
    banco: &crate::banco::Banco,
    nucleo: &crate::nucleo::NucleoDominio,
    host: &str,
    app: &str,
    s: &Sessao,
) -> bool {
    let Ok(epoca) = banco.epoca_seguranca_global() else {
        return false;
    };
    let Ok(l) = nucleo
        .c4
        .validar_sessao_isolada(&s.sid, host, epoca.max(1), util::agora_unix())
        .await
    else {
        return false;
    };
    if l.tipo_alvo != "app" || l.alvo_slug != app || l.pessoa.as_deref() != Some(s.pessoa.as_str())
    {
        return false;
    }
    let no_ar = matches!(nucleo.c4.obter_app(app).await, Ok(Some(a)) if a.estado == "no_ar");
    no_ar
        && nucleo
            .c4
            .resolver_acesso_app_efetivo(app, &s.pessoa)
            .await
            .is_ok()
}

/// Teto de um quadro e de uma mensagem WebSocket em cada sentido do túnel: maior que
/// isso, o lado que mandou leva erro de protocolo e o túnel cai.
pub(crate) const TETO_QUADRO_WS: usize = 1024 * 1024;

/// Devolve o `101` ao cliente e liga os dois lados quando as duas conexões trocarem de
/// protocolo. Cada lado é lido como WebSocket (quadro e mensagem até [`TETO_QUADRO_WS`]; sem
/// extensão negociada: o `Sec-WebSocket-Extensions` não vai ao app nem volta) e as mensagens
/// passam uma a uma. O túnel cai quando um lado fecha, quando a sessão web de origem é derrubada
/// (o aviso da revogação do C3, na hora), quando a sessão, o app ou o acesso deixam de valer
/// (conferidos a cada [`REVALIDAR_WS`]) ou passado [`TETO_WS`].
#[allow(clippy::too_many_arguments)]
fn tunel_ws(
    banco: crate::banco::Banco,
    nucleo: Arc<crate::nucleo::NucleoDominio>,
    host: String,
    app: String,
    s: Sessao,
    derrubada: Option<tokio::sync::watch::Receiver<bool>>,
    cliente: hyper::upgrade::OnUpgrade,
    resposta: hyper::Response<hyper::body::Incoming>,
) -> Response {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    for n in [
        "upgrade",
        "connection",
        "sec-websocket-accept",
        "sec-websocket-protocol",
    ] {
        for v in resposta.headers().get_all(n) {
            r.headers_mut()
                .append(HeaderName::from_static(n), v.clone());
        }
    }
    let upstream = hyper::upgrade::on(resposta);
    tokio::spawn(async move {
        let (Ok(c), Ok(u)) = tokio::join!(cliente, upstream) else {
            return;
        };
        let cfg = || {
            WebSocketConfig::default()
                .max_message_size(Some(TETO_QUADRO_WS))
                .max_frame_size(Some(TETO_QUADRO_WS))
        };
        let c = WebSocketStream::from_raw_socket(TokioIo::new(c), Role::Server, Some(cfg())).await;
        let u = WebSocketStream::from_raw_socket(TokioIo::new(u), Role::Client, Some(cfg())).await;
        let (mut c_tx, mut c_rx) = c.split();
        let (mut u_tx, mut u_rx) = u.split();
        {
            let ida = async {
                while let Some(Ok(m)) = c_rx.next().await {
                    if u_tx.send(m).await.is_err() {
                        break;
                    }
                }
            };
            let volta = async {
                while let Some(Ok(m)) = u_rx.next().await {
                    if c_tx.send(m).await.is_err() {
                        break;
                    }
                }
            };
            let vigia = async {
                loop {
                    tokio::time::sleep(REVALIDAR_WS).await;
                    if !tunel_ainda_vale(&banco, &nucleo, &host, &app, &s).await {
                        return;
                    }
                }
            };
            let derrubar = async {
                match derrubada {
                    // `changed` erra quando o remetente some (a sessão foi derrubada e tirada do
                    // mapa): também é derrubada.
                    Some(mut rx) => {
                        while !*rx.borrow_and_update() {
                            if rx.changed().await.is_err() {
                                return;
                            }
                        }
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = ida => {}
                _ = volta => {}
                _ = vigia => {}
                _ = derrubar => {}
                _ = tokio::time::sleep(TETO_WS) => {}
            }
        }
        let _ = c_tx.close().await;
        let _ = u_tx.close().await;
    });
    r
}

fn texto(cab: &HeaderMap, nome: &str) -> Option<String> {
    cab.get(nome)
        .map(|v| v.to_str().unwrap_or_default().trim().to_owned())
}

/// Remove apenas a diretiva `frame-ancestors` de um `Content-Security-Policy` vindo do app
/// quando o proxy está liberando o enquadramento exclusivo pelo portal (`permitir_frame_portal`).
/// Todas as demais diretivas de XSS/script/connect do app são preservadas integralmente.
fn remover_frame_ancestors_csp(valor: &str) -> Option<String> {
    let mut politicas = Vec::new();
    for pol in valor.split(',') {
        let diretivas: Vec<&str> = pol
            .split(';')
            .map(str::trim)
            .filter(|d| {
                !d.is_empty()
                    && !d
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .eq_ignore_ascii_case("frame-ancestors")
            })
            .collect();
        if !diretivas.is_empty() {
            politicas.push(diretivas.join("; "));
        }
    }
    (!politicas.is_empty()).then(|| politicas.join(", "))
}

const ERRO_401_EMBUTIDO_JS: &str = r#"(function(){"use strict";var p=document.documentElement.getAttribute("data-portal");if(p&&window.parent!==window){window.parent.postMessage({tipo:"nucleo:sem_sessao"},p);}})();"#;

fn pagina_401_embutida(portal: &str) -> Result<Response, ErroApi> {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let origem_portal = format!("https://{portal}");
    let hash = base64::engine::general_purpose::STANDARD
        .encode(Sha256::digest(ERRO_401_EMBUTIDO_JS.as_bytes()));
    let seguros = gerar_cabecalhos_seguros(&ClasseRotaCsp::PaginaErro401 {
        hash_script_sha256: hash,
        origem_portal: origem_portal.clone(),
    })
    .map_err(erro_c4)?;
    let html = format!(
        "<!DOCTYPE html><html lang=\"pt-BR\" data-portal=\"{origem_portal}\"><head><meta charset=\"utf-8\"><title>Sessão encerrada</title></head><body><p>Sessão encerrada.</p><script>{ERRO_401_EMBUTIDO_JS}</script></body></html>"
    );
    let mut r = (
        StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response();
    for (k, v) in &seguros.cabecalhos {
        if let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(v),
        ) {
            r.headers_mut().insert(n, val);
        }
    }
    if seguros.remover_x_frame_options {
        r.headers_mut().remove(header::X_FRAME_OPTIONS);
    }
    Ok(r)
}

/// Atende `https://<host>/<app>/…` de um app hospedado. `resto` é o caminho relativo ao app
/// (começa com `/`), já normalizado por `c4_caminho`.
pub(crate) async fn atender_app(
    srv: &Srv,
    ip: IpAddr,
    alvo: &AlvoCaminho,
    app: &str,
    resto: &str,
    mut partes: Parts,
    corpo: Body,
) -> Result<Response, ErroApi> {
    let nucleo = crate::c4_ponte::nucleo_arc(srv)?;
    let Some(linha) = nucleo.c4.obter_app(app).await.map_err(erro_c4)? else {
        return Err(pendente(
            "hospedagem.caminho_app_pendente",
            "App manual ainda não é servido pela hospedagem por caminho.",
        ));
    };
    if linha.estado != "no_ar" {
        return Err(nao_encontrado());
    }
    let ws = partes.headers.contains_key(header::UPGRADE);
    let porta = match (linha.transporte_tipo.as_str(), linha.porta_local) {
        ("tcp_loopback", Some(p)) => u16::try_from(p)
            .ok()
            .filter(|p| *p >= 1024)
            .ok_or_else(upstream_indisponivel)?,
        _ => {
            return Err(pendente(
                "hospedagem.caminho_transporte_pendente",
                "Só o transporte tcp_loopback passa pela hospedagem por caminho.",
            ));
        }
    };

    // Manifesto ilegível vale como nenhuma rota pública e nenhum cookie próprio (fecha).
    let rotas: Vec<RotaPublicaProxy> =
        serde_json::from_str::<Vec<RotaPublicaApp>>(&linha.rotas_publicas_json)
            .unwrap_or_default()
            .into_iter()
            .map(|r| RotaPublicaProxy {
                prefixo: r.prefixo,
                metodos: r.metodos,
                tipo: r.tipo,
            })
            .collect();
    let proprios: Vec<String> =
        serde_json::from_str(&linha.cookies_proprios_json).unwrap_or_default();

    let metodo = partes.method.as_str().to_owned();
    let origem_propria = format!("https://{}", alvo.host);
    let origin_req = texto(&partes.headers, "origin");
    let mut sec_fetch_site_req = texto(&partes.headers, "sec-fetch-site");
    if origin_req.as_deref() == Some(origem_propria.as_str())
        && texto(&partes.headers, "sec-fetch-dest")
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("iframe"))
        && sec_fetch_site_req
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("same-site") || v.eq_ignore_ascii_case("cross-site"))
    {
        sec_fetch_site_req = Some("same-origin".to_owned());
    }
    verificar_mutacao_proxy(&ContextoMutacaoProxy {
        metodo: metodo.clone(),
        caminho: resto.to_owned(),
        origem_propria_host: origem_propria,
        origin: origin_req,
        sec_fetch_site: sec_fetch_site_req,
        tipo_host: TipoHostIsolado::App,
        rotas_publicas: rotas.clone(),
    })
    .map_err(erro_c4)?;

    if ws {
        // `C4-05.2`/`C4-14`: só com o app habilitado, `Origin` exato do host, nada de credencial
        // na query e o handshake RFC 6455 inteiro; a sessão vem logo abaixo (WS nunca é público).
        verificar_upgrade_websocket(
            linha.websocket_habilitado == 1,
            &format!("https://{}", alvo.host),
            texto(&partes.headers, "origin").as_deref(),
            true,
            partes.uri.query(),
        )
        .map_err(erro_c4)?;
        conferir_handshake_ws(&partes)?;
    }

    let publica = rotas.iter().find(|r| {
        caminho_casa_prefixo(resto, &r.prefixo)
            && r.metodos.iter().any(|m| m.eq_ignore_ascii_case(&metodo))
    });
    let modo = match publica.filter(|_| !ws).map(|r| r.tipo) {
        Some(TipoRotaPublicaProxy::Webhook) => ModoEntradaProxyApp::Webhook,
        Some(TipoRotaPublicaProxy::LeituraPublica) => ModoEntradaProxyApp::LeituraPublica,
        None => ModoEntradaProxyApp::Autenticada,
    };

    let mut assinada: Option<String> = None;
    let mut sessao: Option<Sessao> = None;
    if modo == ModoEntradaProxyApp::Autenticada {
        let s = match sessao_do_app(srv, &nucleo, &partes.headers, &alvo.host, app).await {
            Ok(s) => s,
            Err(e) if e.status == 401 => {
                if !ws
                    && matches!(partes.method, Method::GET | Method::HEAD)
                    && let Some(portal) = alvo.portal.as_deref()
                {
                    if texto(&partes.headers, "sec-fetch-dest")
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case("iframe"))
                    {
                        return pagina_401_embutida(portal);
                    }
                    // Navegação de topo sem sessão vai ao lançador do portal, que troca por bilhete.
                    if let Ok(v) =
                        HeaderValue::from_str(&format!("https://{portal}/apps/{app}/abrir"))
                    {
                        let mut r = StatusCode::SEE_OTHER.into_response();
                        r.headers_mut().insert(header::LOCATION, v);
                        r.headers_mut()
                            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        return Ok(crate::c4_estatico::emoldurar_fechada(srv, r));
                    }
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        assinada = Some(identidade_ratoeira(&nucleo, app, &s).await?);
        sessao = Some(s);
    }

    // Cabeçalhos de entrada: o filtro do caderno (sem `x-nucleo-*`, `DPoP`, `Authorization`) com o
    // `Cookie` à parte, que no host único segue a regra de caminho.
    let pares: Vec<(String, String)> = partes
        .headers
        .iter()
        .filter(|(n, _)| {
            let n = n.as_str();
            n != "cookie"
                && !n.starts_with("x-ratoeira-")
                && !SALTO_A_SALTO.contains(&n)
                && !ENCAMINHAMENTO_DO_CLIENTE.contains(&n)
                && !n.starts_with("x-forwarded-")
        })
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let mut cab = HeaderMap::new();
    for (n, v) in filtrar_cabecalhos_entrada_app(&pares, &[], modo) {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(n.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            cab.append(n, v);
        }
    }
    // O que `Connection` do cliente nomeia também não segue.
    for t in partes
        .headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
    {
        let t = t.trim().to_ascii_lowercase();
        if !t.is_empty() && !t.starts_with("x-nucleo-") {
            cab.remove(t.as_str());
        }
    }
    if modo == ModoEntradaProxyApp::Autenticada
        && let Some(c) = cookies_para_o_app(&partes.headers, &proprios)
        && let Ok(v) = HeaderValue::from_str(&c)
    {
        cab.insert(header::COOKIE, v);
    }
    let extras = [
        ("host", format!("127.0.0.1:{porta}")),
        ("x-forwarded-host", alvo.host.clone()),
        ("x-forwarded-proto", "https".to_owned()),
        ("x-forwarded-prefix", format!("/{app}")),
        (CABECALHO_IP_CLIENTE, ip.to_string()),
    ];
    for (n, v) in extras {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(n.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            cab.insert(n, v);
        }
    }
    if let Some(id) = assinada.as_deref()
        && let Ok(v) = HeaderValue::from_str(id)
    {
        cab.insert(HeaderName::from_static(CABECALHO_IDENTIDADE_RATOEIRA), v);
    }
    if ws {
        cab.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        cab.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        // O túnel lê cada lado como WebSocket sem extensão (quadro com `RSV1` seria erro).
        cab.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }

    // O app recebe o caminho com o prefixo (`RATOEIRA_BASE`), como na Ratoeira.
    let alvo_uri = partes
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| format!("/{app}/"));
    let mut pedido = Request::builder()
        .method(partes.method.clone())
        .uri(alvo_uri)
        .version(Version::HTTP_11)
        .body(Limited::new(corpo, LIMITE_CORPO_APP))
        .map_err(|_| ErroApi::interno("proxy caminho: pedido"))?;
    *pedido.headers_mut() = cab;

    let fluxo = tokio::time::timeout(
        PRAZO_CONEXAO,
        tokio::net::TcpStream::connect(("127.0.0.1", porta)),
    )
    .await
    .map_err(|_| upstream_indisponivel())?
    .map_err(|_| upstream_indisponivel())?;
    let (mut envio, conexao) = hyper::client::conn::http1::handshake(TokioIo::new(fluxo))
        .await
        .map_err(|_| upstream_indisponivel())?;
    tokio::spawn(async move {
        let _ = conexao.with_upgrades().await;
    });
    let resposta = match tokio::time::timeout(PRAZO_RESPOSTA, envio.send_request(pedido)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return Err(upstream_indisponivel()),
        Err(_) => {
            return Err(ErroApi::novo(
                504,
                "app.upstream_sem_resposta",
                "O app demorou demais para responder.",
                true,
            ));
        }
    };

    if ws && resposta.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(cliente) = partes.extensions.remove::<hyper::upgrade::OnUpgrade>() else {
            return Err(ErroApi::interno("proxy caminho: conexão sem upgrade"));
        };
        let Some(s) = sessao else {
            return Err(sem_sessao());
        };
        let derrubada = s
            .origem_web
            .as_deref()
            .map(|h| srv.web.assinar_derrubada(h));
        return Ok(tunel_ws(
            srv.banco.clone(),
            nucleo,
            alvo.host.clone(),
            app.to_owned(),
            s,
            derrubada,
            cliente,
            resposta,
        ));
    }
    let (mut rp, entrada) = resposta.into_parts();
    tirar_salto_a_salto(&mut rp.headers);
    if rp.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(upstream_indisponivel());
    }
    let cookies: Vec<String> = rp
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| set_cookie_confinado(v, app))
        .collect();
    rp.headers.remove(header::SET_COOKIE);
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(&c) {
            rp.headers.append(header::SET_COOKIE, v);
        }
    }
    let em_rota_publica = publica.is_some();
    let permitir_frame_portal = (!em_rota_publica)
        .then(|| alvo.portal.as_deref().map(|p| format!("https://{p}")))
        .flatten();
    if permitir_frame_portal.is_some() {
        let csps_app: Vec<String> = rp
            .headers
            .get_all(header::CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(remover_frame_ancestors_csp)
            .collect();
        rp.headers.remove(header::CONTENT_SECURITY_POLICY);
        for c in csps_app {
            if let Ok(val) = HeaderValue::from_str(&c) {
                rp.headers.append(header::CONTENT_SECURITY_POLICY, val);
            }
        }
    }
    let seguros = gerar_cabecalhos_seguros(&ClasseRotaCsp::RespostaNormal {
        permitir_frame_portal,
        em_rota_publica,
        corp_cross_origin: false,
        coop_popups: linha.coop_popups == 1,
        cache_control_seguro_upstream: Some(cache_control_seguro(&rp.headers, em_rota_publica)),
    })
    .map_err(erro_c4)?;
    for (k, v) in &seguros.cabecalhos {
        let (Ok(n), Ok(val)) = (
            HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_str(v),
        ) else {
            continue;
        };
        // A CSP do núcleo soma à do app (o navegador aplica as duas); o resto é do núcleo.
        if n == header::CONTENT_SECURITY_POLICY {
            rp.headers.append(n, val);
        } else {
            rp.headers.insert(n, val);
        }
    }
    if seguros.remover_x_frame_options {
        rp.headers.remove(header::X_FRAME_OPTIONS);
    }
    Ok(Response::from_parts(rp, Body::new(entrada)))
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn remove_apenas_frame_ancestors_da_csp_do_app() {
        assert_eq!(
            remover_frame_ancestors_csp(
                "default-src 'self'; script-src 'self'; frame-ancestors 'self'; base-uri 'self'"
            ),
            Some("default-src 'self'; script-src 'self'; base-uri 'self'".to_owned())
        );
        assert_eq!(
            remover_frame_ancestors_csp("default-src 'self'"),
            Some("default-src 'self'".to_owned())
        );
        assert_eq!(remover_frame_ancestors_csp("frame-ancestors 'none'"), None);
    }

    #[test]
    fn uid_vem_do_passwd_e_so_de_conta_de_pessoa() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                      ana:x:1001:1001:Ana:/home/ana:/bin/bash\n\
                      ana:x:1002:1002:duplicada:/home/x:/bin/bash\n\
                      nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n\
                      torta:x:abc:1::/:/bin/sh\n\
                      anabela:x:1003:1003::/home/anabela:/bin/bash";
        assert_eq!(uid_em_passwd(passwd, "ana"), Some(1001));
        assert_eq!(uid_em_passwd(passwd, "anabela"), Some(1003));
        assert_eq!(uid_em_passwd(passwd, "an"), None);
        assert_eq!(uid_em_passwd(passwd, "root"), None);
        assert_eq!(uid_em_passwd(passwd, "daemon"), None);
        assert_eq!(uid_em_passwd(passwd, "nobody"), None);
        assert_eq!(uid_em_passwd(passwd, "torta"), None);
        assert_eq!(uid_em_passwd(passwd, "beto"), None);
        assert!(usuario_so_valido("ana"));
        assert!(usuario_so_valido("_svc-1"));
        assert!(!usuario_so_valido("root"));
        assert!(!usuario_so_valido("Ana"));
        assert!(!usuario_so_valido("1ana"));
        assert!(!usuario_so_valido("ana:x"));
        assert!(!usuario_so_valido(""));
    }

    #[test]
    fn set_cookie_fica_no_prefixo_do_app() {
        assert_eq!(
            set_cookie_confinado("a=1; HttpOnly", "achados").as_deref(),
            Some("a=1; HttpOnly; Path=/achados/")
        );
        assert_eq!(
            set_cookie_confinado("a=1; Path=/; Secure", "achados").as_deref(),
            Some("a=1; Path=/achados/; Secure")
        );
        assert_eq!(
            set_cookie_confinado("a=1; Path=/outro/", "achados").as_deref(),
            Some("a=1; Path=/achados/")
        );
        assert_eq!(
            set_cookie_confinado("a=1; Path=/achados/x", "achados").as_deref(),
            Some("a=1; Path=/achados/x")
        );
        assert_eq!(
            set_cookie_confinado("a=1; Path=/achados/../outro/", "achados").as_deref(),
            Some("a=1; Path=/achados/")
        );
        // `/achadosx` não é o prefixo de `achados`.
        assert_eq!(
            set_cookie_confinado("a=1; Path=/achadosx/", "achados").as_deref(),
            Some("a=1; Path=/achados/")
        );
        for proibido in [
            "a=1; Domain=exemplo.invalid",
            "__Host-csrf=1; Path=/; Secure",
            "__Secure-app_outro=x; Path=/outro/",
            "__secure-pub_relatorio=x",
            "__Host-motor_web=x",
            "=1",
            "sem-igual",
        ] {
            assert!(
                set_cookie_confinado(proibido, "achados").is_none(),
                "{proibido}"
            );
        }
    }

    #[test]
    fn cookie_de_entrada_so_os_proprios() {
        let mut cab = HeaderMap::new();
        cab.append(
            header::COOKIE,
            HeaderValue::from_static(
                "tema=escuro; __Secure-app_achados=sid; __Host-csrf=x; alheio=1",
            ),
        );
        cab.append(header::COOKIE, HeaderValue::from_static("prefs=a"));
        let proprios = vec![
            "tema".to_owned(),
            "prefs".to_owned(),
            "__Host-csrf".to_owned(),
            "__Secure-app_achados".to_owned(),
        ];
        assert_eq!(
            cookies_para_o_app(&cab, &proprios).as_deref(),
            Some("tema=escuro; prefs=a")
        );
        assert_eq!(cookies_para_o_app(&cab, &[]), None);
    }

    #[test]
    fn cache_control_so_privado_passa() {
        let mut cab = HeaderMap::new();
        assert_eq!(cache_control_seguro(&cab, false), "private, no-cache");
        cab.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=600"),
        );
        assert_eq!(cache_control_seguro(&cab, false), "private, no-cache");
        assert_eq!(cache_control_seguro(&cab, true), "public, max-age=600");
        cab.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=60"),
        );
        assert_eq!(cache_control_seguro(&cab, false), "private, max-age=60");
    }

    #[test]
    fn salto_a_salto_sai_inclusive_o_nomeado() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("close, x-segredo"),
        );
        h.insert("x-segredo", HeaderValue::from_static("1"));
        h.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        tirar_salto_a_salto(&mut h);
        assert!(h.get("x-segredo").is_none());
        assert!(h.get(header::CONNECTION).is_none());
        assert!(h.get(header::TRANSFER_ENCODING).is_none());
        assert!(h.get(header::CONTENT_TYPE).is_some());
    }
}
