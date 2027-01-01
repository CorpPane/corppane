//! : hospedagem por caminho (dúvidas -). Com `hospedagem_config.host_hospedagem`
//! gravado, um host só (`app.exemplo.com`) atende todo app e publicado em
//! `https://<host>/<nome>/`; o portal fica no host dele e nada do portal (HTML, API, `/saude`, WS,
//! `/_nucleo/*`) responde aqui.
//!
//! Roteamento, sempre antes de autenticar e sem ler cookie nenhum:
//! - caminho com `%2F`, `%2E`, `%5C`, `\`, `//`, segmento `.`/`..` ou nome com maiúscula → `400
//!   pedido.caminho_invalido` (nada de normalizar: quem pede caminho torto não ganha alias);
//! - `/` → `302` para `https://<portal>/`;
//! - primeiro segmento reservado (`_nucleo`, `_corppane`, `api`, `.well-known`, `favicon.ico`,
//!   `robots.txt`) ou que não é app nem publicado → `404`;
//! - `/<nome>` → `308` para `/<nome>/` (a query vai junto);
//! - `/_ratoeira/*` → ponte dos apps da Ratoeira (`c4_ponte_ratoeira`: `app.js`; as rotas que
//!   dependem do portal da Ratoeira dão `501`);
//! - `/<nome>/_nucleo/entrar` → troca do bilhete por sessão `__Secure-{app,pub}_<nome>` com
//!   `Path=/<nome>/` (`c4_ponte::entrar_por_caminho`); `/<nome>/_nucleo/publicado/mensagem` →
//!   mensagem de ajuste autenticada para publicados `time` (`c4_ponte::publicado_mensagem_por_caminho`);
//!   `/<nome>/_nucleo/publicado/ajuste.js` → ajudante leve de envio direto para publicados `time`;
//!   qualquer outro `/<nome>/_nucleo/*` → `404` (nunca chega ao app nem ao publicado);
//! - `/<nome>/…` de publicado → servidor estático (`c4_estatico::servir`) com a URI sem o prefixo;
//!   de app hospedado → proxy reverso (`c4_proxy_caminho::atender_app`) com a URI inteira.
//!
//! Apps e publicados dividem um espaço de nomes só (gatilhos `trg_apps_sem_colisao_publicados`,
//! `trg_apps_manuais_sem_colisao_*` e a validação de slug do C4), então o nome nunca é ambíguo.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use crate::Srv;
use crate::api::ErroApi;
use crate::c4_ponte::{AlvoCaminho, AlvoPublicado};

/// Teto do corpo de `POST /<nome>/_nucleo/entrar` (o mesmo de `/_nucleo/*` no host isolado).
const LIMITE_CORPO_ENTRAR: usize = 4 * 1024;
/// Teto do corpo de `POST /<nome>/_nucleo/publicado/mensagem` (UTF-8 até 4096 B + JSON).
const LIMITE_CORPO_PUBLICADO_MENSAGEM: usize = 16 * 1024;

/// Primeiros segmentos que nunca são app nem publicado no host por caminho.
pub(crate) const NOMES_RESERVADOS_CAMINHO: &[&str] = &[
    "_nucleo",
    "_corppane",
    "_ratoeira",
    "api",
    ".well-known",
    "favicon.ico",
    "robots.txt",
];

/// O que o caminho do pedido pede, antes de olhar o banco.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RotaCaminho<'a> {
    /// `/`: vai ao portal.
    Raiz,
    /// `/<nome>`, sem a barra final.
    SemBarra(&'a str),
    /// `/<nome>/…`; o resto começa com `/`.
    Dentro { nome: &'a str, resto: &'a str },
    /// Caminho torto (fuga, codificação de separador, maiúscula no nome): `400`.
    Invalido,
    /// Nome reservado ou que não pode ser slug: `404` sem ir ao banco.
    NaoEncontrado,
    /// `/_ratoeira<resto>`: a ponte dos apps da Ratoeira (`c4_ponte_ratoeira`).
    PonteRatoeira(&'a str),
}

/// Lê o caminho cru (ainda codificado) do pedido. Ver o cabeçalho do módulo.
pub(crate) fn rotear(caminho: &str) -> RotaCaminho<'_> {
    let Some(sem_barra) = caminho.strip_prefix('/') else {
        return RotaCaminho::Invalido;
    };
    let minusculo = caminho.to_ascii_lowercase();
    if caminho.contains("//")
        || caminho.contains('\\')
        || ["%2f", "%2e", "%5c", "%00"]
            .iter()
            .any(|c| minusculo.contains(c))
        || sem_barra.split('/').any(|s| s == "." || s == "..")
    {
        return RotaCaminho::Invalido;
    }
    if sem_barra.is_empty() {
        return RotaCaminho::Raiz;
    }
    let (nome, resto) = match sem_barra.find('/') {
        Some(i) => (&sem_barra[..i], &sem_barra[i..]),
        None => (sem_barra, ""),
    };
    if nome.bytes().any(|b| b.is_ascii_uppercase()) {
        return RotaCaminho::Invalido;
    }
    if nome == "_ratoeira" {
        return RotaCaminho::PonteRatoeira(resto);
    }
    if NOMES_RESERVADOS_CAMINHO.contains(&nome) || !nome_pode_ser_slug(nome) {
        return RotaCaminho::NaoEncontrado;
    }
    if resto.is_empty() {
        RotaCaminho::SemBarra(nome)
    } else {
        RotaCaminho::Dentro { nome, resto }
    }
}

/// Forma de slug de app ou publicado (`[a-z0-9-]`, até 63, sem hífen nas pontas); a regra
/// completa (reservados, `pv*`) é do C4 e já barrou a criação.
fn nome_pode_ser_slug(nome: &str) -> bool {
    let b = nome.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Dono de um nome no espaço único de apps e publicados.
enum Dono {
    App,
    Publicado,
}

async fn dono_do_nome(srv: &Srv, nome: &str) -> Result<Option<Dono>, ErroApi> {
    let Some(n) = srv.nucleo() else {
        return Err(indisponivel());
    };
    match n.c4.obter_publicado(nome).await {
        Ok(Some(_)) => return Ok(Some(Dono::Publicado)),
        Ok(None) => {}
        Err(e) if e.status >= 500 => return Err(indisponivel()),
        Err(_) => {}
    }
    match n.c4.obter_app(nome).await {
        Ok(Some(_)) => return Ok(Some(Dono::App)),
        Ok(None) => {}
        Err(e) if e.status >= 500 => return Err(indisponivel()),
        Err(_) => {}
    }
    let manual: Option<i64> = sqlx::query_scalar("SELECT 1 FROM apps_manuais WHERE slug = ?1")
        .bind(nome)
        .fetch_optional(n.c4.nucleo())
        .await
        .map_err(|_| indisponivel())?;
    Ok(manual.map(|_| Dono::App))
}

fn nao_encontrado() -> ErroApi {
    ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false)
}

fn indisponivel() -> ErroApi {
    ErroApi::novo(
        503,
        "servico.indisponivel",
        "Hospedagem indisponível; tente de novo.",
        true,
    )
}

fn redirecionar(status: StatusCode, destino: &str) -> Response {
    let mut r = status.into_response();
    if let Ok(v) = HeaderValue::from_str(destino) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// Atende um pedido ao host por caminho (o filtro de segurança já passou a porta de `Host`, o
/// IP e o filtro L7). Toda resposta que não é conteúdo de publicado sai com a moldura fechada.
pub(crate) async fn atender(srv: &Arc<Srv>, ip: IpAddr, alvo: AlvoCaminho, req: Request) -> Response {
    let (partes, corpo) = req.into_parts();
    let (metodo, uri, cab) = (&partes.method, &partes.uri, &partes.headers);
    let fechada = |r: Response| crate::c4_estatico::emoldurar_fechada(srv, r);
    match rotear(uri.path()) {
        RotaCaminho::Invalido => fechada(
            ErroApi::novo(400, "pedido.caminho_invalido", "Caminho inválido.", false)
                .into_response(),
        ),
        RotaCaminho::NaoEncontrado => fechada(nao_encontrado().into_response()),
        RotaCaminho::PonteRatoeira(resto) => {
            match crate::c4_ponte_ratoeira::atender(metodo, resto, alvo.portal.as_deref()) {
                // O `app.js` sai com os cabeçalhos de ativo da ponte, não a moldura de página.
                Ok(r) if r.status().is_success() => r,
                Ok(r) => fechada(r),
                Err(e) => fechada(e.into_response()),
            }
        }
        RotaCaminho::Raiz => match alvo.portal.as_deref() {
            Some(portal) => fechada(redirecionar(
                StatusCode::FOUND,
                &format!("https://{portal}/"),
            )),
            None => fechada(nao_encontrado().into_response()),
        },
        RotaCaminho::SemBarra(nome) => match dono_do_nome(srv, nome).await {
            Ok(Some(_)) => {
                let destino = match uri.query() {
                    Some(q) => format!("/{nome}/?{q}"),
                    None => format!("/{nome}/"),
                };
                fechada(redirecionar(StatusCode::PERMANENT_REDIRECT, &destino))
            }
            Ok(None) => fechada(nao_encontrado().into_response()),
            Err(e) => fechada(e.into_response()),
        },
        // `/_nucleo/*` sob o prefixo é do núcleo: troca (`/entrar`), handshake do palco
        // (`/embutir`, só para app hospedado), script da ponte (`/app.js`), ponte autenticada
        // (`/_nucleo/ponte/*`) e mensagem de ajuste de publicado `time` (`/_nucleo/publicado/mensagem`).
        RotaCaminho::Dentro { nome, resto }
            if resto == "/_nucleo" || resto.starts_with("/_nucleo/") =>
        {
            if resto == "/_nucleo/publicado/ajuste.js" {
                match dono_do_nome(srv, nome).await {
                    Ok(Some(Dono::Publicado)) => {}
                    Ok(_) => return fechada(nao_encontrado().into_response()),
                    Err(e) => return fechada(e.into_response()),
                }
                return match crate::c4_ponte::publicado_ajuste_js_por_caminho(
                    srv, &alvo, nome, metodo, uri,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => fechada(e.into_response()),
                };
            }
            if resto == "/_nucleo/publicado/mensagem" {
                match dono_do_nome(srv, nome).await {
                    Ok(Some(Dono::Publicado)) => {}
                    Ok(_) => return fechada(nao_encontrado().into_response()),
                    Err(e) => return fechada(e.into_response()),
                }
                let Ok(bytes) = axum::body::to_bytes(corpo, LIMITE_CORPO_PUBLICADO_MENSAGEM).await
                else {
                    return fechada(
                        ErroApi::novo(
                            413,
                            "pedido.corpo_grande_demais",
                            "Corpo grande demais.",
                            false,
                        )
                        .into_response(),
                    );
                };
                return match crate::c4_ponte::publicado_mensagem_por_caminho(
                    srv, ip, &alvo, nome, metodo, uri, cab, &bytes,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => fechada(e.into_response()),
                };
            }
            if resto == "/_nucleo/app.js" {
                match dono_do_nome(srv, nome).await {
                    Ok(Some(Dono::App)) => {}
                    Ok(_) => return fechada(nao_encontrado().into_response()),
                    Err(e) => return fechada(e.into_response()),
                }
                return match crate::c4_ponte::app_js_por_caminho(&alvo, nome, metodo) {
                    Ok(r) => r,
                    Err(e) => fechada(e.into_response()),
                };
            }
            if resto.starts_with("/_nucleo/ponte/") {
                match dono_do_nome(srv, nome).await {
                    Ok(Some(Dono::App)) => {}
                    Ok(_) => return fechada(nao_encontrado().into_response()),
                    Err(e) => return fechada(e.into_response()),
                }
                let lim = crate::c4_roteador::LIMITE_CORPO_ROTEADOR_APP_BYTES;
                let Ok(bytes) = axum::body::to_bytes(corpo, lim).await else {
                    return fechada(
                        ErroApi::novo(
                            413,
                            "pedido.corpo_grande_demais",
                            "Corpo grande demais.",
                            false,
                        )
                        .into_response(),
                    );
                };
                return match crate::c4_ponte::ponte_por_caminho(
                    srv, &alvo, nome, resto, metodo, uri, cab, &bytes,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => fechada(e.into_response()),
                };
            }
            if resto == "/_nucleo/embutir" {
                match dono_do_nome(srv, nome).await {
                    Ok(Some(Dono::App)) => {}
                    Ok(_) => return fechada(nao_encontrado().into_response()),
                    Err(e) => return fechada(e.into_response()),
                }
                return match crate::c4_ponte::embutir_por_caminho(srv, &alvo, nome, metodo, uri)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => fechada(e.into_response()),
                };
            }
            if resto != "/_nucleo/entrar" {
                return fechada(nao_encontrado().into_response());
            }
            match dono_do_nome(srv, nome).await {
                Ok(Some(_)) => {}
                Ok(None) => return fechada(nao_encontrado().into_response()),
                Err(e) => return fechada(e.into_response()),
            }
            let Ok(bytes) = axum::body::to_bytes(corpo, LIMITE_CORPO_ENTRAR).await else {
                return fechada(
                    ErroApi::novo(
                        413,
                        "pedido.corpo_grande_demais",
                        "Corpo grande demais.",
                        false,
                    )
                    .into_response(),
                );
            };
            match crate::c4_ponte::entrar_por_caminho(srv, &alvo, nome, metodo, uri, cab, &bytes)
                .await
            {
                // A troca sai com os próprios cabeçalhos (e o `Set-Cookie` da sessão).
                Ok(r) => r,
                Err(e) => fechada(e.into_response()),
            }
        }
        RotaCaminho::Dentro { nome, resto } => match dono_do_nome(srv, nome).await {
            Ok(Some(Dono::Publicado)) => {
                let sem_prefixo = match uri.query() {
                    Some(q) => format!("{resto}?{q}"),
                    None => resto.to_owned(),
                };
                let Ok(uri_publicado) = sem_prefixo.parse::<Uri>() else {
                    return fechada(nao_encontrado().into_response());
                };
                crate::c4_estatico::servir(
                    srv,
                    ip,
                    AlvoPublicado {
                        host: alvo.host,
                        slug: nome.to_owned(),
                        portal: alvo.portal,
                        por_caminho: true,
                    },
                    metodo,
                    &uri_publicado,
                    cab,
                )
                .await
            }
            Ok(Some(Dono::App)) => {
                let (nome, resto) = (nome.to_owned(), resto.to_owned());
                match crate::c4_proxy_caminho::atender_app(
                    srv, ip, &alvo, &nome, &resto, partes, corpo,
                )
                .await
                {
                    // A resposta do app sai com os cabeçalhos do proxy (`C4-06.4`), não a moldura.
                    Ok(r) => r,
                    Err(e) => fechada(e.into_response()),
                }
            }
            Ok(None) => fechada(nao_encontrado().into_response()),
            Err(e) => fechada(e.into_response()),
        },
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn rotas_do_caminho() {
        assert_eq!(rotear("/"), RotaCaminho::Raiz);
        assert_eq!(rotear("/achados"), RotaCaminho::SemBarra("achados"));
        assert_eq!(
            rotear("/achados/"),
            RotaCaminho::Dentro {
                nome: "achados",
                resto: "/"
            }
        );
        assert_eq!(
            rotear("/achados/a/B.css"),
            RotaCaminho::Dentro {
                nome: "achados",
                resto: "/a/B.css"
            }
        );
        for reservado in NOMES_RESERVADOS_CAMINHO
            .iter()
            .filter(|n| **n != "_ratoeira")
        {
            assert_eq!(
                rotear(&format!("/{reservado}/x")),
                RotaCaminho::NaoEncontrado,
                "{reservado}"
            );
        }
        assert_eq!(
            rotear("/_ratoeira/app.js"),
            RotaCaminho::PonteRatoeira("/app.js")
        );
        assert_eq!(rotear("/_ratoeira"), RotaCaminho::PonteRatoeira(""));
        assert_eq!(rotear("/_nucleo"), RotaCaminho::NaoEncontrado);
        assert_eq!(rotear("/saude"), RotaCaminho::SemBarra("saude"));
    }

    #[test]
    fn caminho_torto_recusado() {
        for torto in [
            "/achados/..",
            "/achados/../x",
            "/../achados/",
            "/./achados/",
            "/achados//x",
            "//achados/",
            "/achados%2Fx/",
            "/achados/%2e%2e/x",
            "/achados/%2E/x",
            "/achados%5cx",
            "/achados\\x",
            "/achados/%00",
            "/Achados/",
            "/ACHADOS",
            "sem-barra",
        ] {
            assert_eq!(rotear(torto), RotaCaminho::Invalido, "{torto}");
        }
    }
}
