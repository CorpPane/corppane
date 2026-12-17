//! Ligação do domínio N2 (`nucleo-*`) na casca HTTP `axum` de `servico`.
//!
//! Todas as rotas moram sob `/api/orq/*` para conviver sem colisão com `/api/v1/*`,
//! `/v1/*`, `/interno/*` e os ativos estáticos de `crates/servico/web/`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

#[path = "nucleo_banco_ler.rs"]
pub(crate) mod banco_ler;
#[path = "nucleo_codemode_host.rs"]
pub mod codemode_host;
#[path = "nucleo_conversa_agentes.rs"]
pub(crate) mod conversa_agentes;
#[path = "nucleo_despachante.rs"]
pub mod despachante;
#[path = "nucleo_estado.rs"]
pub mod estado;
#[path = "nucleo_origem_conversa.rs"]
pub mod origem;
#[path = "nucleo_passo.rs"]
pub mod passo;
#[path = "nucleo_rotas_api.rs"]
pub mod rotas_api;
#[path = "nucleo_rotas_mcp.rs"]
pub mod rotas_mcp;
#[path = "nucleo_rotas_no.rs"]
pub mod rotas_no;
#[path = "nucleo_situacao.rs"]
pub mod situacao;
#[path = "nucleo_wiki_agente.rs"]
pub(crate) mod wiki_agente;

use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_arquivos_eventos::drive::{ChamadorArea, QuemDrive, ViaDrive, chamador_da_conta};
use nucleo_arquivos_eventos::tarefas::PessoaTarefa;
use nucleo_conectores::conectores::PessoaConector;
use nucleo_equipe::empresa::PessoaEquipe;
use nucleo_fundacao::Recusa;
use nucleo_redesenho::computadores::SessaoChamadorComp;
use nucleo_redesenho::sincronia::SessaoChamadorSync;
use nucleo_wiki::wiki::PessoaWiki;

use crate::Srv;
use crate::api::ErroApi;
use crate::autenticacao::{Ator, Autenticador, Via, via};
use crate::config::{Papel, TipoAtor};
use crate::seguranca::Par;

pub use estado::{ConfigNucleoDominio, NucleoDominio, RegistroTokenMcp, agora_ms};

/// Estado compartilhado entre todas as rotas `/api/orq/*`.
#[derive(Clone)]
pub struct EstadoOrq {
    pub srv: Arc<Srv>,
    pub nucleo: Arc<NucleoDominio>,
}

/// Resultado de resposta das rotas `/api/orq/*`.
pub type ResOrq = Result<Response, ErroApi>;

pub fn ok_json<T: serde::Serialize>(valor: T) -> ResOrq {
    Ok((StatusCode::OK, axum::Json(valor)).into_response())
}

pub fn criado_json<T: serde::Serialize>(valor: T) -> ResOrq {
    Ok((StatusCode::CREATED, axum::Json(valor)).into_response())
}

/// Converte `Recusa` do domínio N2 no formato único `ErroApi` (`S-44`).
/// Em `status >= 500`, registra o detalhe internamente e devolve mensagem genérica segura.
pub fn recusa_para_erro(r: Recusa) -> ErroApi {
    let status = if (400..=599).contains(&r.status) {
        r.status
    } else {
        500
    };
    let (codigo, pode_repetir) = match status {
        400 => ("pedido.invalido", false),
        401 => ("acesso.nao_autenticado", false),
        403 => ("acesso.proibido", false),
        404 => ("recurso.nao_encontrado", false),
        409 => ("recurso.conflito", false),
        413 => ("pedido.grande_demais", false),
        429 => ("acesso.taxa_excedida", true),
        501 => (crate::i2_comum::CODIGO_NAO_LIGADO, false),
        502 => ("servidor.upstream", true),
        503 => ("servidor.indisponivel", true),
        500..=599 => ("servidor.interno", true),
        _ => ("pedido.invalido", false),
    };
    if status >= 500 {
        crate::util::registrar(&format!("nucleo erro {status}: {}", r.mensagem));
        let mensagem_publica = match status {
            501 => "Recurso previsto no núcleo e ainda não ligado.",
            502 => "Falha ao comunicar com serviço externo.",
            503 => "Serviço temporariamente indisponível.",
            _ => "Falha interna do servidor.",
        };
        return ErroApi::novo(status, codigo, mensagem_publica, pode_repetir);
    }
    ErroApi::novo(status, codigo, &r.mensagem, pode_repetir)
}

/// Identidade autenticada para as rotas `/api/orq/*`.
/// Nunca confia em cabeçalhos forjáveis (`X-Email`, `X-Via`, `X-Tela-Com-Login`).
#[derive(Debug, Clone)]
pub struct ChamadorOrq {
    pub pessoa_casca: String,
    pub email: String,
    pub nome: String,
    pub usuario: String,
    pub papel: Papel,
    /// Pessoa com papel de administrador (o `como_ator()` carrega o `papel` inteiro).
    pub eh_admin: bool,
    pub eh_ponte: bool,
    pub tela_com_login: bool,
    pub via: String,
}

impl ChamadorOrq {
    pub fn como_ator(&self) -> Ator {
        Ator {
            pessoa: self.pessoa_casca.clone(),
            nome: self.nome.clone(),
            papel: self.papel,
            tipo_ator: if self.eh_ponte {
                TipoAtor::Servico
            } else {
                TipoAtor::Pessoa
            },
            escopos: Vec::new(),
        }
    }

    pub fn como_pessoa_agenda(&self) -> PessoaAgenda {
        PessoaAgenda {
            email: self.email.clone(),
            nome: self.nome.clone(),
            via: self.via.clone(),
            usuario: self.usuario.clone(),
            eh_ponte: self.eh_ponte,
        }
    }

    pub fn como_pessoa_equipe(&self) -> PessoaEquipe {
        PessoaEquipe {
            email: self.email.clone(),
            nome: self.nome.clone(),
            via: self.via.clone(),
        }
    }

    pub fn como_quem_drive(&self) -> QuemDrive {
        QuemDrive {
            email: self.email.clone(),
            via: if self.via == "chat" {
                ViaDrive::Chat
            } else {
                ViaDrive::Tela
            },
            funcionario_id: None,
            conversa_id: None,
        }
    }

    /// Chamador de Drive, Wiki e Memórias (A-3b): a conta real deste pedido (`auth_contas.pessoa`
    /// achada pela identidade da casca), com o papel da sessão. Ponte (token de nó) e credencial
    /// de serviço nunca entram como admin: valem como a conta dona, só nas áreas dela. Nada de
    /// `ChamadorArea::Sistema` em pedido HTTP.
    pub async fn chamador_area(&self, st: &EstadoOrq) -> Result<ChamadorArea, ErroApi> {
        let chave = st
            .nucleo
            .areas_srv
            .resolver_identidade_sync(&self.pessoa_casca)
            .map_err(recusa_para_erro)?
            .pessoa_casca;
        chamador_da_conta(
            st.nucleo.pool_nucleo(),
            &chave,
            self.eh_admin && !self.eh_ponte,
        )
        .await
        .map_err(recusa_para_erro)
    }

    pub fn como_pessoa_tarefa(&self) -> PessoaTarefa {
        PessoaTarefa {
            email: self.email.clone(),
            nome: self.nome.clone(),
            usuario: Some(self.usuario.clone()),
            via: self.via.clone(),
        }
    }

    pub fn como_pessoa_wiki(&self) -> PessoaWiki {
        PessoaWiki {
            email: self.email.clone(),
            via: self.via.clone(),
        }
    }

    pub fn como_pessoa_conector(&self) -> PessoaConector {
        PessoaConector {
            email: self.email.clone(),
            nome: self.nome.clone(),
            via: self.via.clone(),
        }
    }

    pub fn como_chamador_comp(&self) -> SessaoChamadorComp {
        if self.tela_com_login && !self.eh_ponte {
            SessaoChamadorComp::tela_com_login(&self.email)
        } else {
            SessaoChamadorComp::ponte_desktop(&self.email)
        }
    }

    pub fn como_chamador_sync(&self) -> SessaoChamadorSync {
        if self.tela_com_login && !self.eh_ponte {
            SessaoChamadorSync::tela_com_login(&self.email)
        } else {
            SessaoChamadorSync::ponte_desktop(&self.email)
        }
    }

    pub fn exigir_tela_com_login(&self, oque: &str) -> Result<(), ErroApi> {
        if !self.tela_com_login || self.eh_ponte {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                &format!("{oque} exige sessão web humana autenticada."),
                false,
            ));
        }
        Ok(())
    }

    pub fn exigir_admin(&self, oque: &str) -> Result<(), ErroApi> {
        self.exigir_tela_com_login(oque)?;
        if !self.eh_admin {
            return Err(ErroApi::novo(
                403,
                "acesso.proibido",
                &format!("{oque} exige papel de administrador."),
                false,
            ));
        }
        Ok(())
    }
}

fn eh_mutacao(m: &Method) -> bool {
    matches!(
        *m,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn conferir_origem_orq(srv: &Srv, metodo: &Method, cabecalhos: &HeaderMap) -> Result<(), ErroApi> {
    let permitida = |o: &str| srv.cfg.origens_permitidas.iter().any(|p| p == o);
    let origem = match cabecalhos.get(header::ORIGIN) {
        Some(v) => Some(v.to_str().map_err(|_| {
            ErroApi::novo(403, "acesso.origem_proibida", "Origin inválido.", false)
        })?),
        None => None,
    };
    if let Some(o) = origem
        && !permitida(o)
    {
        return Err(ErroApi::novo(
            403,
            "acesso.origem_proibida",
            "Origin fora da lista permitida.",
            false,
        ));
    }
    let ambiente = matches!(via(cabecalhos), Via::Cookie | Via::Proxy);
    if eh_mutacao(metodo) && ambiente && origem.is_none() {
        let same_origin = cabecalhos
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "same-origin");
        if !same_origin {
            return Err(ErroApi::novo(
                403,
                "acesso.origem_proibida",
                "Mutação com cookie exige Origin permitido ou Sec-Fetch-Site: same-origin.",
                false,
            ));
        }
    }
    Ok(())
}

fn ator_para_chamador(ator: Ator, via_auth: Via) -> ChamadorOrq {
    let humano = ator.tipo_ator == TipoAtor::Pessoa;
    let eh_admin = humano && ator.papel == crate::config::Papel::Administrador;
    // C-B1 (R A-1): a própria conta sem `@`, ou nada. Nunca a parte do e-mail antes do
    // `@`, que o domínio gravaria em `pessoas.usuario` e passaria a valer como membro.
    let usuario = crate::areas::usuario_da_conta(&ator.pessoa);
    let tela_com_login = humano && matches!(via_auth, Via::Cookie | Via::Proxy | Via::Bearer);
    ChamadorOrq {
        pessoa_casca: ator.pessoa.clone(),
        email: ator.pessoa,
        nome: ator.nome,
        usuario,
        papel: ator.papel,
        eh_admin,
        eh_ponte: !humano,
        tela_com_login,
        via: if humano {
            "tela".to_owned()
        } else {
            "ponte".to_owned()
        },
    }
}

/// Autentica estritamente um chamador humano (`TipoAtor::Pessoa`) e reconcilia
/// `pessoa_casca` (ex.: `leo`) com `pessoa_identidades` / `pessoas.email` no banco N2.
///
/// C-B1: toda rota humana de `/api/orq/*` passa por aqui (nenhuma usa a conta crua da
/// casca como e-mail do domínio). Identidade ambígua recusa (*fail closed*).
pub async fn autenticar_humano_resolvido(
    st: &EstadoOrq,
    cabecalhos: &HeaderMap,
    consulta: Option<&str>,
    metodo: &Method,
    par: &Par,
) -> Result<ChamadorOrq, ErroApi> {
    let mut ch = autenticar_humano_casca(&st.srv, cabecalhos, consulta, metodo, par).await?;
    resolver_chamador(st, &mut ch)?;
    Ok(ch)
}

/// M-rotas: o chamador de `/api/orq` para o ator que o filtro de `/api/v1` já autenticou, com o
/// e-mail do domínio resolvido como em [`autenticar_humano_resolvido`] (C-B1). As rotas
/// `/api/v1/equipe/*` usam as mesmas travas das `/api/orq/equipe/*` por ele.
pub(crate) fn chamador_do_ator(st: &EstadoOrq, ator: Ator) -> Result<ChamadorOrq, ErroApi> {
    let mut ch = ator_para_chamador(ator, Via::Bearer);
    resolver_chamador(st, &mut ch)?;
    Ok(ch)
}

/// Troca a conta da casca pela identidade do domínio (e-mail e `usuario` do registro).
fn resolver_chamador(st: &EstadoOrq, ch: &mut ChamadorOrq) -> Result<(), ErroApi> {
    let ident = st
        .nucleo
        .areas_srv
        .resolver_identidade_sync(&ch.pessoa_casca)
        .map_err(recusa_para_erro)?;
    ch.email = ident.email;
    ch.usuario = ident.usuario;
    Ok(())
}

/// Autentica estritamente um chamador humano (`TipoAtor::Pessoa`) via cookie `sessao_web`,
/// `Authorization: Bearer` ou proxy confiável (fail-closed: recusa `TipoAtor::Servico` com `403`).
/// Rejeita parâmetros de URL proibidos, aplica checagem `Origin`/`Sec-Fetch-Site` e taxa de escrita.
/// Só devolve a conta da casca: as rotas usam `autenticar_humano_resolvido` (C-B1).
#[allow(clippy::result_large_err)]
async fn autenticar_humano_casca(
    srv: &Srv,
    cabecalhos: &HeaderMap,
    consulta: Option<&str>,
    metodo: &Method,
    par: &Par,
) -> Result<ChamadorOrq, ErroApi> {
    let ch = autenticar_ator_casca(srv, cabecalhos, consulta, metodo, par).await?;
    if ch.eh_ponte || !ch.tela_com_login {
        return Err(ErroApi::novo(
            403,
            "acesso.proibido",
            "Esta rota exige sessão humana autenticada.",
            false,
        ));
    }
    Ok(ch)
}

#[allow(clippy::result_large_err)]
async fn autenticar_ator_casca(
    srv: &Srv,
    cabecalhos: &HeaderMap,
    consulta: Option<&str>,
    metodo: &Method,
    par: &Par,
) -> Result<ChamadorOrq, ErroApi> {
    if crate::autenticacao::parametro_proibido(consulta) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    conferir_origem_orq(srv, metodo, cabecalhos)?;

    let (ator, modo) = if !cabecalhos.contains_key(crate::autenticacao::CABECALHO_PROXY)
        && !cabecalhos.contains_key(header::AUTHORIZATION)
        && let Some(r) = crate::sessao_web::autenticar_com_2fa_async(srv, cabecalhos).await
    {
        match r {
            Ok((_a, _resumo, true)) => {
                return Err(ErroApi::novo(
                    403,
                    "auth.dois_passos_obrigatorio",
                    "Ativação de 2FA (TOTP ou Passkey) obrigatória antes de prosseguir.",
                    false,
                ));
            }
            Ok((a, _resumo, false)) => (a, Via::Cookie),
            Err(crate::sessao_web::ErroAuthWeb::NaoAutenticado(m)) => {
                return Err(ErroApi::novo(401, "acesso.nao_autenticado", m, false));
            }
            Err(crate::sessao_web::ErroAuthWeb::Banco(e)) => {
                crate::util::registrar(&format!("erro interno na autenticação web (orq): {e}"));
                return Err(ErroApi::novo(
                    503,
                    "servico.indisponivel",
                    "Serviço temporariamente ocupado; tente novamente.",
                    true,
                ));
            }
        }
    } else {
        let v = via(cabecalhos);
        match srv.aut.autenticar(cabecalhos, consulta, par.0) {
            Ok(a) => (a, v),
            Err(m) => return Err(ErroApi::novo(401, "acesso.nao_autenticado", m, false)),
        }
    };

    // : a espera vai no `Retry-After`, como no filtro de `/api/v1` (a tela repete sozinha
    // a escrita com chave quando a espera é curta).
    if eh_mutacao(metodo)
        && let Err(espera) =
            srv.taxa
                .contar_com_espera(&ator.pessoa, "escrita", srv.cfg.limites.escritas_por_minuto)
    {
        return Err(crate::seguranca::muitos_em(
            "Escritas por minuto acima do limite.",
            espera,
        ));
    }

    Ok(ator_para_chamador(ator, modo))
}

/// Autentica chamador humano, ator de serviço ou token de nó (`x-orq-desktop-token`).
/// Quando autenticado via token de nó (ou `TipoAtor::Servico`), força `eh_ponte = true` e
/// `tela_com_login = false` (impedindo bypass de ações sensíveis que exigem sessão web humana).
pub async fn autenticar_humano_ou_ponte(
    st: &EstadoOrq,
    cabecalhos: &HeaderMap,
    consulta: Option<&str>,
    metodo: &Method,
    par: &Par,
) -> Result<ChamadorOrq, ErroApi> {
    if crate::autenticacao::parametro_proibido(consulta) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    if let Some(tok_val) = cabecalhos.get("x-orq-desktop-token") {
        let tok = tok_val.to_str().unwrap_or("");
        let ip = crate::seguranca::chave_ip(crate::seguranca::resolver_ip_cliente(
            &st.srv, par, cabecalhos,
        )?);
        let no = st
            .nucleo
            .autenticar_token_no(tok, &ip, agora_ms())
            .await
            .map_err(recusa_para_erro)?;
        // C-B1: o dono do nó é um e-mail do domínio; o `usuario` vem do registro dele
        // (`pessoa_identidades`), nunca do começo do e-mail.
        let mut ch = ChamadorOrq {
            pessoa_casca: no.email.clone(),
            email: no.email.clone(),
            nome: no.nome,
            usuario: String::new(),
            papel: Papel::Usuario,
            eh_admin: false,
            eh_ponte: true,
            tela_com_login: false,
            via: "ponte".to_owned(),
        };
        let ident = st
            .nucleo
            .areas_srv
            .resolver_identidade_sync(&no.email)
            .map_err(recusa_para_erro)?;
        if ident.usuario_confirmado {
            ch.usuario = ident.usuario;
        }
        return Ok(ch);
    }
    let mut ch = autenticar_ator_casca(&st.srv, cabecalhos, consulta, metodo, par).await?;
    resolver_chamador(st, &mut ch)?;
    Ok(ch)
}

/// Autentica estritamente um nó desktop pelo cabeçalho `x-orq-desktop-token`.
pub async fn autenticar_no_desktop(
    st: &EstadoOrq,
    cabecalhos: &HeaderMap,
    consulta: Option<&str>,
    par: &Par,
) -> Result<nucleo_redesenho::desktop::NoDesktop, ErroApi> {
    if crate::autenticacao::parametro_proibido(consulta) {
        return Err(ErroApi::novo(
            401,
            "acesso.nao_autenticado",
            crate::autenticacao::TOKEN_NA_URL,
            false,
        ));
    }
    let tok = cabecalhos
        .get("x-orq-desktop-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ErroApi::novo(
                401,
                "acesso.nao_autenticado",
                "Cabeçalho x-orq-desktop-token obrigatório.",
                false,
            )
        })?;
    let ip = crate::seguranca::chave_ip(crate::seguranca::resolver_ip_cliente(
        &st.srv, par, cabecalhos,
    )?);
    st.nucleo
        .autenticar_token_no(tok, &ip, agora_ms())
        .await
        .map_err(recusa_para_erro)
}

fn e_json(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"))
}

/// Middleware C-8 + resolução canônica de IP (`C3-04.1`) + formato único de erro (`S-44`)
/// para todas as rotas `/api/orq/*`.
async fn middleware_c8(
    State(st): State<EstadoOrq>,
    ConnectInfo(par): ConnectInfo<Par>,
    mut req: Request,
    next: Next,
) -> Response {
    let caminho_req = if req.uri().path() == "/mcp" {
        "/mcp".to_owned()
    } else {
        format!("/api/orq{}", req.uri().path())
    };
    let mut r = match crate::seguranca::resolver_ip_cliente(&st.srv, &par, req.headers()) {
        Ok(ip_cliente) => {
            req.extensions_mut()
                .insert(crate::seguranca::IpCliente(ip_cliente));
            next.run(req).await
        }
        Err(e) => e.into_response(),
    };
    if r.status().as_u16() >= 400 && !e_json(r.headers()) {
        let s = r.status().as_u16();
        let (codigo, mensagem) = match s {
            404 => ("recurso.nao_encontrado", "Rota desconhecida."),
            405 => (
                "pedido.metodo_nao_permitido",
                "Método não permitido nesta rota.",
            ),
            413 => ("pedido.grande_demais", "Corpo do pedido acima do limite."),
            415 => ("pedido.invalido", "Tipo de conteúdo não suportado."),
            500..=599 => ("servidor.interno", "Falha interna do servidor."),
            _ => ("pedido.invalido", "Pedido inválido."),
        };
        let status = if s == 422 { 400 } else { s };
        let mut nova = ErroApi::novo(status, codigo, mensagem, s >= 500).into_response();
        if let Some(a) = r.headers().get(header::ALLOW).cloned() {
            nova.headers_mut().insert(header::ALLOW, a);
        }
        r = nova;
    }
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(crate::seguranca::csp_da_rota_api(&caminho_req)),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Ok(v) = HeaderValue::from_str(&st.srv.ativos.versao) {
        h.insert("x-versao-ativos", v);
    }
    if st.srv.cfg.tls_consumo.is_some() {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(crate::web::HSTS),
        );
    }
    r
}

/// Monta o sub-roteador completo `/api/orq/*` (core, 5 redesenhados, nós e MCP).
pub fn rotas(srv: Arc<Srv>, nucleo: Arc<NucleoDominio>) -> Router {
    nucleo.conectar_avisos_sse(srv.avisos.clone());
    let st = EstadoOrq { srv, nucleo };
    let interno = Router::new()
        .merge(rotas_api::rotas())
        .merge(rotas_no::rotas())
        .merge(rotas_mcp::rotas())
        .layer(middleware::from_fn_with_state(st.clone(), middleware_c8))
        .with_state(st);
    Router::new().nest("/api/orq", interno)
}

/// Monta o endpoint Streamable HTTP `/mcp` na raiz do app, sem exigir cookie de sessão web.
pub fn rotas_mcp_raiz(srv: Arc<Srv>, nucleo: Arc<NucleoDominio>) -> Router {
    let st = EstadoOrq { srv, nucleo };
    rotas_mcp::rotas()
        .layer(middleware::from_fn_with_state(st.clone(), middleware_c8))
        .with_state(st)
}

/// Helper para extrair JSON validado ou devolver 400 limpo.
pub fn parsear_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ErroApi> {
    serde_json::from_slice(bytes).map_err(|_| {
        ErroApi::novo(
            400,
            "pedido.invalido",
            "Corpo JSON inválido ou malformado.",
            false,
        )
    })
}
