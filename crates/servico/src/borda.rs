//! Interface de borda: o que fica na frente do servidor e entrega os pedidos HTTPS a ele
//! (`docs/rede-e-borda.md` §5).
//!
//! - **Tipos** ([`TipoBorda`]): `cloudflare_tunel`, `cloudflare_proxy`, `proxy_proprio`,
//!   `tailscale`, `nenhuma`. O escolhido fica em `borda_config` (migração `101`).
//! - **Traço [`Borda`]**: `diagnosticar` e `planejar`, puros, para todos os tipos. Entram a
//!   configuração gravada e os [`Fatos`] do servidor (soquete do proxy, cabeçalho do IP, portão
//!   do Access, última auditoria de exposição, se há token da API); sai uma lista de itens
//!   `ok`/`aviso`/`erro`, cada um com o que fazer, e um plano em passos.
//! - **Sem token, o plano é um passo a passo** para seguir à mão. Com token (cofre, `076`), os passos
//!   da Cloudflare podem ir pela API ([`crate::borda_cloudflare`]); o que um plano aplicado fez vai
//!   para `borda_mudancas` ([`registrar_feitos`]) com o caminho para desfazer.
//! - **Rotas** (só administrador, matriz do C11): `GET /api/v1/rede/borda` (configuração,
//!   diagnóstico, plano e últimas mudanças) e `PUT /api/v1/config/rede/borda` (tipo e alvo, com
//!   `versao_base`; `409 borda.versao_divergente` se outra pessoa gravou antes). Gravar não mexe em
//!   nada fora do banco (`aplicacao` = só registro).
//!
//! Nada aqui chama a Cloudflare nem lê token: `token_api` é `false` até a fonte do cofre ser
//! ligada (o cliente da API já aceita uma fonte injetada).

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::Srv;
use crate::api::ErroApi;
use crate::borda_access::ModoAccess;
use crate::borda_cloudflare::{
    AlvoBorda, Feito, host_valido, id_cf_valido, nome_tunel_valido, origem_valida,
};
use crate::rede_aplicacao::{Aplicador, aplicacao};
use crate::seguranca::{Credencial, Identidade};

/// Rotas desta fatia (juntadas em `api_v1::rotas()`).
pub const ROTAS: &[(&str, &str)] = &[
    ("GET", "/api/v1/rede/borda"),
    ("PUT", "/api/v1/config/rede/borda"),
];

/// Nenhuma rota pública.
pub const ROTAS_PUBLICAS: &[(&str, &str)] = &[];

pub const ERRO_VERSAO_DIVERGENTE: &str = "borda.versao_divergente";
pub const ERRO_ENTRADA_INVALIDA: &str = "borda.entrada_invalida";

// ------------------------------------------------------------ tipos

/// O que fica na frente do servidor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoBorda {
    CloudflareTunel,
    CloudflareProxy,
    ProxyProprio,
    Tailscale,
    Nenhuma,
}

impl TipoBorda {
    pub const TODOS: [TipoBorda; 5] = [
        Self::CloudflareTunel,
        Self::CloudflareProxy,
        Self::ProxyProprio,
        Self::Tailscale,
        Self::Nenhuma,
    ];

    pub const fn nome(self) -> &'static str {
        match self {
            Self::CloudflareTunel => "cloudflare_tunel",
            Self::CloudflareProxy => "cloudflare_proxy",
            Self::ProxyProprio => "proxy_proprio",
            Self::Tailscale => "tailscale",
            Self::Nenhuma => "nenhuma",
        }
    }

    pub fn de_nome(s: &str) -> Option<Self> {
        Self::TODOS.into_iter().find(|t| t.nome() == s)
    }

    /// Rótulo para a tela.
    pub const fn rotulo(self) -> &'static str {
        match self {
            Self::CloudflareTunel => "Cloudflare com túnel",
            Self::CloudflareProxy => "Cloudflare com proxy (sem túnel)",
            Self::ProxyProprio => "Proxy próprio (Caddy, Nginx, outra CDN)",
            Self::Tailscale => "Rede privada (Tailscale ou VPN)",
            Self::Nenhuma => "Nenhuma (só laço ou TLS direto)",
        }
    }

    /// Os passos fora do servidor podem ir pela API (com token).
    pub const fn tem_api(self) -> bool {
        matches!(self, Self::CloudflareTunel | Self::CloudflareProxy)
    }
}

/// Gravidade de um item do diagnóstico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Nivel {
    Ok,
    Aviso,
    Erro,
}

/// Um item do diagnóstico: o que se viu e o que fazer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    pub codigo: &'static str,
    pub nivel: Nivel,
    pub texto: String,
    /// Vazio quando não há nada a fazer.
    pub fazer: String,
}

impl Item {
    fn ok(codigo: &'static str, texto: impl Into<String>) -> Self {
        Self {
            codigo,
            nivel: Nivel::Ok,
            texto: texto.into(),
            fazer: String::new(),
        }
    }
    fn aviso(codigo: &'static str, texto: impl Into<String>, fazer: impl Into<String>) -> Self {
        Self {
            codigo,
            nivel: Nivel::Aviso,
            texto: texto.into(),
            fazer: fazer.into(),
        }
    }
    fn erro(codigo: &'static str, texto: impl Into<String>, fazer: impl Into<String>) -> Self {
        Self {
            codigo,
            nivel: Nivel::Erro,
            texto: texto.into(),
            fazer: fazer.into(),
        }
    }
}

/// Onde um passo do plano acontece.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Onde {
    /// Na conta da Cloudflare (painel ou API).
    Cloudflare,
    /// No provedor de DNS, na CDN ou na VPN escolhida.
    Fora,
    /// Neste servidor (configuração, proxy local, firewall).
    Servidor,
}

/// Um passo do plano.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Passo {
    pub onde: Onde,
    pub texto: String,
    /// O produto pode fazer este passo pela API (só com token e tipo da Cloudflare). Sem isso, é
    /// para seguir à mão.
    pub pela_api: bool,
}

impl Passo {
    fn mao(onde: Onde, texto: impl Into<String>) -> Self {
        Self {
            onde,
            texto: texto.into(),
            pela_api: false,
        }
    }
    fn cloudflare(texto: impl Into<String>, f: &Fatos) -> Self {
        Self {
            onde: Onde::Cloudflare,
            texto: texto.into(),
            pela_api: f.token_api,
        }
    }
}

/// A linha de `borda_config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigBordaSalva {
    pub tipo: TipoBorda,
    pub host: Option<String>,
    pub conta: Option<String>,
    pub zona: Option<String>,
    pub nome_tunel: Option<String>,
    pub origem: Option<String>,
    pub app_access: Option<String>,
    pub versao: i64,
    pub atualizado_em: i64,
    pub atualizado_por: Option<String>,
}

impl Default for ConfigBordaSalva {
    fn default() -> Self {
        Self {
            tipo: TipoBorda::Nenhuma,
            host: None,
            conta: None,
            zona: None,
            nome_tunel: None,
            origem: None,
            app_access: None,
            versao: 0,
            atualizado_em: 0,
            atualizado_por: None,
        }
    }
}

impl ConfigBordaSalva {
    /// O alvo completo para o cliente da API, quando todos os campos estão gravados.
    pub fn alvo(&self) -> Option<AlvoBorda> {
        Some(AlvoBorda {
            conta: self.conta.clone()?,
            zona: self.zona.clone()?,
            host: self.host.clone()?,
            nome_tunel: self.nome_tunel.clone()?,
            origem: self.origem.clone()?,
            app_access: self.app_access.clone(),
        })
    }
}

/// O que o servidor sabe de si (lido da configuração e da última auditoria; nada externo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fatos {
    /// `[cadernos.ip_cliente] soquete_proxy` configurado.
    pub soquete_proxy: bool,
    /// Quantos UIDs podem falar pelo soquete.
    pub uids_proxy: usize,
    /// Cabeçalho do IP do cliente lido do proxy (`cf-connecting-ip`, `x-real-ip`, …).
    pub cabecalho: Option<String>,
    /// A lista de proxies confiáveis traz o laço (ignorado, com aviso).
    pub laco_na_lista: bool,
    /// Modo do portão do Access.
    pub access: ModoAccess,
    /// Domínio da equipe e AUD preenchidos.
    pub access_configurado: bool,
    /// Já houve auditoria de exposição.
    pub exposicao_verificada: bool,
    /// Escutas fora do laço na última auditoria (`tcp/0.0.0.0:22`).
    pub escutas: Vec<String>,
    /// Há token da API da Cloudflare disponível (cofre).
    pub token_api: bool,
}

impl Default for Fatos {
    fn default() -> Self {
        Self {
            soquete_proxy: false,
            uids_proxy: 0,
            cabecalho: None,
            laco_na_lista: false,
            access: ModoAccess::Desligado,
            access_configurado: false,
            exposicao_verificada: false,
            escutas: Vec::new(),
            token_api: false,
        }
    }
}

impl Fatos {
    fn soquete_ok(&self) -> bool {
        self.soquete_proxy && self.uids_proxy > 0
    }

    fn cabecalho_cf(&self) -> bool {
        self.cabecalho
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("cf-connecting-ip"))
    }

    fn lista_escutas(&self) -> String {
        self.escutas.join(", ")
    }

    /// Escutas cuja porta não está em `portas`.
    fn escutas_fora(&self, portas: &[u16]) -> Vec<&str> {
        self.escutas
            .iter()
            .filter(|c| {
                crate::rede_coletor::partes_da_chave(c).is_none_or(|(_, _, p)| !portas.contains(&p))
            })
            .map(String::as_str)
            .collect()
    }

    /// Escutas em todas as interfaces (`0.0.0.0` ou `::`).
    fn escutas_em_todas(&self) -> Vec<&str> {
        self.escutas
            .iter()
            .filter(|c| {
                crate::rede_coletor::partes_da_chave(c)
                    .is_some_and(|(_, e, _)| e == "0.0.0.0" || e == "[::]" || e == "::")
            })
            .map(String::as_str)
            .collect()
    }
}

/// O contrato de uma borda: diagnóstico e plano, puros.
pub trait Borda: Sync {
    fn tipo(&self) -> TipoBorda;
    fn diagnosticar(&self, c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item>;
    fn planejar(&self, c: &ConfigBordaSalva, f: &Fatos) -> Vec<Passo>;
}

/// A implementação de cada tipo.
pub fn borda(tipo: TipoBorda) -> &'static dyn Borda {
    match tipo {
        TipoBorda::CloudflareTunel => &CloudflareTunel,
        TipoBorda::CloudflareProxy => &CloudflareProxy,
        TipoBorda::ProxyProprio => &ProxyProprio,
        TipoBorda::Tailscale => &Tailscale,
        TipoBorda::Nenhuma => &Nenhuma,
    }
}

/// Diagnóstico completo: os itens comuns e os do tipo, do pior para o melhor (ordem estável).
pub fn diagnosticar(c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
    let mut itens = comuns(c, f);
    itens.extend(borda(c.tipo).diagnosticar(c, f));
    itens.sort_by_key(|i| std::cmp::Reverse(i.nivel));
    itens
}

pub fn planejar(c: &ConfigBordaSalva, f: &Fatos) -> Vec<Passo> {
    borda(c.tipo).planejar(c, f)
}

// ------------------------------------------------------------ itens comuns

const FAZER_SOQUETE: &str = "Em [cadernos.ip_cliente], configure soquete_proxy e uids_proxy com o \
                             usuário do proxy ou do cloudflared.";

fn comuns(c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
    let mut v = Vec::new();
    if f.laco_na_lista {
        v.push(Item::aviso(
            "ip_confiado_do_laco",
            "A lista de proxies confiáveis traz o laço local. Essa entrada é ignorada: qualquer \
             processo da máquina falaria pelo laço.",
            "Passe o proxy para o soquete (soquete_proxy e uids_proxy) e tire o laço da lista.",
        ));
    }
    if !f.exposicao_verificada {
        v.push(Item::aviso(
            "exposicao_nao_verificada",
            "Ainda não houve auditoria das portas abertas deste servidor.",
            "Em Rede › Exposição, toque em Verificar agora.",
        ));
    }
    if c.tipo.tem_api() && !f.token_api {
        v.push(Item::ok(
            "modo_orientar",
            "Sem token da Cloudflare: o plano é um passo a passo para seguir no painel.",
        ));
    }
    v
}

fn faltando(campos: &[(&'static str, bool)]) -> Option<Item> {
    let falta: Vec<&str> = campos
        .iter()
        .filter(|(_, tem)| !tem)
        .map(|(n, _)| *n)
        .collect();
    (!falta.is_empty()).then(|| {
        Item::erro(
            "alvo_incompleto",
            format!("Falta preencher: {}.", falta.join(", ")),
            "Preencha os campos da borda e grave.",
        )
    })
}

/// Itens do soquete e do cabeçalho para as bordas da Cloudflare.
fn ip_pela_cloudflare(f: &Fatos, v: &mut Vec<Item>) {
    if f.soquete_ok() {
        v.push(Item::ok(
            "soquete_proxy",
            "O proxy fala com o servidor pelo soquete, com o usuário conferido.",
        ));
    } else {
        v.push(Item::aviso(
            "sem_soquete_proxy",
            "O IP de quem acessa não chega ao servidor: a borda não fala pelo soquete do proxy.",
            FAZER_SOQUETE,
        ));
    }
    if !f.cabecalho_cf() {
        v.push(Item::aviso(
            "cabecalho_errado",
            "O servidor não lê o cabeçalho da Cloudflare com o IP de quem acessa.",
            "Em [cadernos.ip_cliente], ponha cabecalho = \"cf-connecting-ip\".",
        ));
    }
}

/// Itens do portão do Access para as bordas da Cloudflare.
fn access_na_cloudflare(f: &Fatos, origem_fechada: bool, v: &mut Vec<Item>) {
    match f.access {
        ModoAccess::Desligado => v.push(Item::aviso(
            "access_desligado",
            "O portão do Access está desligado: a tela de login fica visível para a internet.",
            "Crie a aplicação do Access para o host e ligue [cadernos.borda.access] em observar.",
        )),
        ModoAccess::Observar => v.push(Item::aviso(
            "access_observar",
            "O Access está em observar: conta os pedidos, não barra.",
            "Passe para exigir quando a contagem só mostrar aceitos e a origem estiver fechada.",
        )),
        ModoAccess::Exigir if !origem_fechada => v.push(Item::aviso(
            "access_exigir_origem_aberta",
            "O Access está em exigir, mas há portas abertas: quem fala direto com o servidor pula \
             a Cloudflare.",
            "Feche as escutas fora do laço.",
        )),
        ModoAccess::Exigir => v.push(Item::ok(
            "access_exigir",
            "O Access está em exigir, com a origem fechada.",
        )),
    }
    if f.access != ModoAccess::Desligado && !f.access_configurado {
        v.push(Item::erro(
            "access_sem_aud",
            "O portão do Access está ligado sem domínio da equipe ou AUD.",
            "Preencha equipe e aud em [cadernos.borda.access].",
        ));
    }
}

/// Fora da Cloudflare, o portão do Access não tem quem ponha o cabeçalho.
fn access_fora_da_cloudflare(f: &Fatos, v: &mut Vec<Item>) {
    match f.access {
        ModoAccess::Desligado => {}
        ModoAccess::Observar => v.push(Item::aviso(
            "access_sem_cloudflare",
            "O portão do Access está em observar, mas a borda não é da Cloudflare: todo pedido \
             conta como ausente.",
            "Desligue [cadernos.borda.access] ou mude a borda para a Cloudflare.",
        )),
        ModoAccess::Exigir => v.push(Item::erro(
            "access_sem_cloudflare",
            "O portão do Access está em exigir sem a Cloudflare na frente: todo pedido é barrado.",
            "Desligue [cadernos.borda.access] ou mude a borda para a Cloudflare.",
        )),
    }
}

fn mostrar(o: &Option<String>, padrao: &str) -> String {
    o.clone().unwrap_or_else(|| padrao.to_owned())
}

// ------------------------------------------------------------ cloudflare_tunel

pub struct CloudflareTunel;

impl Borda for CloudflareTunel {
    fn tipo(&self) -> TipoBorda {
        TipoBorda::CloudflareTunel
    }

    fn diagnosticar(&self, c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
        let mut v = Vec::new();
        let mut campos = vec![
            ("host", c.host.is_some()),
            ("nome do túnel", c.nome_tunel.is_some()),
            ("origem", c.origem.is_some()),
        ];
        if f.token_api {
            campos.push(("conta", c.conta.is_some()));
            campos.push(("zona", c.zona.is_some()));
        }
        v.extend(faltando(&campos));
        if let Some(o) = &c.origem
            && !o.starts_with("unix:")
        {
            v.push(Item::aviso(
                "origem_tcp",
                "O túnel entrega numa porta TCP local: qualquer processo da máquina fala com o \
                 servidor pelo mesmo caminho.",
                "Use a origem unix:<soquete_proxy>.",
            ));
        }
        ip_pela_cloudflare(f, &mut v);
        let fechada = f.exposicao_verificada && f.escutas.is_empty();
        if !f.escutas.is_empty() {
            v.push(Item::aviso(
                "origem_aberta",
                format!(
                    "Com túnel, nada precisa escutar fora do laço; hoje escutam: {}.",
                    f.lista_escutas()
                ),
                "Feche essas portas (a de emergência fica só para as origens dela).",
            ));
        } else if fechada {
            v.push(Item::ok(
                "origem_fechada",
                "Nada escuta fora do laço: só se chega ao servidor pelo túnel.",
            ));
        }
        access_na_cloudflare(f, fechada, &mut v);
        v
    }

    fn planejar(&self, c: &ConfigBordaSalva, f: &Fatos) -> Vec<Passo> {
        let host = mostrar(&c.host, "<host>");
        let nome = mostrar(&c.nome_tunel, "<nome do túnel>");
        let origem = mostrar(&c.origem, "unix:<soquete do proxy>");
        let mut p = vec![
            Passo::cloudflare(
                format!("Crie o túnel \"{nome}\" na conta da Cloudflare."),
                f,
            ),
            Passo::cloudflare(
                format!("Na configuração do túnel, mande {host} para {origem} e o resto para 404."),
                f,
            ),
            Passo::cloudflare(
                format!("Crie o CNAME de {host} para o túnel, com proxy ligado."),
                f,
            ),
            Passo::mao(
                Onde::Servidor,
                "Instale o cloudflared e rode o túnel com o token do conector, guardado em \
                 arquivo só do root (0600).",
            ),
        ];
        if !f.soquete_ok() || !f.cabecalho_cf() {
            p.push(Passo::mao(
                Onde::Servidor,
                "Em [cadernos.ip_cliente], configure soquete_proxy, uids_proxy (usuário do \
                 cloudflared) e cabecalho = \"cf-connecting-ip\".",
            ));
        }
        if let Some(app) = &c.app_access {
            p.push(Passo::cloudflare(
                format!("Crie a aplicação do Access \"{app}\" para {host} e anote o AUD."),
                f,
            ));
        }
        if f.access == ModoAccess::Desligado || !f.access_configurado {
            p.push(Passo::mao(
                Onde::Servidor,
                "Em [cadernos.borda.access], ponha a equipe, o AUD e modo = \"observar\".",
            ));
        }
        if !f.escutas.is_empty() {
            p.push(Passo::mao(
                Onde::Servidor,
                format!("Feche as escutas fora do laço: {}.", f.lista_escutas()),
            ));
        }
        p
    }
}

// ------------------------------------------------------------ cloudflare_proxy

pub struct CloudflareProxy;

impl Borda for CloudflareProxy {
    fn tipo(&self) -> TipoBorda {
        TipoBorda::CloudflareProxy
    }

    fn diagnosticar(&self, c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
        let mut v = Vec::new();
        let mut campos = vec![("host", c.host.is_some())];
        if f.token_api {
            campos.push(("zona", c.zona.is_some()));
        }
        v.extend(faltando(&campos));
        ip_pela_cloudflare(f, &mut v);
        let alem = f.escutas_fora(&[80, 443]);
        if !alem.is_empty() {
            v.push(Item::aviso(
                "portas_alem_da_web",
                format!(
                    "Além de 80 e 443, escutam fora do laço: {}.",
                    alem.join(", ")
                ),
                "Feche essas portas (a de emergência fica só para as origens dela).",
            ));
        }
        v.push(Item::aviso(
            "aop_nao_conferido",
            "Este servidor não confere se a porta 443 só aceita a Cloudflare.",
            "Ligue o Authenticated Origin Pulls por zona ou por nome (não o global) e limite a \
             443 às faixas da Cloudflare.",
        ));
        access_na_cloudflare(f, false, &mut v);
        v
    }

    fn planejar(&self, c: &ConfigBordaSalva, f: &Fatos) -> Vec<Passo> {
        let host = mostrar(&c.host, "<host>");
        let mut p = vec![
            Passo::cloudflare(
                format!("Aponte {host} para o IP deste servidor, com proxy ligado."),
                f,
            ),
            Passo::mao(
                Onde::Cloudflare,
                "Emita o certificado de origem e ligue o Authenticated Origin Pulls por zona ou \
                 por nome.",
            ),
            Passo::mao(
                Onde::Servidor,
                "No proxy local (Caddy ou Nginx), aceite a 443 só das faixas da Cloudflare, com o \
                 certificado de cliente dela, e fale com o servidor pelo soquete do proxy.",
            ),
        ];
        if !f.soquete_ok() || !f.cabecalho_cf() {
            p.push(Passo::mao(
                Onde::Servidor,
                "Em [cadernos.ip_cliente], configure soquete_proxy, uids_proxy (usuário do proxy \
                 local) e cabecalho = \"cf-connecting-ip\".",
            ));
        }
        if let Some(app) = &c.app_access {
            p.push(Passo::cloudflare(
                format!("Crie a aplicação do Access \"{app}\" para {host} e anote o AUD."),
                f,
            ));
        }
        let alem = f.escutas_fora(&[80, 443]);
        if !alem.is_empty() {
            p.push(Passo::mao(
                Onde::Servidor,
                format!("Feche as escutas além da web: {}.", alem.join(", ")),
            ));
        }
        p
    }
}

// ------------------------------------------------------------ proxy_proprio

pub struct ProxyProprio;

impl Borda for ProxyProprio {
    fn tipo(&self) -> TipoBorda {
        TipoBorda::ProxyProprio
    }

    fn diagnosticar(&self, _c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
        let mut v = Vec::new();
        if f.soquete_ok() {
            v.push(Item::ok(
                "soquete_proxy",
                "O proxy fala com o servidor pelo soquete, com o usuário conferido.",
            ));
        } else {
            v.push(Item::aviso(
                "sem_soquete_proxy",
                "O proxy não fala pelo soquete: o IP de quem acessa se perde.",
                FAZER_SOQUETE,
            ));
        }
        if f.cabecalho.is_none() {
            v.push(Item::aviso(
                "sem_cabecalho",
                "O servidor não lê o IP de quem acessa de nenhum cabeçalho: todos aparecem com o \
                 IP do proxy.",
                "Em [cadernos.ip_cliente], ponha o cabeçalho que o proxy repassa (x-real-ip, por \
                 exemplo).",
            ));
        }
        let alem = f.escutas_fora(&[80, 443]);
        if !alem.is_empty() {
            v.push(Item::aviso(
                "portas_alem_da_web",
                format!(
                    "Além de 80 e 443, escutam fora do laço: {}.",
                    alem.join(", ")
                ),
                "Confira se cada uma precisa estar aberta.",
            ));
        }
        access_fora_da_cloudflare(f, &mut v);
        v
    }

    fn planejar(&self, _c: &ConfigBordaSalva, f: &Fatos) -> Vec<Passo> {
        let mut p = vec![Passo::mao(
            Onde::Servidor,
            "No proxy, termine o TLS na 443 e fale com o servidor pelo soquete do proxy, \
             repassando o IP de quem acessa num cabeçalho só.",
        )];
        if !f.soquete_ok() || f.cabecalho.is_none() {
            p.push(Passo::mao(
                Onde::Servidor,
                "Em [cadernos.ip_cliente], configure soquete_proxy, uids_proxy (usuário do proxy) \
                 e o cabeçalho que ele repassa.",
            ));
        }
        let alem = f.escutas_fora(&[80, 443]);
        if !alem.is_empty() {
            p.push(Passo::mao(
                Onde::Servidor,
                format!("Feche as escutas além da web: {}.", alem.join(", ")),
            ));
        }
        p
    }
}

// ------------------------------------------------------------ tailscale

pub struct Tailscale;

impl Borda for Tailscale {
    fn tipo(&self) -> TipoBorda {
        TipoBorda::Tailscale
    }

    fn diagnosticar(&self, _c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
        let mut v = Vec::new();
        if f.cabecalho.is_some() {
            v.push(Item::aviso(
                "cabecalho_sem_proxy",
                "Na rede privada não há proxy: o IP é o de quem conecta, e o cabeçalho configurado \
                 não precisa ser lido.",
                "Tire o cabecalho de [cadernos.ip_cliente].",
            ));
        }
        let todas = f.escutas_em_todas();
        if !todas.is_empty() {
            v.push(Item::aviso(
                "escuta_em_todas",
                format!(
                    "Escutam em todas as interfaces, não só na da rede privada: {}.",
                    todas.join(", ")
                ),
                "Faça cada serviço escutar só no endereço da rede privada.",
            ));
        } else if f.exposicao_verificada {
            v.push(Item::ok(
                "so_na_rede_privada",
                "Nenhuma escuta em todas as interfaces.",
            ));
        }
        access_fora_da_cloudflare(f, &mut v);
        v
    }

    fn planejar(&self, _c: &ConfigBordaSalva, f: &Fatos) -> Vec<Passo> {
        let mut p = vec![
            Passo::mao(
                Onde::Fora,
                "Ponha este servidor e os aparelhos de quem usa na mesma rede privada.",
            ),
            Passo::mao(
                Onde::Servidor,
                "Faça o portal escutar só no endereço da rede privada.",
            ),
        ];
        let todas = f.escutas_em_todas();
        if !todas.is_empty() {
            p.push(Passo::mao(
                Onde::Servidor,
                format!(
                    "Tire das interfaces públicas as escutas: {}.",
                    todas.join(", ")
                ),
            ));
        }
        p
    }
}

// ------------------------------------------------------------ nenhuma

pub struct Nenhuma;

impl Borda for Nenhuma {
    fn tipo(&self) -> TipoBorda {
        TipoBorda::Nenhuma
    }

    fn diagnosticar(&self, _c: &ConfigBordaSalva, f: &Fatos) -> Vec<Item> {
        let mut v = Vec::new();
        if !f.escutas.is_empty() {
            v.push(Item::aviso(
                "escutas_fora_do_laco",
                format!(
                    "Sem borda, estas portas recebem direto da rede: {}.",
                    f.lista_escutas()
                ),
                "Escolha uma borda ou confira se cada porta precisa estar aberta.",
            ));
        } else if f.exposicao_verificada {
            v.push(Item::ok(
                "so_laco",
                "Nada escuta fora do laço: o portal só responde nesta máquina.",
            ));
        }
        if f.cabecalho.is_some() || f.soquete_proxy {
            v.push(Item::aviso(
                "proxy_sem_borda",
                "Há proxy configurado em [cadernos.ip_cliente], mas a borda está como nenhuma.",
                "Escolha o tipo de borda que está na frente do servidor.",
            ));
        }
        access_fora_da_cloudflare(f, &mut v);
        v
    }

    fn planejar(&self, _c: &ConfigBordaSalva, _f: &Fatos) -> Vec<Passo> {
        vec![Passo::mao(
            Onde::Servidor,
            "Sem borda, o portal só responde no laço ou no TLS direto. Escolha um tipo para ver o \
             passo a passo.",
        )]
    }
}

// ------------------------------------------------------------ banco

type LinhaConfig = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
    i64,
    Option<String>,
);

fn de_linha(l: LinhaConfig) -> ConfigBordaSalva {
    ConfigBordaSalva {
        // O CHECK da tabela só aceita os cinco nomes.
        tipo: TipoBorda::de_nome(&l.0).unwrap_or(TipoBorda::Nenhuma),
        host: l.1,
        conta: l.2,
        zona: l.3,
        nome_tunel: l.4,
        origem: l.5,
        app_access: l.6,
        versao: l.7,
        atualizado_em: l.8,
        atualizado_por: l.9,
    }
}

const SELECT_CONFIG: &str = "SELECT tipo, host, conta, zona, nome_tunel, origem, app_access, \
                             versao, atualizado_em, atualizado_por FROM borda_config WHERE id = 1";

pub async fn ler_config(pool: &SqlitePool) -> Result<ConfigBordaSalva, sqlx::Error> {
    let l: Option<LinhaConfig> = sqlx::query_as(SELECT_CONFIG).fetch_optional(pool).await?;
    Ok(l.map(de_linha).unwrap_or_default())
}

/// O que a tela grava.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EntradaConfig {
    pub tipo: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub conta: Option<String>,
    #[serde(default)]
    pub zona: Option<String>,
    #[serde(default)]
    pub nome_tunel: Option<String>,
    #[serde(default)]
    pub origem: Option<String>,
    #[serde(default)]
    pub app_access: Option<String>,
    pub versao_base: i64,
}

fn limpo(o: &Option<String>) -> Option<String> {
    o.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

impl EntradaConfig {
    /// Confere e normaliza (vazio vira ausente; host sem esquema/barra final, conta, zona e
    /// nome do túnel em minúsculas; origem aceita `unix:///` e `http://localhost:<porta>`).
    /// Os campos da Cloudflare só valem nos tipos da Cloudflare: nos outros, são apagados.
    pub fn normalizar(&self) -> Result<ConfigBordaSalva, String> {
        let tipo = TipoBorda::de_nome(self.tipo.trim())
            .ok_or_else(|| "Tipo de borda desconhecido.".to_owned())?;
        let minusc = |o: &Option<String>| limpo(o).map(|s| s.to_ascii_lowercase());
        let host_norm = minusc(&self.host).map(|h| {
            let sem_esq = h
                .strip_prefix("https://")
                .or_else(|| h.strip_prefix("http://"))
                .unwrap_or(&h);
            sem_esq
                .split('/')
                .next()
                .unwrap_or(sem_esq)
                .trim_end_matches('.')
                .to_owned()
        });
        let origem_norm = limpo(&self.origem).map(|o| {
            if let Some(rest) = o.strip_prefix("unix:///") {
                format!("unix:/{rest}")
            } else if let Some(porta) = o.strip_prefix("http://localhost:") {
                format!("http://127.0.0.1:{porta}")
            } else {
                o
            }
        });
        let mut c = ConfigBordaSalva {
            tipo,
            host: host_norm,
            conta: minusc(&self.conta),
            zona: minusc(&self.zona),
            nome_tunel: minusc(&self.nome_tunel),
            origem: origem_norm,
            app_access: limpo(&self.app_access),
            ..ConfigBordaSalva::default()
        };
        if !tipo.tem_api() {
            c.host = None;
            c.conta = None;
            c.zona = None;
            c.nome_tunel = None;
            c.origem = None;
            c.app_access = None;
        }
        if let Some(h) = &c.host
            && !host_valido(h)
        {
            return Err("Host público inválido (letras, números, hífen e domínio).".to_owned());
        }
        for id in [&c.conta, &c.zona].into_iter().flatten() {
            if !id_cf_valido(id) {
                return Err("Conta e zona são identificadores de 32 hexadecimais.".to_owned());
            }
        }
        if let Some(n) = &c.nome_tunel
            && !nome_tunel_valido(n)
        {
            return Err("Nome do túnel: até 64 caracteres [a-z0-9-].".to_owned());
        }
        if let Some(o) = &c.origem
            && (!origem_valida(o) || o.len() > 120)
        {
            return Err("Origem deve ser unix:/caminho ou http://127.0.0.1:<porta>.".to_owned());
        }
        if let Some(a) = &c.app_access
            && (a.chars().count() > 100 || a.chars().any(char::is_control))
        {
            return Err("Nome da aplicação do Access: até 100 caracteres.".to_owned());
        }
        Ok(c)
    }
}

/// Grava se `versao_base` ainda é a versão gravada. `None`: outra pessoa gravou antes.
pub async fn gravar_config(
    pool: &SqlitePool,
    c: &ConfigBordaSalva,
    versao_base: i64,
    quem: &str,
    agora_s: i64,
) -> Result<Option<ConfigBordaSalva>, sqlx::Error> {
    sqlx::query(
        "INSERT OR IGNORE INTO borda_config (id, tipo, versao, atualizado_em) \
         VALUES (1, 'nenhuma', 0, 0)",
    )
    .execute(pool)
    .await?;
    let r = sqlx::query(
        "UPDATE borda_config SET tipo = ?1, host = ?2, conta = ?3, zona = ?4, nome_tunel = ?5, \
         origem = ?6, app_access = ?7, versao = versao + 1, atualizado_em = ?8, \
         atualizado_por = ?9 WHERE id = 1 AND versao = ?10",
    )
    .bind(c.tipo.nome())
    .bind(&c.host)
    .bind(&c.conta)
    .bind(&c.zona)
    .bind(&c.nome_tunel)
    .bind(&c.origem)
    .bind(&c.app_access)
    .bind(agora_s)
    .bind(quem)
    .bind(versao_base)
    .execute(pool)
    .await?;
    if r.rows_affected() == 0 {
        return Ok(None);
    }
    ler_config(pool).await.map(Some)
}

/// Uma linha de `borda_mudancas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinhaMudanca {
    pub id: String,
    pub plano_id: String,
    pub ordem: i64,
    pub descricao: String,
    pub criado_ref: Option<String>,
    pub pode_desfazer: bool,
    pub estado: String,
    pub quem: String,
    pub criado_em: i64,
    pub desfeita_em: Option<i64>,
}

/// Grava, numa transação, o que um plano aplicado fez (na ordem). Devolve os ids.
pub async fn registrar_feitos(
    pool: &SqlitePool,
    plano_id: &str,
    quem: &str,
    feitos: &[Feito],
    agora_s: i64,
) -> Result<Vec<String>, String> {
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let mut ids = Vec::with_capacity(feitos.len());
    for (ordem, f) in feitos.iter().enumerate() {
        let id = crate::util::novo_id("bm")?;
        let (metodo, caminho) = match &f.desfazer {
            Some((m, c)) => (Some(*m), Some(c.as_str())),
            None => (None, None),
        };
        let descricao: String = f.descricao.chars().take(500).collect();
        sqlx::query(
            "INSERT INTO borda_mudancas (id, plano_id, ordem, provedor, descricao, criado_ref, \
             desfazer_metodo, desfazer_caminho, quem, criado_em) \
             VALUES (?1, ?2, ?3, 'cloudflare', ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&id)
        .bind(plano_id)
        .bind(i64::try_from(ordem).unwrap_or(i64::MAX))
        .bind(&descricao)
        .bind(&f.criado)
        .bind(metodo)
        .bind(caminho)
        .bind(quem)
        .bind(agora_s)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        ids.push(id);
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(ids)
}

/// O passo de desfazer de uma mudança ainda não desfeita, para [`crate::borda_cloudflare::ClienteCloudflare::desfazer`].
pub async fn passo_de_desfazer(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<(&'static str, String)>, sqlx::Error> {
    let l: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT desfazer_metodo, desfazer_caminho FROM borda_mudancas \
         WHERE id = ?1 AND estado <> 'desfeita'",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(match l {
        Some((Some(m), Some(c))) if m == "DELETE" => Some(("DELETE", c)),
        _ => None,
    })
}

/// Marca o resultado de desfazer uma mudança. `false` se ela já estava desfeita ou não existe.
pub async fn marcar_desfazer(
    pool: &SqlitePool,
    id: &str,
    ok: bool,
    agora_s: i64,
) -> Result<bool, sqlx::Error> {
    let r = if ok {
        sqlx::query(
            "UPDATE borda_mudancas SET estado = 'desfeita', desfeita_em = ?2 \
             WHERE id = ?1 AND estado <> 'desfeita'",
        )
        .bind(id)
        .bind(agora_s)
        .execute(pool)
        .await?
    } else {
        sqlx::query(
            "UPDATE borda_mudancas SET estado = 'falha_desfazer' \
             WHERE id = ?1 AND estado = 'aplicada'",
        )
        .bind(id)
        .execute(pool)
        .await?
    };
    Ok(r.rows_affected() > 0)
}

pub async fn listar_mudancas(
    pool: &SqlitePool,
    limite: u32,
) -> Result<Vec<LinhaMudanca>, sqlx::Error> {
    type Linha = (
        String,
        String,
        i64,
        String,
        Option<String>,
        bool,
        String,
        String,
        i64,
        Option<i64>,
    );
    let linhas: Vec<Linha> = sqlx::query_as(
        "SELECT id, plano_id, ordem, descricao, criado_ref, \
         (desfazer_metodo IS NOT NULL) AS pode_desfazer, estado, quem, criado_em, desfeita_em \
         FROM borda_mudancas ORDER BY criado_em DESC, plano_id, ordem LIMIT ?1",
    )
    .bind(i64::from(limite.min(200)))
    .fetch_all(pool)
    .await?;
    Ok(linhas
        .into_iter()
        .map(|l| LinhaMudanca {
            id: l.0,
            plano_id: l.1,
            ordem: l.2,
            descricao: l.3,
            criado_ref: l.4,
            pode_desfazer: l.5,
            estado: l.6,
            quem: l.7,
            criado_em: l.8,
            desfeita_em: l.9,
        })
        .collect())
}

// ------------------------------------------------------------ rotas

pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/rede/borda", get(ler))
        .route("/api/v1/config/rede/borda", put(gravar))
}

fn agora_s() -> i64 {
    crate::i2_comum::agora_ms() / 1000
}

fn nome_modo(m: ModoAccess) -> &'static str {
    match m {
        ModoAccess::Desligado => "desligado",
        ModoAccess::Observar => "observar",
        ModoAccess::Exigir => "exigir",
    }
}

async fn tem_token_cloudflare(pool: &SqlitePool) -> bool {
    if std::env::var("CLOUDFLARE_API_TOKEN")
        .or_else(|_| std::env::var("CF_API_TOKEN"))
        .is_ok_and(|v| !v.trim().is_empty())
    {
        return true;
    }
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM chaves_cofre \
          WHERE upper(nome) IN ('CLOUDFLARE_API_TOKEN', 'CF_API_TOKEN', 'CLOUDFLARE_TOKEN') \
            AND escopo IN ('time', 'restrito', 'pessoal') \
          LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .is_some()
}

/// Os fatos deste servidor: configuração carregada e última auditoria de exposição.
async fn fatos(srv: &Srv, nucleo: &crate::nucleo::NucleoDominio) -> Result<Fatos, ErroApi> {
    let ip = &srv.cfg.cadernos.ip_cliente;
    let access = &srv.cfg.cadernos.borda.access;
    let (verificado_em, itens) = nucleo
        .c11
        .listar_ultima_exposicao()
        .await
        .map_err(crate::i2_comum::erro_c11)?;
    let token_api = tem_token_cloudflare(nucleo.c11.pool_nucleo()).await;
    Ok(Fatos {
        soquete_proxy: ip.soquete_proxy.is_some(),
        uids_proxy: ip.uids_proxy.len(),
        cabecalho: ip.cabecalho.clone(),
        laco_na_lista: !ip.avisos().is_empty(),
        access: access.modo,
        access_configurado: !access.equipe.is_empty() && !access.aud.is_empty(),
        exposicao_verificada: verificado_em.is_some(),
        escutas: itens.into_iter().map(|i| i.item_chave).collect(),
        token_api,
    })
}

fn servidor_resumo(srv: &Srv) -> Value {
    let ip = &srv.cfg.cadernos.ip_cliente;
    let access = &srv.cfg.cadernos.borda.access;
    json!({
        "soquete_proxy": ip.soquete_proxy.as_ref().map(|p| p.display().to_string()),
        "cabecalho": ip.cabecalho,
        "uids_proxy": ip.uids_proxy,
        "proxies_confiaveis": ip.proxies_confiaveis.len(),
        "access_equipe_configurada": !access.equipe.is_empty(),
        "access_aud_configurado": !access.aud.is_empty(),
    })
}

fn erro_sqlx(oque: &str, e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("borda: {oque}: {e}"))
}

fn tipos_json() -> Value {
    Value::Array(
        TipoBorda::TODOS
            .iter()
            .map(|t| json!({ "tipo": t.nome(), "rotulo": t.rotulo(), "tem_api": t.tem_api() }))
            .collect(),
    )
}

fn visao(c: &ConfigBordaSalva, f: &Fatos) -> Value {
    let itens = diagnosticar(c, f);
    let pior = itens.iter().map(|i| i.nivel).max().unwrap_or(Nivel::Ok);
    json!({
        "config": c,
        "diagnostico": { "pior": pior, "itens": itens },
        "plano": planejar(c, f),
        "token_api": f.token_api,
        "access": { "modo": nome_modo(f.access), "configurado": f.access_configurado },
    })
}

fn juntar(mut a: Value, b: Value) -> Value {
    if let (Some(a), Value::Object(b)) = (a.as_object_mut(), b) {
        a.extend(b);
    }
    a
}

async fn ler(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
) -> Response {
    let r = async {
        let (nucleo, _) = crate::c11_rede::exigir_admin_rede(&srv, &ident, &cred, None).await?;
        let pool = nucleo.c11.pool_nucleo();
        let c = ler_config(pool)
            .await
            .map_err(|e| erro_sqlx("ler borda_config", e))?;
        let f = fatos(&srv, &nucleo).await?;
        let mudancas = listar_mudancas(pool, 50)
            .await
            .map_err(|e| erro_sqlx("ler borda_mudancas", e))?;
        let contagem = srv.borda_access.contagem();
        Ok::<Value, ErroApi>(juntar(
            json!({ "ok": true, "tipos": tipos_json(), "mudancas": mudancas,
                    "access_contagem": contagem, "servidor": servidor_resumo(&srv) }),
            visao(&c, &f),
        ))
    }
    .await;
    match r {
        Ok(v) => (StatusCode::OK, axum::Json(v)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn gravar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Response {
    let r = async {
        let (nucleo, pessoa) =
            crate::c11_rede::exigir_admin_rede(&srv, &ident, &cred, Some(&cab)).await?;
        let entrada: EntradaConfig = crate::i2_comum::json_corpo(&corpo)?;
        let c = entrada
            .normalizar()
            .map_err(|m| ErroApi::novo(400, ERRO_ENTRADA_INVALIDA, &m, false))?;
        let pool = nucleo.c11.pool_nucleo();
        let Some(gravada) = gravar_config(pool, &c, entrada.versao_base, &pessoa, agora_s())
            .await
            .map_err(|e| erro_sqlx("gravar borda_config", e))?
        else {
            let atual = ler_config(pool)
                .await
                .map_err(|e| erro_sqlx("ler borda_config", e))?;
            return Err(ErroApi::novo(
                409,
                ERRO_VERSAO_DIVERGENTE,
                "Outra pessoa gravou a borda antes. Recarregue e tente de novo.",
                false,
            )
            .com_detalhes(json!({ "versao_atual": atual.versao })));
        };
        let _ = nucleo
            .c11
            .registrar_auditoria(
                &pessoa,
                "rede.borda",
                "borda_gravar",
                gravada.tipo.nome(),
                &format!(
                    "v{} host={}",
                    gravada.versao,
                    gravada.host.as_deref().unwrap_or("-")
                ),
                agora_s(),
            )
            .await;
        let f = fatos(&srv, &nucleo).await?;
        let mudancas = listar_mudancas(pool, 50)
            .await
            .map_err(|e| erro_sqlx("ler borda_mudancas", e))?;
        let contagem = srv.borda_access.contagem();
        Ok::<Value, ErroApi>(juntar(
            json!({
                "ok": true,
                "aplicacao": aplicacao(&[Aplicador::SoRegistro]),
                "tipos": tipos_json(),
                "mudancas": mudancas,
                "access_contagem": contagem,
                "servidor": servidor_resumo(&srv),
            }),
            visao(&gravada, &f),
        ))
    }
    .await;
    match r {
        Ok(v) => (StatusCode::OK, axum::Json(v)).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    fn cfg(tipo: TipoBorda) -> ConfigBordaSalva {
        ConfigBordaSalva {
            tipo,
            ..ConfigBordaSalva::default()
        }
    }

    fn tunel_completo() -> ConfigBordaSalva {
        ConfigBordaSalva {
            tipo: TipoBorda::CloudflareTunel,
            host: Some("portal.exemplo.com".into()),
            nome_tunel: Some("portal".into()),
            origem: Some("unix:/run/orq/proxy.sock".into()),
            app_access: Some("Portal".into()),
            ..ConfigBordaSalva::default()
        }
    }

    fn fatos_bons() -> Fatos {
        Fatos {
            soquete_proxy: true,
            uids_proxy: 1,
            cabecalho: Some("cf-connecting-ip".into()),
            access: ModoAccess::Exigir,
            access_configurado: true,
            exposicao_verificada: true,
            ..Fatos::default()
        }
    }

    fn codigos(v: &[Item]) -> Vec<&'static str> {
        v.iter().map(|i| i.codigo).collect()
    }

    #[test]
    fn todo_tipo_vai_e_volta_pelo_nome_e_tem_diagnostico_e_plano() {
        for t in TipoBorda::TODOS {
            assert_eq!(TipoBorda::de_nome(t.nome()), Some(t));
            assert_eq!(borda(t).tipo(), t);
            let c = cfg(t);
            let f = Fatos::default();
            assert!(!diagnosticar(&c, &f).is_empty(), "{t:?}");
            assert!(!planejar(&c, &f).is_empty(), "{t:?}");
        }
        assert_eq!(TipoBorda::de_nome("outra"), None);
    }

    #[test]
    fn tunel_bem_montado_so_tem_itens_ok_e_o_modo_orientar() {
        let d = diagnosticar(&tunel_completo(), &fatos_bons());
        assert!(d.iter().all(|i| i.nivel == Nivel::Ok), "{d:?}");
        assert_eq!(
            codigos(&d),
            vec![
                "modo_orientar",
                "soquete_proxy",
                "origem_fechada",
                "access_exigir"
            ]
        );
    }

    #[test]
    fn tunel_sem_token_vira_passo_a_passo_e_com_token_vai_pela_api() {
        let c = tunel_completo();
        let sem = planejar(&c, &fatos_bons());
        assert!(sem.iter().all(|p| !p.pela_api));
        assert!(sem[0].texto.contains("\"portal\""));
        assert!(sem[1].texto.contains("portal.exemplo.com"));
        assert!(sem[1].texto.contains("unix:/run/orq/proxy.sock"));
        let com = planejar(
            &c,
            &Fatos {
                token_api: true,
                ..fatos_bons()
            },
        );
        let na_cf: Vec<bool> = com
            .iter()
            .filter(|p| p.onde == Onde::Cloudflare)
            .map(|p| p.pela_api)
            .collect();
        assert!(!na_cf.is_empty() && na_cf.iter().all(|b| *b));
        // O que é no servidor nunca vai pela API.
        assert!(
            com.iter()
                .filter(|p| p.onde == Onde::Servidor)
                .all(|p| !p.pela_api)
        );
    }

    #[test]
    fn tunel_incompleto_origem_tcp_e_portas_abertas_aparecem() {
        let c = ConfigBordaSalva {
            origem: Some("http://127.0.0.1:8080".into()),
            host: None,
            ..tunel_completo()
        };
        let f = Fatos {
            escutas: vec!["tcp/0.0.0.0:22".into(), "tcp/[::]:8080".into()],
            laco_na_lista: true,
            ..fatos_bons()
        };
        let d = diagnosticar(&c, &f);
        let cs = codigos(&d);
        assert_eq!(d[0].codigo, "alvo_incompleto", "erro vem primeiro: {cs:?}");
        assert!(d[0].texto.contains("host"));
        for esperado in [
            "origem_tcp",
            "origem_aberta",
            "access_exigir_origem_aberta",
            "ip_confiado_do_laco",
        ] {
            assert!(cs.contains(&esperado), "{esperado}: {cs:?}");
        }
        let p = planejar(&c, &f);
        assert!(p.last().unwrap().texto.contains("tcp/0.0.0.0:22"));
        assert!(p[0].texto.contains("\"portal\""));
        assert!(p[1].texto.contains("<host>"));
    }

    #[test]
    fn access_ligado_sem_cloudflare_barra_todo_mundo() {
        for t in [
            TipoBorda::Nenhuma,
            TipoBorda::ProxyProprio,
            TipoBorda::Tailscale,
        ] {
            let d = diagnosticar(&cfg(t), &fatos_bons());
            assert_eq!(d[0].codigo, "access_sem_cloudflare", "{t:?}: {d:?}");
            assert_eq!(d[0].nivel, Nivel::Erro);
        }
    }

    #[test]
    fn proxy_da_cloudflare_avisa_que_o_aop_nao_e_conferido_e_portas_alem_da_web() {
        let c = ConfigBordaSalva {
            tipo: TipoBorda::CloudflareProxy,
            host: Some("portal.exemplo.com".into()),
            ..ConfigBordaSalva::default()
        };
        let f = Fatos {
            escutas: vec!["tcp/0.0.0.0:443".into(), "tcp/0.0.0.0:5432".into()],
            ..fatos_bons()
        };
        let d = diagnosticar(&c, &f);
        let cs = codigos(&d);
        assert!(cs.contains(&"aop_nao_conferido"));
        let alem = d.iter().find(|i| i.codigo == "portas_alem_da_web").unwrap();
        assert!(alem.texto.contains("5432") && !alem.texto.contains(":443"));
        // Com a 443 aberta, exigir não conta como origem fechada.
        assert!(cs.contains(&"access_exigir_origem_aberta"));
    }

    #[test]
    fn tailscale_acusa_escuta_em_todas_as_interfaces() {
        let f = Fatos {
            access: ModoAccess::Desligado,
            cabecalho: None,
            escutas: vec!["tcp/100.64.0.5:443".into(), "tcp/[::]:22".into()],
            ..fatos_bons()
        };
        let d = diagnosticar(&cfg(TipoBorda::Tailscale), &f);
        let todas = d.iter().find(|i| i.codigo == "escuta_em_todas").unwrap();
        assert!(todas.texto.contains("tcp/[::]:22"));
        assert!(!todas.texto.contains("100.64.0.5"));
    }

    #[test]
    fn entrada_normaliza_e_recusa_fora_do_formato() {
        let e = EntradaConfig {
            tipo: "cloudflare_tunel".into(),
            host: Some(" Portal.Exemplo.com ".into()),
            conta: Some("0123456789ABCDEF0123456789abcdef".into()),
            zona: Some(String::new()),
            nome_tunel: Some("portal".into()),
            origem: Some("unix:/run/orq/proxy.sock".into()),
            app_access: None,
            versao_base: 0,
        };
        let c = e.normalizar().unwrap();
        assert_eq!(c.host.as_deref(), Some("portal.exemplo.com"));
        assert_eq!(c.conta.as_deref(), Some("0123456789abcdef0123456789abcdef"));
        assert_eq!(c.zona, None);
        // Fora da Cloudflare, os campos dela são apagados.
        let c = EntradaConfig {
            tipo: "tailscale".into(),
            ..e.clone()
        }
        .normalizar()
        .unwrap();
        assert_eq!((c.host, c.conta), (None, None));
        for ruim in [
            EntradaConfig {
                tipo: "outra".into(),
                ..e.clone()
            },
            EntradaConfig {
                host: Some("sem-dominio".into()),
                ..e.clone()
            },
            EntradaConfig {
                conta: Some("123".into()),
                ..e.clone()
            },
            EntradaConfig {
                origem: Some("http://10.0.0.1:80".into()),
                ..e.clone()
            },
            EntradaConfig {
                nome_tunel: Some("Com Espaço".into()),
                ..e.clone()
            },
        ] {
            assert!(ruim.normalizar().is_err(), "{ruim:?}");
        }
    }

    #[test]
    fn alvo_so_sai_com_todos_os_campos() {
        assert_eq!(tunel_completo().alvo(), None);
        let c = ConfigBordaSalva {
            conta: Some("0123456789abcdef0123456789abcdef".into()),
            zona: Some("fedcba9876543210fedcba9876543210".into()),
            ..tunel_completo()
        };
        let a = c.alvo().unwrap();
        assert!(a.conferir().is_ok());
    }
}
