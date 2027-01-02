//! Segurança HTTP da interface de consumo, num filtro só, antes de qualquer
//! rota (recusa antes de gravar ou acionar o nó):
//!
//! - origem cruzada (S-6): `Origin` em toda mutação e em todo upgrade
//!   WebSocket; no fluxo ao vivo com cookie (ou proxy), `Origin`,
//!   `Sec-Fetch-Site: same-origin` ou `Referer` da lista;
//! - cabeçalhos (S-7): `Cache-Control: no-store`, `X-Content-Type-Options:
//!   nosniff` e `Content-Security-Policy` estrita em toda resposta;
//! - limites de entrada e de taxa (S-45): corpo, escritas e aberturas por
//!   pessoa;
//! - formato de erro único (S-44): toda resposta de erro sai como
//!   `{ok: false, erro: {codigo, mensagem, pode_repetir}}`, inclusive as
//!   que nascem fora das rotas (método errado, corpo grande demais);
//! - autenticação (S-5): o filtro autentica uma vez, pela abstração
//!   única, e deixa o resultado nas extensões do pedido.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::api::ErroApi;
use crate::autenticacao::{Ator, Autenticador, Via, via};
use crate::{Srv, travar};

/// Endereço de quem conectou, para os dois tipos de ouvinte, e por onde conectou.
///
/// Pelo soquete Unix do proxy ([`ViaPar::ProxyUds`]) não há IP de par: o endereço é
/// [`PAR_SOQUETE_UNIX`] (`[::1]:0`, local, como o proxy no laço era antes) e o IP do cliente vem
/// do cabeçalho escolhido em `[cadernos.ip_cliente]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Par(pub SocketAddr, pub ViaPar);

/// Por onde a conexão chegou.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViaPar {
    /// TCP (com ou sem TLS): o par é o endereço do soquete.
    #[default]
    Tcp,
    /// Soquete Unix do proxy, com o UID conferido por `SO_PEERCRED` no `accept`.
    ProxyUds { uid: u32 },
}

/// O endereço que representa uma conexão pelo soquete Unix do proxy.
pub const PAR_SOQUETE_UNIX: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0);

impl Par {
    /// Conexão TCP comum.
    pub const fn tcp(endereco: SocketAddr) -> Par {
        Par(endereco, ViaPar::Tcp)
    }
}

/// Resultado da autenticação, deixado pelo filtro para as rotas.
#[derive(Debug, Clone)]
pub struct Identidade(pub Result<Ator, &'static str>);

/// Marca interna inserida na resposta por rotas em `ROTAS_PUBLICAS` que validam credencial
/// própria de máquina (ex.: `POST /api/v1/roteador/texto` com `cp_rot_...`), sinalizando ao
/// `EscudoL7` (`C11-24.3`) que a chamada foi autenticada sem ampliar o escopo de `Identidade`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AutenticadoEscudoL7;

/// Como o pedido se autenticou (C-12: `modo_auth`) e, por cookie de
/// navegador, o resumo da sessão (C-13: a saída derruba os fluxos dela).
#[derive(Debug, Clone)]
pub struct Credencial {
    pub modo: &'static str,
    pub sessao_web: Option<String>,
    /// Escopo do aparelho (`leitura`, `operacao`, `admin`) quando autenticado por token `orq_at_*` (`C3-08`, `C10-04`).
    pub escopo_aparelho: Option<String>,
}

/// Indica que a sessão web atual pertence a uma conta sem segundo fator (TOTP ou Passkey)
/// enquanto a política global exige 2FA (`403 auth.dois_passos_obrigatorio` fora das rotas de setup).
#[derive(Debug, Clone, Copy)]
pub struct DoisFatoresPendente(pub bool);

/// Classe do caminho: decide o filtro e os cabeçalhos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classe {
    /// `/v1/*`, `/interno/*`, `/saude` (Caderno 1, intactos).
    Contrato,
    /// `/api/*` (Caderno 2, C-9).
    ApiV1,
    /// HTML, manifesto e ativos (C-4 a C-8).
    Web,
    /// I-2e (C4-06.4): `/_nucleo/*` dos hosts isolados e lançadores `/{apps|publicados|previas}/{x}/abrir`
    /// do portal. Sem `Identidade` do portal; cabeçalhos da própria rota (ver [`cabecalhos_ponte`]).
    Ponte,
}

/// I-2e: caminhos da classe [`Classe::Ponte`].
fn caminho_da_ponte(caminho: &str) -> bool {
    if rota_do_host_isolado(caminho) {
        return true;
    }
    let p: Vec<&str> = caminho.split('/').collect();
    p.len() == 4
        && p[0].is_empty()
        && matches!(p[1], "apps" | "publicados" | "previas")
        && !p[2].is_empty()
        && p[3] == "abrir"
}

/// I-2e: as únicas rotas que respondem num host do domínio de apps ou de publicados (`C4-02.1`).
fn rota_do_host_isolado(caminho: &str) -> bool {
    caminho == "/_nucleo" || caminho.starts_with("/_nucleo/")
}

pub fn classe(caminho: &str) -> Classe {
    if caminho == "/api" || caminho.starts_with("/api/") {
        Classe::ApiV1
    } else if caminho.starts_with("/v1/")
        || caminho == "/v1"
        || caminho.starts_with("/interno/")
        || caminho == "/saude"
    {
        Classe::Contrato
    } else if caminho_da_ponte(caminho) {
        Classe::Ponte
    } else {
        Classe::Web
    }
}

/// Fluxos ao vivo (S-6, item 2; C-15; Onda 3: navegador e terminal PTY; I-2: rede ao vivo
/// do C11 e sessão CDP do C7).
fn caminho_de_fluxo(caminho: &str) -> bool {
    if caminho == "/v1/fluxo"
        || caminho == "/api/v1/fluxo"
        || caminho == "/api/v1/rede/ao-vivo"
        || (caminho.starts_with("/api/v1/sessoes/") && caminho.ends_with("/fluxo"))
    {
        return true;
    }
    let segs: Vec<&str> = caminho.split('/').collect();
    matches!(
        segs.as_slice(),
        ["", "api", "v1", "areas", _, "navegador", "abas", _, "fluxo"]
            | [
                "",
                "api",
                "v1",
                "areas",
                _,
                "terminal",
                "sessoes",
                _,
                "fluxo"
            ]
            | [
                "",
                "api",
                "v1",
                "conexoes",
                "navegadores",
                _,
                "sessoes",
                _,
                "fluxo"
            ]
    )
}

impl Identidade {
    pub fn ator(&self) -> Result<Ator, ErroApi> {
        self.0
            .clone()
            .map_err(|m| ErroApi::novo(401, "acesso.nao_autenticado", m, false))
    }
}

pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
pub const CSP_CONTEUDO: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";
pub const CSP_PREVIA: &str = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";

/// PS-A5 / PS-C3: rotas de arquivos da VPS sob `/api/v1/areas/{area}/arquivos/...`.
pub fn rota_arquivos_vps(caminho: &str) -> bool {
    let segs: Vec<&str> = caminho.split('/').collect();
    matches!(
        segs.as_slice(),
        ["", "api", "v1", "areas", _, "arquivos", ..]
            // CADERNO-13 · S2-WIRE: arquivos de servidor SSH (CORP e `Sec-Fetch-Site` iguais).
            | ["", "api", "v1", "servidores", _, "arquivos", ..]
    )
}

/// Rotas de arquivos servidas em streaming/binário/prévia (sem `.collect()` no filtro e sem compressão).
pub fn rota_arquivos_binaria(caminho: &str) -> bool {
    let segs: Vec<&str> = caminho.split('/').collect();
    matches!(
        segs.as_slice(),
        ["", "api", "v1", "areas", _, "arquivos", "conteudo"]
            | ["", "api", "v1", "areas", _, "arquivos", "previa"]
            | ["", "api", "v1", "areas", _, "arquivos", "pdf", "original"]
            | ["", "api", "v1", "areas", _, "arquivos", "pdf", "pagina", _]
            // CADERNO-13 · S2-WIRE (`C13-20.2`): download SFTP em streaming, sem gzip.
            | ["", "api", "v1", "servidores", _, "arquivos", "baixar"]
            // M1-WIRE-2b (`CM-34`): mídia de anexo/ditado com `Range`, sem gzip.
            | ["", "api", "v1", "midias", _]
            // Visualizador de mídia (D3): conteúdo do Drive em fluxo com `Range`, sem gzip.
            | ["", "api", "orq", "drive", "arquivo", _, "conteudo"]
            // Visualizador de mídia: miniaturas (JPEG/PNG já comprimidos), sem gzip.
            | ["", "api", "v1", "areas", _, "arquivos", "miniatura"]
            | ["", "api", "v1", "midias", _, "miniatura"]
            | ["", "api", "orq", "drive", "arquivo", _, "miniatura"]
    )
}

/// B4 / PS-C3: escolha fechada de CSP por rota no filtro HTTP (nunca delegada ao handler).
/// Somente `/api/v1/areas/{area}/arquivos/previa` recebe `CSP_PREVIA` (`frame-ancestors 'self'`).
pub fn csp_da_rota_api(caminho: &str) -> &'static str {
    let segs: Vec<&str> = caminho.split('/').collect();
    match segs.as_slice() {
        ["", "api", "orq", "drive", "arquivo", _, "conteudo"]
        | ["", "api", "v1", "areas", _, "arquivos", "conteudo"]
        | ["", "api", "v1", "areas", _, "arquivos", "pdf", "original"]
        | ["", "api", "v1", "areas", _, "arquivos", "pdf", "pagina", _]
        // Visualizador de mídia: miniaturas saem com a CSP de conteúdo, como o original.
        | ["", "api", "orq", "drive", "arquivo", _, "miniatura"]
        | ["", "api", "v1", "areas", _, "arquivos", "miniatura"]
        | ["", "api", "v1", "midias", _, "miniatura"]
        // M1-WIRE-2b: a mesma CSP no `200`/`206` e no `404` sem oráculo da mídia.
        | ["", "api", "v1", "midias", _] => CSP_CONTEUDO,
        ["", "api", "v1", "areas", _, "arquivos", "previa"] => CSP_PREVIA,
        _ => CSP,
    }
}

/// Janelas deslizantes de um minuto por `(pessoa, tipo)` (S-45).
/// Z1 (F3): dois mapas com teto rígido de chaves ([`TETO_CHAVES_TAXA`]): `janelas`, por pessoa
/// autenticada, e `anonimas`, por chave de IP ([`Taxa::contar_anonimo`]); um anônimo nunca
/// expulsa a janela de uma pessoa. Cheio, o mapa por pessoa **nunca** expulsa janela viva
/// (recusa a chave nova); o anônimo só expulsa balde abaixo do teto ([`Expulsao`]).
#[derive(Default)]
pub struct Taxa {
    janelas: Mutex<Janelas>,
    anonimas: Mutex<Janelas>,
}

impl Taxa {
    /// Conta uma escrita; `false` se passou do teto.
    pub fn contar(&self, pessoa: &str, tipo: &'static str, teto: usize) -> bool {
        self.contar_com_espera(pessoa, tipo, teto).is_ok()
    }

    /// Conta uma requisição na janela deslizante de 1 minuto; devolve `Err(retry_after_s)` se excedeu.
    pub fn contar_com_espera(
        &self,
        pessoa: &str,
        tipo: &'static str,
        teto: usize,
    ) -> Result<(), u64> {
        travar(&self.janelas).contar(
            pessoa,
            tipo,
            teto,
            TETO_CHAVES_TAXA,
            Expulsao::Nunca,
            Instant::now(),
        )
    }

    /// Z1 (F3, contrato da seção 2.0): conta um pedido anônimo (chave de [`chave_ip`], com ou
    /// sem prefixo do limitador) no mapa anônimo, separado do mapa por pessoa e com teto rígido
    /// de chaves; cheio, expulsa o balde mais velho que está **abaixo** do teto (balde no teto
    /// nunca sai); sem nenhum assim, recusa. `Err(retry_after_s)` se passou do teto.
    /// Balde global (um só para todos) não vai aqui: vai em [`Taxa::contar_com_espera`].
    pub fn contar_anonimo(&self, chave: &str, tipo: &'static str, teto: usize) -> Result<(), u64> {
        travar(&self.anonimas).contar(
            chave,
            tipo,
            teto,
            TETO_CHAVES_TAXA,
            Expulsao::AbaixoDoTeto,
            Instant::now(),
        )
    }
}

/// Z1 (F3): teto rígido de chaves de cada mapa da [`Taxa`].
pub const TETO_CHAVES_TAXA: usize = 65_536;
/// Z1 (F3): a varredura de janelas vencidas só começa acima deste tamanho.
const TAXA_VARRER_ACIMA_DE: usize = 1_024;
/// Z1 (F3): entradas olhadas por chamada na varredura (fora do caminho quente: O(1) amortizado).
const TAXA_VARREDURA_POR_CHAMADA: usize = 256;
/// Z1 (F3): teto de trabalho de uma chamada com o mapa cheio: até 16 passadas de
/// 256 entradas procurando vaga antes de recusar a chave nova.
const TAXA_TRABALHO_MAPA_CHEIO: usize = 16 * TAXA_VARREDURA_POR_CHAMADA;
/// Z1 (F3): espera devolvida quando o mapa está cheio de janelas vivas (a janela é de 1 min).
const TAXA_ESPERA_MAPA_CHEIO_S: u64 = 60;

/// Z1 (F3): o que fazer quando o mapa está cheio e chega chave nova.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expulsao {
    /// Mapa por pessoa: só sai janela vencida; sem vaga, recusa a chave nova.
    Nunca,
    /// Mapa anônimo: sai janela vencida ou balde abaixo do teto; balde no teto nunca sai.
    AbaixoDoTeto,
}

/// Uma janela e o último teto com que foi contada (para a expulsão do anônimo).
#[derive(Default)]
struct Balde {
    marcas: VecDeque<Instant>,
    teto: usize,
}

impl Balde {
    fn podar(&mut self, agora: Instant) {
        while self
            .marcas
            .front()
            .is_some_and(|t| agora.duration_since(*t) >= MINUTO)
        {
            self.marcas.pop_front();
        }
    }
}

type ChaveTaxa = (String, &'static str);

/// Z1 (F3): um mapa de janelas mais a ordem de entrada das chaves (cada chave do mapa aparece
/// uma vez em `ordem`). A varredura gira a frente de `ordem`: chave vencida sai, viva vai para
/// o fim; assim a frente é sempre a chave olhada há mais tempo, a primeira candidata a sair
/// quando o mapa está cheio ([`Janelas::abrir_vaga`]).
#[derive(Default)]
struct Janelas {
    mapa: HashMap<ChaveTaxa, Balde>,
    ordem: VecDeque<ChaveTaxa>,
}

impl Janelas {
    fn varrer(&mut self, agora: Instant) {
        if self.mapa.len() <= TAXA_VARRER_ACIMA_DE {
            return;
        }
        for _ in 0..TAXA_VARREDURA_POR_CHAMADA.min(self.ordem.len()) {
            let Some(k) = self.ordem.pop_front() else {
                break;
            };
            let viva = self
                .mapa
                .get(&k)
                .and_then(|b| b.marcas.back())
                .is_some_and(|t| agora.duration_since(*t) < MINUTO);
            if viva {
                self.ordem.push_back(k);
            } else {
                self.mapa.remove(&k);
            }
        }
    }

    /// Mapa cheio: percorre a frente de `ordem` (no máximo [`TAXA_TRABALHO_MAPA_CHEIO`]
    /// entradas, ou o mapa inteiro se for menor) até abrir uma vaga. Sai a janela vencida e, no
    /// modo [`Expulsao::AbaixoDoTeto`], também o balde abaixo do teto; o resto vai para o fim.
    /// `false`: o mapa segue cheio.
    fn abrir_vaga(&mut self, agora: Instant, teto_chaves: usize, modo: Expulsao) -> bool {
        for _ in 0..TAXA_TRABALHO_MAPA_CHEIO.min(self.ordem.len()) {
            if self.mapa.len() < teto_chaves {
                return true;
            }
            let Some(k) = self.ordem.pop_front() else {
                break;
            };
            let sai = match self.mapa.get_mut(&k) {
                None => continue,
                Some(b) => {
                    b.podar(agora);
                    b.marcas.is_empty()
                        || (modo == Expulsao::AbaixoDoTeto && b.marcas.len() < b.teto)
                }
            };
            if sai {
                self.mapa.remove(&k);
            } else {
                self.ordem.push_back(k);
            }
        }
        self.mapa.len() < teto_chaves
    }

    fn contar(
        &mut self,
        chave: &str,
        tipo: &'static str,
        teto: usize,
        teto_chaves: usize,
        modo: Expulsao,
        agora: Instant,
    ) -> Result<(), u64> {
        self.varrer(agora);
        let k: ChaveTaxa = (chave.to_owned(), tipo);
        if !self.mapa.contains_key(&k) {
            let teto_chaves = teto_chaves.max(1);
            if self.mapa.len() >= teto_chaves && !self.abrir_vaga(agora, teto_chaves, modo) {
                return Err(TAXA_ESPERA_MAPA_CHEIO_S);
            }
            self.mapa.insert(k.clone(), Balde::default());
            self.ordem.push_back(k.clone());
        }
        let Some(b) = self.mapa.get_mut(&k) else {
            // Inalcançável (a chave acabou de entrar); falha fechada.
            return Err(TAXA_ESPERA_MAPA_CHEIO_S);
        };
        b.teto = teto;
        b.podar(agora);
        let v = &mut b.marcas;
        if v.len() >= teto {
            let espera = v
                .front()
                .map(|t| {
                    MINUTO
                        .saturating_sub(agora.duration_since(*t))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(espera);
        }
        v.push_back(agora);
        Ok(())
    }
}

const MINUTO: Duration = Duration::from_secs(60);

/// Contador com guarda: o fluxo ao vivo de uma pessoa e os comandos em voo
/// de um nó (S-45). A guarda devolve a vaga ao cair.
#[derive(Default)]
pub struct Vagas {
    uso: Mutex<HashMap<String, usize>>,
}

pub struct Vaga {
    dono: Arc<Vagas>,
    chave: String,
}

impl Vagas {
    pub fn pegar(self: &Arc<Self>, chave: &str, teto: usize) -> Option<Vaga> {
        let mut u = travar(&self.uso);
        let n = u.entry(chave.to_owned()).or_default();
        if *n >= teto {
            return None;
        }
        *n += 1;
        Some(Vaga {
            dono: self.clone(),
            chave: chave.to_owned(),
        })
    }
}

impl Drop for Vaga {
    fn drop(&mut self) {
        let mut u = travar(&self.dono.uso);
        if let Some(n) = u.get_mut(&self.chave) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                u.remove(&self.chave);
            }
        }
    }
}

fn mutacao(m: &Method) -> bool {
    matches!(
        *m,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn upgrade_ws(c: &HeaderMap) -> bool {
    c.get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Origem (`esquema://host[:porta]`) de uma URL completa, para o `Referer`.
fn origem_de_url(u: &str) -> Option<&str> {
    let (esquema, resto) = u.split_once("://")?;
    if esquema != "http" && esquema != "https" {
        return None;
    }
    let fim = resto.find(['/', '?', '#']).unwrap_or(resto.len());
    Some(&u[..esquema.len() + 3 + fim])
}

fn proibido(m: &str) -> ErroApi {
    ErroApi::novo(403, "acesso.origem_proibida", m, false)
}

/// S-6. Cookie e proxy são credenciais de ambiente (o navegador as manda
/// sozinho): sem `Origin` numa mutação, recusa.
///
/// `mesmo_site` (`hospedagem_config.mesmo_site_aceito`): portal, apps e publicados são
/// irmãos no mesmo eTLD+1, e o navegador trata o host irmão como o mesmo site (`SameSite=Strict`
/// não separa). Toda mutação (e upgrade de WebSocket) com `Sec-Fetch-Site: same-site` é recusada,
/// qualquer que seja o `Origin` ou a credencial.
fn conferir_origem(
    srv: &Srv,
    m: &Method,
    caminho: &str,
    c: &HeaderMap,
    mesmo_site: bool,
) -> Result<(), ErroApi> {
    let permitida = |o: &str| {
        srv.cfg.origens_permitidas.iter().any(|p| p == o)
            || origem_da_extensao_aceita(&srv.cfg.cadernos.ip_cliente, caminho, c, o)
    };
    let origem = match c.get(header::ORIGIN) {
        Some(v) => Some(v.to_str().map_err(|_| proibido("Origin inválido."))?),
        None => None,
    };
    let ambiente = matches!(via(c), Via::Cookie | Via::Proxy);
    if caminho.starts_with("/api/") {
        // C-15: com `Origin` presente, sempre da lista (também com Bearer
        // e em leitura); entrar e sair exigem `Origin` mesmo sem cookie.
        if let Some(o) = origem
            && !permitida(o)
        {
            return Err(proibido("Origin fora da lista permitida."));
        }
        if *m == Method::POST
            && (caminho == "/api/v1/sessao-web/entrar" || caminho == "/api/v1/sessao-web/sair")
            && origem.is_none()
        {
            return Err(proibido("Entrada e saída exigem Origin."));
        }
        // I-2 (C3 §2-§3): as rotas pré-login de navegador também exigem `Origin`.
        if *m == Method::POST && rota_pre_login_com_origem(caminho) && origem.is_none() {
            return Err(proibido("Esta rota exige Origin."));
        }
    }
    if mutacao(m) || upgrade_ws(c) {
        if mesmo_site && pedido_de_site_irmao(c) {
            return Err(proibido(
                "Mutação vinda de outro host do mesmo site (mesmo_site_aceito).",
            ));
        }
        return match origem {
            Some(o) if permitida(o) => Ok(()),
            Some(_) => Err(proibido("Origin fora da lista permitida.")),
            None if ambiente => Err(proibido("Pedido com cookie sem Origin.")),
            None => Ok(()),
        };
    }
    // PS-A5: em GET/HEAD de `/api/v1/areas/*/arquivos/*` autenticado por cookie/proxy,
    // exigir `Sec-Fetch-Site` em `same-origin | none` (`same-site`/`cross-site` -> 403).
    // Sem `Sec-Fetch-Site` (navegador antigo), vale a regra de `Origin` (já validada acima)
    // mais conferência de `Referer` se presente. Bearer de aparelho fica fora desta regra.
    if (*m == Method::GET || *m == Method::HEAD) && rota_arquivos_vps(caminho) {
        if !ambiente {
            return Ok(());
        }
        if let Some(site_val) = c.get("sec-fetch-site") {
            let site = site_val
                .to_str()
                .map_err(|_| proibido("Sec-Fetch-Site inválido (PS-A5)."))?;
            if site == "same-origin" || site == "none" {
                return Ok(());
            }
            return Err(proibido("Sec-Fetch-Site não permitido (PS-A5)."));
        }
        if let Some(ref_val) = c.get(header::REFERER) {
            let referer = ref_val.to_str().ok().and_then(origem_de_url);
            if !referer.is_some_and(permitida) {
                return Err(proibido("Referer fora da lista permitida (PS-A5)."));
            }
        }
        return Ok(());
    }
    let fluxo = *m == Method::GET && caminho_de_fluxo(caminho);
    if !fluxo {
        return Ok(());
    }
    match origem {
        Some(o) if permitida(o) => Ok(()),
        Some(_) => Err(proibido("Origin fora da lista permitida.")),
        None if !ambiente => Ok(()),
        None => {
            let site = c.get("sec-fetch-site").and_then(|v| v.to_str().ok());
            match site {
                Some("same-origin") => Ok(()),
                Some(_) => Err(proibido("Fluxo pedido de outro site.")),
                None => {
                    let referer = c
                        .get(header::REFERER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(origem_de_url);
                    if referer.is_some_and(permitida) {
                        Ok(())
                    } else {
                        Err(proibido(
                            "Fluxo com cookie sem Origin, Sec-Fetch-Site nem Referer permitidos.",
                        ))
                    }
                }
            }
        }
    }
}

/// : o navegador marcou o pedido como vindo de outro host do mesmo site
/// (`Sec-Fetch-Site: same-site`; valor ilegível conta como irmão).
fn pedido_de_site_irmao(c: &HeaderMap) -> bool {
    c.get_all("sec-fetch-site")
        .iter()
        .any(|v| match v.to_str() {
            Ok(s) => s.trim().eq_ignore_ascii_case("same-site"),
            Err(_) => true,
        })
}

/// I-2 (C3 §2-§3): `POST` sem login vindo do navegador (convites, recuperação de senha,
/// passkey e segundo passo do login), que exigem `Origin` mesmo sem cookie.
const ROTAS_PRE_LOGIN_COM_ORIGEM: &[&str] = &[
    "/api/v1/convites/validar",
    "/api/v1/convites/aceitar",
    "/api/v1/sessao-web/recuperar-senha",
    "/api/v1/sessao-web/redefinir-senha",
    "/api/v1/sessao-web/passkey/iniciar",
    "/api/v1/sessao-web/passkey/concluir",
    "/api/v1/sessao-web/dois-passos/verificar",
];

fn rota_pre_login_com_origem(caminho: &str) -> bool {
    ROTAS_PRE_LOGIN_COM_ORIGEM.contains(&caminho)
}

/// Rotas que aceitam corpo com anexos embutidos (16 MiB, S-45).
fn rota_com_anexos(m: &Method, caminho: &str) -> bool {
    if *m != Method::POST {
        return false;
    }
    let p: Vec<&str> = caminho.split('/').collect();
    matches!(
        p.as_slice(),
        ["", "v1", "nos", _, "sessoes"]
            | ["", "v1", "sessoes", _, "enviar"]
            | ["", "api", "v1", "sessoes"]
            | ["", "api", "v1", "sessoes", _, "mensagens"]
    )
}

/// Rotas de escrita de arquivo de texto que aceitam até 4 MiB de conteúdo (+ envelope JSON).
const LIMITE_CORPO_ARQUIVO_BYTES: usize = 5 * 1024 * 1024;
/// Onda 3 (`PS-N4`): upload do navegador até 50 MiB em base64 (+ envelope JSON ≈ 68 MiB).
const LIMITE_CORPO_UPLOAD_NAVEGADOR_BYTES: usize = 68 * 1024 * 1024;
/// I-2f (`CM-32`, C5 §5): cada fatia de `PATCH /api/v1/uploads/{id}` tem até 8 MiB.
pub const LIMITE_CORPO_FATIA_UPLOAD_BYTES: usize = 8 * 1024 * 1024;
/// I-2h (C5 §6): áudio de `POST /api/v1/ditado/transcrever` até 15 MiB (acima, `413`).
pub const LIMITE_CORPO_DITADO_BYTES: usize = 15 * 1024 * 1024;
/// `POST /api/v1/script/texto`: pedido (até 512 KiB) + até 5 imagens (8 MiB crus ≈ 10,67 MiB em
/// base64) + envelope JSON. Só vale em TCP de loopback; as demais rotas ficam no teto padrão.
pub const LIMITE_CORPO_SCRIPT_TEXTO_BYTES: usize = 12 * 1024 * 1024;

/// I-2f: `PATCH /api/v1/uploads/{id}` (fatia de upload retomável).
fn rota_fatia_upload(m: &Method, caminho: &str) -> bool {
    *m == Method::PATCH
        && matches!(
            caminho.split('/').collect::<Vec<_>>().as_slice(),
            ["", "api", "v1", "uploads", _]
        )
}

/// I-2h + Voz: `POST /api/v1/ditado/transcrever` e `POST /api/v1/voz/transcrever`.
fn rota_ditado(m: &Method, caminho: &str) -> bool {
    *m == Method::POST
        && matches!(
            caminho,
            "/api/v1/ditado/transcrever" | "/api/v1/voz/transcrever"
        )
}

/// `POST /api/v1/script/texto`: texto com imagens opcionais em base64 (só loopback TCP).
fn rota_script_texto(m: &Method, caminho: &str) -> bool {
    *m == Method::POST && caminho == crate::script_texto::ROTA
}

/// `POST /api/v1/roteador/texto`: inferência sem ferramenta para clientes externos (`cp_rot_...`).
fn rota_roteador_externo_texto(m: &Method, caminho: &str) -> bool {
    *m == Method::POST && caminho == crate::roteador_externo::ROTA_TEXTO
}

/// Z1 (F7, C7:171): `POST .../navegadores/{id}/cookies/importar` (lista de cookies em JSON).
pub const LIMITE_CORPO_COOKIES_BYTES: usize = 1024 * 1024;
/// Z1 (F7, C7:311/344): `POST .../extensao/caixa` (pedido ≤ 8.000 + contexto ≤ 18.800 chars).
pub const LIMITE_CORPO_CAIXA_EXTENSAO_BYTES: usize = 6 * 1024 * 1024;

/// Z1 (F7): tetos de corpo próprios do C7, um ramo por rota. O de `responder` é o
/// `resposta_max_bytes` da própria fatia (`[cadernos.c7_extensao]`, 6 MiB por padrão, até
/// 8 MiB), para o filtro não cortar antes do handler (o geral é 2 MiB).
fn limite_corpo_c7(srv: &Srv, m: &Method, caminho: &str) -> Option<usize> {
    limite_corpo_c7_cfg(&srv.cfg.cadernos, m, caminho)
}

fn limite_corpo_c7_cfg(
    cfg: &crate::config_cadernos::ConfigCadernos,
    m: &Method,
    caminho: &str,
) -> Option<usize> {
    if *m != Method::POST {
        return None;
    }
    let p: Vec<&str> = caminho.split('/').collect();
    match p.as_slice() {
        [
            "",
            "api",
            "v1",
            "conexoes",
            "navegadores",
            "extensao",
            "comandos",
            _,
            "responder",
        ] => Some(cfg.c7_extensao.resposta_max_bytes),
        [
            "",
            "api",
            "v1",
            "conexoes",
            "navegadores",
            "extensao",
            "caixa",
        ] => Some(LIMITE_CORPO_CAIXA_EXTENSAO_BYTES),
        [
            "",
            "api",
            "v1",
            "conexoes",
            "navegadores",
            _,
            "cookies",
            "importar",
        ] => Some(LIMITE_CORPO_COOKIES_BYTES),
        _ => None,
    }
}

fn rota_escrita_arquivo(m: &Method, caminho: &str) -> bool {
    let p: Vec<&str> = caminho.split('/').collect();
    (*m == Method::PUT
        && matches!(
            p.as_slice(),
            ["", "api", "v1", "areas", _, "arquivos", "conteudo"]
        ))
        || (*m == Method::POST
            && matches!(
                p.as_slice(),
                ["", "api", "v1", "areas", _, "arquivos", "criar"]
            ))
}

fn rota_upload_navegador(m: &Method, caminho: &str) -> bool {
    if *m != Method::POST {
        return false;
    }
    let p: Vec<&str> = caminho.split('/').collect();
    matches!(
        p.as_slice(),
        [
            "",
            "api",
            "v1",
            "areas",
            _,
            "navegador",
            "abas",
            _,
            "upload"
        ]
    )
}

/// Leo: teto por minuto de `POST /api/v1/leituras`, em balde próprio. A tela marca como
/// vistos, de uma vez, os itens que mostra (o Por ti com dezenas de dúvidas, entregas e
/// permissões); no balde geral (`120/min`) essa rajada gastava as escritas da pessoa e o clique
/// seguinte voltava `429`. Nunca fica abaixo do teto geral configurado.
pub const LEITURAS_POR_MINUTO: usize = 600;

/// Leo: a marca de lido da tela (ver [`LEITURAS_POR_MINUTO`]).
fn rota_leitura(m: &Method, caminho: &str) -> bool {
    *m == Method::POST && caminho == "/api/v1/leituras"
}

/// Onda 3 (`PS-N3`): rotas de entrada interativa (mouse/teclado do navegador e stdin do terminal)
/// com teto próprio de `1.200/min` separado do teto geral de escritas (`120/min`).
fn rota_entrada_interativa(m: &Method, caminho: &str) -> bool {
    if *m != Method::POST {
        return false;
    }
    let p: Vec<&str> = caminho.split('/').collect();
    matches!(
        p.as_slice(),
        [
            "",
            "api",
            "v1",
            "areas",
            _,
            "navegador",
            "abas",
            _,
            "entrada"
        ] | [
            "",
            "api",
            "v1",
            "areas",
            _,
            "terminal",
            "sessoes",
            _,
            "entrada"
        ] | [
            "",
            "api",
            "v1",
            "conexoes",
            "navegadores",
            _,
            "sessoes",
            _,
            "entrada"
        ]
    )
}

/// Rotas de streaming/Range/prévia/PDF (GET/HEAD) que pulam `.collect()` no filtro.
fn rota_pula_collect(m: &Method, caminho: &str) -> bool {
    ((*m == Method::GET || *m == Method::HEAD) && rota_arquivos_binaria(caminho))
        // CADERNO-13 · S2-WIRE (`C13-20.3`): upload SFTP em streaming; o teto de 50 MiB é do handler.
        || crate::servidores_rotas::eh_rota_upload(m, caminho)
        // M1-WIRE-2b (`CM-32`): fatia de upload retomável gravada em streaming direto no arquivo;
        // o teto de 8 MiB fica no `Content-Length` declarado (conferido acima e no handler).
        || rota_fatia_upload(m, caminho)
}

/// Rota de abertura de sessão (taxa própria, S-45).
fn rota_de_abertura(m: &Method, caminho: &str) -> bool {
    *m == Method::POST
        && ((caminho.starts_with("/v1/nos/") && caminho.ends_with("/sessoes"))
            || caminho == "/api/v1/sessoes")
}

fn grande_demais() -> ErroApi {
    ErroApi::novo(
        413,
        "pedido.grande_demais",
        "Corpo do pedido acima do limite.",
        false,
    )
}

/// Z1 (F10): o `413` do filtro com o código que a tela da rota espera; no ditado,
/// `ditado.grande_demais` (o mesmo do handler, `c5_ditado.rs`).
fn grande_demais_da_rota(m: &Method, caminho: &str) -> ErroApi {
    if rota_ditado(m, caminho) {
        ErroApi::novo(
            413,
            "ditado.grande_demais",
            "O áudio passou de 15 MiB.",
            false,
        )
    } else {
        grande_demais()
    }
}

/// Rotas do CADERNO-10 / CADERNO-6 onde autenticação (`401`) precede `Origin` (`403`) (`C10-04.1`, `TC10-02`).
/// I-2: toda a superfície de sessão do C6 segue a mesma ordem (`C6-04`, itens 1, 3 e 4): agenda,
/// Por ti, avisos e leituras. Fora: `POST /api/v1/webhooks/{slug}` e `POST /api/v1/apps/{app}/avisos`,
/// que autenticam por conta própria (segredo da fonte, HMAC do app).
fn rota_agentes_c10_c6(caminho: &str) -> bool {
    caminho.starts_with("/api/v1/config/agentes")
        || caminho == "/api/v1/agentes/limites"
        || caminho.starts_with("/api/v1/agenda/")
        || caminho.starts_with("/api/v1/por-ti/")
        || caminho.starts_with("/api/v1/avisos/")
        || caminho == "/api/v1/leituras"
        || (caminho.starts_with("/api/v1/sessoes/") && caminho.ends_with("/conta"))
}

/// Parâmetros extras proibidos na URL nas rotas C10 (`codigo`, `codigo_login`, `chave`),
/// comparados após percent-decode e lowercase (`B2` revisão R1, alinhado a `autenticacao::parametro_proibido`).
fn parametro_proibido_c10(consulta: Option<&str>) -> bool {
    if crate::autenticacao::parametro_proibido(consulta) {
        return true;
    }
    let Some(q) = consulta else { return false };
    q.split('&').any(|par| {
        let bruto = par.split('=').next().unwrap_or_default();
        let k = crate::autenticacao::desfazer_porcento(bruto)
            .trim()
            .to_ascii_lowercase();
        matches!(k.as_str(), "codigo" | "codigo_login" | "chave")
    })
}

async fn antes(srv: &Arc<Srv>, conexao: Par, req: Request) -> Result<Request, ErroApi> {
    let (mut partes, corpo) = req.into_parts();
    let caminho = partes.uri.path().to_owned();
    // Z1 (F1): o IP do cliente resolvido uma vez, para todo limitador (`IpCliente`).
    let ip_cliente = resolver_ip_cliente(srv, &conexao, &partes.headers)?;
    let par = conexao.0;
    // C11-23: antes de qualquer outra etapa da cadeia, a origem bloqueada para aqui.
    srv.filtro_l7.decidir(ip_cliente)?;
    partes.extensions.insert(IpCliente(ip_cliente));
    let interno = caminho.starts_with("/interno/");
    let web = matches!(classe(&caminho), Classe::Web | Classe::Ponte);
    let c10_c6 = !interno && !web && rota_agentes_c10_c6(&caminho);
    // : lido antes de autenticar; renova também o valor síncrono que dá o nome do cookie
    // de sessão (`sessao_web::nome_cookie`).
    let mesmo_site = crate::c4_ponte::mesmo_site_aceito(srv).await;
    let mut pre_auth: Option<(Result<Ator, &'static str>, Credencial)> = None;
    if c10_c6 {
        if parametro_proibido_c10(partes.uri.query()) {
            return Err(ErroApi::novo(
                401,
                "acesso.nao_autenticado",
                crate::autenticacao::TOKEN_NA_URL,
                false,
            ));
        }
        let (id, cred) = autenticar_pedido(srv, &mut partes, par).await?;
        if let Err(m) = id {
            return Err(ErroApi::novo(401, "acesso.nao_autenticado", m, false));
        }
        if partes
            .extensions
            .get::<DoisFatoresPendente>()
            .is_some_and(|p| p.0)
            && !rota_permitida_com_2fa_pendente(&partes.method, &caminho)
        {
            return Err(ErroApi::novo(
                403,
                "auth.dois_passos_obrigatorio",
                "Ativação de 2FA (TOTP ou Passkey) obrigatória antes de prosseguir.",
                false,
            ));
        }
        conferir_origem(srv, &partes.method, &caminho, &partes.headers, mesmo_site)?;
        pre_auth = Some((id, cred));
    } else if !interno && !web {
        conferir_origem(srv, &partes.method, &caminho, &partes.headers, mesmo_site)?;
    }
    // S-45: corpo. Pelo `Content-Length` antes de ler; sem ele, lendo com
    // teto, sem nunca guardar mais do que o limite.
    let limite = if let Some(n) = limite_corpo_ponte(&partes.method, &caminho) {
        n
    } else if crate::servidores_rotas::eh_rota_upload(&partes.method, &caminho) {
        // CADERNO-13 · S2-WIRE: `Content-Length` declarado até 50 MiB no upload SFTP.
        crate::servidores_rotas::MAX_UPLOAD_BYTES as usize
    } else if rota_upload_navegador(&partes.method, &caminho) {
        LIMITE_CORPO_UPLOAD_NAVEGADOR_BYTES.max(srv.cfg.limites.corpo_anexos_bytes)
    } else if rota_fatia_upload(&partes.method, &caminho) {
        LIMITE_CORPO_FATIA_UPLOAD_BYTES
    } else if rota_ditado(&partes.method, &caminho) {
        LIMITE_CORPO_DITADO_BYTES
    } else if rota_script_texto(&partes.method, &caminho)
        && conexao.1 == ViaPar::Tcp
        && conexao.0.ip().is_loopback()
        && ip_cliente.is_loopback()
    {
        LIMITE_CORPO_SCRIPT_TEXTO_BYTES
    } else if rota_roteador_externo_texto(&partes.method, &caminho)
        && crate::roteador_externo::tem_bearer_roteador(&partes.headers)
    {
        LIMITE_CORPO_SCRIPT_TEXTO_BYTES
    } else if let Some(n) = limite_corpo_c7(srv, &partes.method, &caminho) {
        n
    } else if rota_com_anexos(&partes.method, &caminho) {
        srv.cfg.limites.corpo_anexos_bytes
    } else if rota_escrita_arquivo(&partes.method, &caminho) {
        LIMITE_CORPO_ARQUIVO_BYTES.max(srv.cfg.limites.corpo_bytes)
    } else {
        srv.cfg.limites.corpo_bytes
    };
    let declarado = partes
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declarado.is_some_and(|n| n > limite as u64) {
        return Err(grande_demais_da_rota(&partes.method, &caminho));
    }
    let corpo_final = if rota_pula_collect(&partes.method, &caminho) {
        corpo
    } else {
        let bytes = {
            use http_body_util::BodyExt;
            match http_body_util::Limited::new(corpo, limite).collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) if e.is::<http_body_util::LengthLimitError>() => {
                    return Err(grande_demais_da_rota(&partes.method, &caminho));
                }
                Err(_) => {
                    return Err(ErroApi::novo(
                        400,
                        "pedido.invalido",
                        "Corpo do pedido incompleto.",
                        true,
                    ));
                }
            }
        };
        Body::from(bytes)
    };
    if !interno && !web && caminho != "/saude" {
        let (id, cred) = match pre_auth {
            Some(p) => p,
            None => autenticar_pedido(srv, &mut partes, par).await?,
        };
        if id.is_ok()
            && partes
                .extensions
                .get::<DoisFatoresPendente>()
                .is_some_and(|p| p.0)
            && !rota_permitida_com_2fa_pendente(&partes.method, &caminho)
        {
            return Err(ErroApi::novo(
                403,
                "auth.dois_passos_obrigatorio",
                "Ativação de 2FA (TOTP ou Passkey) obrigatória antes de prosseguir.",
                false,
            ));
        }
        // S1: aplica `Credencial.escopo_aparelho` globalmente (inclusive fora de C10/C6)
        // antes de rate-limit e de qualquer rota: aparelho `leitura` jamais muta e escopo
        // desconhecido falha fechado (`403`). Privilégios administrativos já são rebaixados
        // em `autenticar_token_aparelho` para qualquer escopo != `admin`.
        // M1-WIRE-1a: aparelho com DPoP já passou por `verificar_escopo_rota` da crate (lista
        // fechada de manutenção do escopo `leitura`, `CM-13`), então fica fora deste bloco.
        if id.is_ok()
            && cred.modo != crate::m1_aparelhos::MODO_DPOP
            && let Some(esc) = cred.escopo_aparelho.as_deref()
        {
            match esc {
                "leitura" => {
                    if mutacao(&partes.method)
                        && !mutacao_do_aparelho_leitura(&partes.method, &caminho)
                    {
                        return Err(ErroApi::novo(
                            403,
                            "auth.aparelho_somente_leitura",
                            "Aparelho com escopo leitura não executa mutações.",
                            false,
                        ));
                    }
                }
                "operacao" | "admin" => {}
                _ => {
                    return Err(ErroApi::proibido("Escopo de aparelho inválido."));
                }
            }
        }
        // S-45 / PS-N3: escritas por pessoa; entrada interativa de navegador/terminal usa
        // balde dedicado (`1.200/min`) sem estourar o balde geral (`120/min`), e a marca de
        // lido da tela também (Leo, [`LEITURAS_POR_MINUTO`]).
        if let Ok(a) = &id
            && mutacao(&partes.method)
        {
            let l = &srv.cfg.limites;
            if rota_entrada_interativa(&partes.method, &caminho) {
                if let Err(espera) = srv.taxa.contar_com_espera(
                    &a.pessoa,
                    "entrada_interativa",
                    l.entrada_interativa_por_minuto,
                ) {
                    return Err(muitos_em(
                        "Entrada interativa de navegador/terminal por minuto acima do limite.",
                        espera,
                    ));
                }
            } else if rota_leitura(&partes.method, &caminho) {
                if let Err(espera) = srv.taxa.contar_com_espera(
                    &a.pessoa,
                    "leitura",
                    LEITURAS_POR_MINUTO.max(l.escritas_por_minuto),
                ) {
                    return Err(muitos_em("Leituras por minuto acima do limite.", espera));
                }
            } else {
                if rota_de_abertura(&partes.method, &caminho)
                    && let Err(espera) =
                        srv.taxa
                            .contar_com_espera(&a.pessoa, "abertura", l.aberturas_por_minuto)
                {
                    return Err(muitos_em(
                        "Aberturas de sessão por minuto acima do limite.",
                        espera,
                    ));
                }
                if let Err(espera) =
                    srv.taxa
                        .contar_com_espera(&a.pessoa, "escrita", l.escritas_por_minuto)
                {
                    return Err(muitos_em("Escritas por minuto acima do limite.", espera));
                }
            }
        }
        partes.extensions.insert(Identidade(id));
        partes.extensions.insert(cred);
    }
    Ok(Request::from_parts(partes, corpo_final))
}

/// Z1 (F6, `CADERNO-3:61`, item 8): as únicas mutações de um aparelho `leitura`, por
/// `(método, caminho exato)`. O caderno lista `renovar`, `sair`, `push/inscricoes` e `leituras`.
/// Desde a M1-WIRE-1a, aparelho de verdade entra por DPoP e o escopo dele é conferido pela lista
/// da crate (`verificar_escopo_rota`, que já traz `aparelhos/renovar` e `aparelhos/sair`); esta
/// lista só vale para o token `orq_at_*` sem DPoP, que só existe com `Config::token_pessoa_teste_permitido`.
const MUTACOES_DO_APARELHO_LEITURA: &[(&str, &str)] = &[("POST", "/api/v1/leituras")];

fn mutacao_do_aparelho_leitura(m: &Method, caminho: &str) -> bool {
    MUTACOES_DO_APARELHO_LEITURA
        .iter()
        .any(|(metodo, c)| m.as_str() == *metodo && caminho == *c)
}

/// Autentica token de acesso de aparelho (`orq_at_*`) via `aparelhos_tokens_acesso` + `sessoes_dispositivo`.
///
/// M1-WIRE-1a: caminho legado **sem DPoP**, só com `Config::token_pessoa_teste_permitido` (testes
/// in-memory de C10/C6). Em produção aparelho só entra por `Authorization: DPoP`
/// ([`crate::m1_aparelhos::autenticar_dpop`], `CM-11`).
async fn autenticar_token_aparelho(
    srv: &Srv,
    token: &str,
) -> Option<Result<(Ator, String), &'static str>> {
    use sqlx::Row;
    if !token.starts_with("orq_at_") || token.len() < 16 || token.len() > 256 {
        return None;
    }
    let hash = crate::util::sha256_hex(token.as_bytes());
    let agora = crate::util::agora_unix();
    let pool = srv.banco.pool_nucleo();
    let row = match sqlx::query(
        "SELECT c.pessoa, c.nome, c.papel, c.estado, c.versao_seguranca, c.epoca_aparelhos, \
                d.escopo, d.versao_seguranca AS dev_vs, d.epoca_aparelhos AS dev_ep, \
                d.epoca_seguranca_global AS dev_eg, d.revogado_em AS dev_rev, \
                t.expira_em, t.revogado_em AS tok_rev \
           FROM aparelhos_tokens_acesso t \
           JOIN sessoes_dispositivo d ON d.aparelho_id = t.aparelho_id \
           JOIN auth_contas c ON c.pessoa = d.pessoa \
          WHERE t.token_hash = ?1",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return Some(Err("credencial inválida")),
        Err(_) => return Some(Err("credencial inválida")),
    };

    let tok_rev: Option<i64> = row.try_get("tok_rev").ok().flatten();
    let dev_rev: Option<i64> = row.try_get("dev_rev").ok().flatten();
    let expira_em: i64 = row.try_get("expira_em").unwrap_or(0);
    let estado: String = row.try_get("estado").unwrap_or_default();
    let c_vs: i64 = row.try_get("versao_seguranca").unwrap_or(0);
    let c_ep: i64 = row.try_get("epoca_aparelhos").unwrap_or(0);
    let d_vs: i64 = row.try_get("dev_vs").unwrap_or(-1);
    let d_ep: i64 = row.try_get("dev_ep").unwrap_or(-1);
    let d_eg: i64 = row.try_get("dev_eg").unwrap_or(0);
    let ep_global = srv.banco.epoca_seguranca_global().unwrap_or(1);

    if tok_rev.is_some()
        || dev_rev.is_some()
        || expira_em <= agora
        || estado != "ativa"
        || c_vs != d_vs
        || c_ep != d_ep
        || d_eg < ep_global
    {
        return Some(Err("credencial revogada ou vencida"));
    }

    let pessoa: String = row.try_get("pessoa").unwrap_or_default();
    let nome: String = row.try_get("nome").unwrap_or_default();
    let papel_str: String = row.try_get("papel").unwrap_or_default();
    let escopo: String = row.try_get("escopo").unwrap_or_default();
    if !matches!(escopo.as_str(), "leitura" | "operacao" | "admin") {
        return Some(Err("escopo de aparelho inválido"));
    }
    // S1: um aparelho com escopo `leitura` ou `operacao` jamais herda papel `Administrador`
    // no `Ator` global (evitando escalada em `/api/v1/areas`, `/api/v1/nos`, `/api/v1/auditoria`, etc.).
    let papel = if papel_str == "administrador" && escopo == "admin" {
        crate::config::Papel::Administrador
    } else {
        crate::config::Papel::Usuario
    };
    Some(Ok((
        Ator {
            pessoa,
            nome,
            papel,
            tipo_ator: crate::config::TipoAtor::Pessoa,
            escopos: Vec::new(),
        },
        escopo,
    )))
}

/// M1-WIRE-1a: `Authorization: DPoP` (aparelho com prova por pedido, `CM-11`) antes da
/// abstração única; parâmetro de URL com cara de credencial segue recusado em [`autenticar`].
#[allow(clippy::result_large_err)]
async fn autenticar_pedido(
    srv: &Srv,
    partes: &mut axum::http::request::Parts,
    par: SocketAddr,
) -> Result<(Result<Ator, &'static str>, Credencial), ErroApi> {
    if !crate::autenticacao::parametro_proibido(partes.uri.query())
        && let Some(r) = crate::m1_aparelhos::autenticar_dpop(srv, partes).await
    {
        return r;
    }
    // M1-WIRE-2a (`CM-24.3`): token estrito `avisos:ler` (`Authorization: Avisos`), só em
    // `GET /api/v1/avisos/{ref}`; em qualquer outra rota é `403 escopo_proibido`.
    if !crate::autenticacao::parametro_proibido(partes.uri.query())
        && let Some(r) = crate::m1_push::autenticar_avisos(srv, partes).await
    {
        return r;
    }
    let (id, cred, pendente) =
        autenticar_com_2fa(srv, &partes.headers, partes.uri.query(), par).await?;
    partes.extensions.insert(DoisFatoresPendente(pendente));
    Ok((id, cred))
}

fn segmento_unico_seguro(s: &str) -> bool {
    !s.is_empty() && !s.contains('/') && !s.contains("..") && !s.contains('%')
}

fn rota_permitida_com_2fa_pendente(m: &Method, caminho: &str) -> bool {
    if caminho.contains("..") || caminho.contains('%') {
        return false;
    }
    if matches!(
        (m, caminho),
        (&Method::GET, "/saude")
            | (&Method::GET, "/api/v1/sessao-web/atual")
            | (&Method::POST, "/api/v1/sessao-web/sair")
            | (&Method::POST, "/api/v1/aparelhos/sair")
            | (&Method::GET, "/api/v1/config/conta")
            | (&Method::GET, "/api/v1/config/conta/passkeys")
            | (&Method::POST, "/api/v1/config/conta/dois-passos/iniciar")
            | (&Method::POST, "/api/v1/config/conta/dois-passos/confirmar")
            | (
                &Method::POST,
                "/api/v1/config/conta/passkeys/registrar/iniciar"
            )
            | (
                &Method::POST,
                "/api/v1/config/conta/passkeys/registrar/concluir"
            )
            | (&Method::POST, "/api/v1/auth/titular/desafios")
            | (&Method::POST, "/api/v1/sessao-web/entrar")
            | (&Method::POST, "/api/v1/sessao-web/dois-passos/verificar")
            | (&Method::POST, "/api/v1/sessao-web/passkey/iniciar")
            | (&Method::POST, "/api/v1/sessao-web/passkey/concluir")
            | (&Method::POST, "/api/v1/sessao-web/recuperar-senha")
            | (&Method::POST, "/api/v1/sessao-web/redefinir-senha")
            | (&Method::POST, "/api/v1/convites/validar")
            | (&Method::POST, "/api/v1/convites/aceitar")
    ) {
        return true;
    }
    if *m == Method::GET
        && caminho
            .strip_prefix("/api/v1/auth/titular/desafios/")
            .is_some_and(segmento_unico_seguro)
    {
        return true;
    }
    if *m == Method::POST
        && caminho
            .strip_prefix("/api/v1/auth/titular/desafios/")
            .and_then(|r| r.strip_suffix("/confirmar"))
            .is_some_and(segmento_unico_seguro)
    {
        return true;
    }
    false
}

/// A abstração única (S-5) mais o cookie de navegador (C-11) e tokens de aparelho (`C3-08`):
/// proxy e `Authorization` vêm antes; depois o cookie de sessão web.
#[allow(clippy::result_large_err)]
async fn autenticar_com_2fa(
    srv: &Srv,
    c: &HeaderMap,
    consulta: Option<&str>,
    par: SocketAddr,
) -> Result<(Result<Ator, &'static str>, Credencial, bool), ErroApi> {
    let modo = match via(c) {
        Via::Proxy => "proxy",
        Via::Bearer => "bearer",
        Via::Cookie => "cookie",
        Via::Nenhuma => "nenhum",
    };
    // S-5 (Base-2, item 2.4): parâmetro de URL com cara de credencial é
    // recusado antes de olhar cookie, proxy ou `Bearer`, mesmo que estes
    // sejam válidos.
    if crate::autenticacao::parametro_proibido(consulta) {
        return Ok((
            Err(crate::autenticacao::TOKEN_NA_URL),
            Credencial {
                modo,
                sessao_web: None,
                escopo_aparelho: None,
            },
            false,
        ));
    }
    if !c.contains_key(crate::autenticacao::CABECALHO_PROXY)
        && !c.contains_key(header::AUTHORIZATION)
        && let Some(r) = crate::sessao_web::autenticar_com_2fa_async(srv, c).await
    {
        return match r {
            Ok((a, resumo, pendente)) => Ok((
                Ok(a),
                Credencial {
                    modo: "cookie",
                    sessao_web: Some(resumo),
                    escopo_aparelho: None,
                },
                pendente,
            )),
            Err(crate::sessao_web::ErroAuthWeb::NaoAutenticado(m)) => Ok((
                Err(m),
                Credencial {
                    modo: "cookie",
                    sessao_web: None,
                    escopo_aparelho: None,
                },
                false,
            )),
            Err(crate::sessao_web::ErroAuthWeb::Banco(e)) => {
                crate::util::registrar(&format!("erro interno na autenticação web: {e}"));
                Err(ErroApi::novo(
                    503,
                    "servico.indisponivel",
                    "Serviço temporariamente ocupado; tente novamente.",
                    true,
                ))
            }
        };
    }
    let res = srv.aut.autenticar(c, consulta, par);
    if res.is_err()
        && srv.cfg.token_pessoa_teste_permitido()
        && !c.contains_key(crate::autenticacao::CABECALHO_PROXY)
        && let Some(tok) = crate::autenticacao::token_do_pedido(c)
        && let Some(r_ap) = autenticar_token_aparelho(srv, &tok).await
    {
        return match r_ap {
            Ok((ator, esc)) => Ok((
                Ok(ator),
                Credencial {
                    modo: "bearer",
                    sessao_web: None,
                    escopo_aparelho: Some(esc),
                },
                false,
            )),
            Err(m) => Ok((
                Err(m),
                Credencial {
                    modo: "bearer",
                    sessao_web: None,
                    escopo_aparelho: None,
                },
                false,
            )),
        };
    }
    Ok((
        res,
        Credencial {
            modo,
            sessao_web: None,
            escopo_aparelho: None,
        },
        false,
    ))
}

pub fn muitos(m: &str) -> ErroApi {
    ErroApi::novo(429, "acesso.taxa_excedida", m, true)
}

/// Z1 (F11): `429` com a espera exata em `detalhes.retry_after_s` (mínimo 1 s), que vira o
/// cabeçalho `Retry-After`. Só para teto com espera conhecida (janela); os de concorrência
/// (vagas) usam [`muitos`], sem espera inventada.
pub fn muitos_em(m: &str, espera_s: u64) -> ErroApi {
    ErroApi::novo(429, "acesso.taxa_excedida", m, true)
        .com_detalhes(serde_json::json!({ "retry_after_s": espera_s.max(1) }))
}

/// : porta de `Host` comum ao filtro e à camada de fora. `Ok(true)`: host só
/// de webhook numa rota pública de webhook; `Ok(false)`: segue; `Err`: a resposta pronta
/// (`400` Host inválido, `421` Host desconhecido, `404` rota que não é de webhook no host de
/// webhook ou `/api/orq/*` num host isolado), sempre antes de autenticar e sem nada do portal.
async fn decidir_porta_de_host(
    srv: &Srv,
    cab: &HeaderMap,
    uri: &axum::http::Uri,
    metodo: &Method,
    caminho: &str,
) -> Result<bool, Box<Response>> {
    let nao_encontrado = || {
        let r = ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false)
            .into_response();
        cabecalhos_ponte(srv, caminho, r)
    };
    match crate::c4_ponte::porta_do_host(srv, cab, uri).await {
        crate::c4_ponte::PortaHost::Segue => {
            // `/api/orq/*` não passa pelo filtro (é mesclado depois dele): num host isolado,
            // `404` aqui, como o filtro faz com as rotas do portal.
            if caminho_orq(caminho) && crate::c4_ponte::host_isolado(srv, cab).await {
                return Err(Box::new(nao_encontrado()));
            }
            Ok(false)
        }
        crate::c4_ponte::PortaHost::Invalido => {
            let r = ErroApi::novo(
                400,
                "pedido.host_invalido",
                "Host ausente ou inválido.",
                false,
            )
            .into_response();
            Err(Box::new(cabecalhos_ponte(srv, caminho, r)))
        }
        // : host só de webhook. Fora das rotas públicas de webhook, `404` (nenhum cookie é
        // lido nem emitido, nada do portal sai).
        crate::c4_ponte::PortaHost::Webhook => {
            if crate::borda_access::rota_publica_de_webhook(metodo, caminho) {
                Ok(true)
            } else {
                Err(Box::new(nao_encontrado()))
            }
        }
        crate::c4_ponte::PortaHost::Desconhecido => {
            let r = ErroApi::novo(
                421,
                "pedido.host_desconhecido",
                "Este endereço não é atendido aqui.",
                false,
            )
            .into_response();
            Err(Box::new(cabecalhos_ponte(srv, caminho, r)))
        }
    }
}

fn caminho_orq(caminho: &str) -> bool {
    caminho == "/api/orq" || caminho.starts_with("/api/orq/")
}

/// : camada de fora do app inteiro (`montar_app`), para o que é mesclado depois do filtro
/// (`/api/orq/*`: API do núcleo, nós e MCP). Mesma porta de `Host` do filtro.
pub async fn porta_de_host(State(srv): State<Arc<Srv>>, req: Request, next: Next) -> Response {
    let caminho = req.uri().path().to_owned();
    let decisao =
        decidir_porta_de_host(&srv, req.headers(), req.uri(), req.method(), &caminho).await;
    match decisao {
        Ok(_) => next.run(req).await,
        Err(r) => *r,
    }
}

/// O filtro (S-5 a S-7, S-44, S-45).
pub async fn filtro(
    State(srv): State<Arc<Srv>>,
    ConnectInfo(par): ConnectInfo<Par>,
    req: Request,
    next: Next,
) -> Response {
    let caminho = req.uri().path().to_owned();
    let cl = classe(&caminho);
    let metodo = req.method().clone();
    let gz = cl == Classe::ApiV1
        && metodo != Method::HEAD
        && !rota_arquivos_binaria(&caminho)
        && crate::web::aceita_gzip(req.headers());
    // : porta de `Host` (a mesma da camada de fora, [`porta_de_host`]; aqui também
    // para quem monta só `api::rotas`).
    let host_webhook =
        match decidir_porta_de_host(&srv, req.headers(), req.uri(), req.method(), &caminho).await {
            Ok(w) => w,
            Err(r) => return *r,
        };
    // : host da hospedagem por caminho. Tudo nele é o roteamento por caminho
    // (`c4_caminho`), antes de autenticar e sem ler cookie: nada do portal (HTML, API, `/saude`,
    // WS, `/_nucleo/*`) responde nele.
    if let Some(alvo) = crate::c4_ponte::alvo_caminho(&srv, req.headers()).await {
        return match resolver_ip_cliente(&srv, &par, req.headers()) {
            Ok(ip) => {
                if let Err(e) = srv.filtro_l7.decidir(ip) {
                    return crate::c4_estatico::emoldurar_fechada(&srv, e.into_response());
                }
                let r = crate::c4_caminho::atender(&srv, ip, alvo, req).await;
                srv.filtro_l7.registrar_resposta(
                    &srv,
                    ip,
                    false,
                    r.status().as_u16(),
                    crate::util::agora_unix(),
                );
                r
            }
            Err(e) => crate::c4_estatico::emoldurar_fechada(&srv, e.into_response()),
        };
    }
    // F1 da frente de plugins: `plugins.<dominio_apps>` serve só as vistas de plugin
    // (`c4_plugins::servir_vista`), antes de autenticar e sem ler cookie nenhum.
    if !rota_do_host_isolado(&caminho)
        && let Some((portal, host)) = crate::c4_ponte::alvo_plugins(&srv, req.headers()).await
    {
        return crate::c4_plugins::servir_vista(
            &srv,
            portal.as_deref(),
            &host,
            req.method(),
            req.uri(),
            req.headers(),
        )
        .await;
    }
    // E1 (C4-27.2, C4-32): fora de `/_nucleo/*`, o host de um publicado é o servidor de conteúdo
    // estático. Antes de autenticar e sem passar pelas rotas do portal: nenhuma credencial do
    // portal é lida e nenhuma rota do portal responde nesse host.
    if !rota_do_host_isolado(&caminho)
        && let Some(alvo) = crate::c4_ponte::alvo_publicado(&srv, req.headers()).await
    {
        return match resolver_ip_cliente(&srv, &par, req.headers()) {
            Ok(ip) => {
                // C11-23: origem bloqueada não chega ao conteúdo do publicado.
                if let Err(e) = srv.filtro_l7.decidir(ip) {
                    return cabecalhos_ponte(&srv, &caminho, e.into_response());
                }
                let r = crate::c4_estatico::servir(
                    &srv,
                    ip,
                    alvo,
                    req.method(),
                    req.uri(),
                    req.headers(),
                )
                .await;
                srv.filtro_l7.registrar_resposta(
                    &srv,
                    ip,
                    false,
                    r.status().as_u16(),
                    crate::util::agora_unix(),
                );
                r
            }
            Err(e) => cabecalhos_ponte(&srv, &caminho, e.into_response()),
        };
    }
    // I-2e (C4-02.1): host de apps/publicados só responde `/_nucleo/*`, e `/_nucleo/*` só
    // responde nele. Antes de autenticar: cookie do portal nunca é lido no host isolado.
    let isolado = crate::c4_ponte::host_isolado(&srv, req.headers()).await;
    if isolado != rota_do_host_isolado(&caminho) {
        let r = ErroApi::novo(404, "recurso.nao_encontrado", "Rota desconhecida.", false)
            .into_response();
        return cabecalhos_ponte(&srv, &caminho, r);
    }
    // Borda: JWT do Cloudflare Access no host do portal (`borda_access.rs`). Portão extra antes
    // da autenticação; não autentica ninguém. Apps e publicados têm regra própria.
    // : o host só de webhook também não é o portal (só as rotas públicas de webhook chegam
    // aqui nele).
    let barrado_na_borda = if isolado || host_webhook {
        None
    } else {
        srv.borda_access
            .portao(
                &srv.cfg.cadernos.borda.access,
                &caminho,
                req.headers(),
                crate::util::agora_unix(),
            )
            .await
    };
    // C11-24: o escudo conta pela mesma origem que o filtro usa; `/interno/*` (laço) não conta.
    let ip_escudo = if caminho.starts_with("/interno/") || cl == Classe::Web {
        None
    } else {
        resolver_ip_cliente(&srv, &par, req.headers()).ok()
    };
    let mut autenticado = false;
    let resultado = match barrado_na_borda {
        Some(e) => Err(e),
        None => antes(&srv, par, req).await,
    };
    let mut r = match resultado {
        Ok(req) => {
            autenticado = req
                .extensions()
                .get::<Identidade>()
                .is_some_and(|i| i.0.is_ok());
            next.run(req).await
        }
        Err(e) => e.into_response(),
    };
    if let Some(ip) = ip_escudo {
        let autenticado_escudo =
            autenticado || r.extensions().get::<AutenticadoEscudoL7>().is_some();
        srv.filtro_l7.registrar_resposta(
            &srv,
            ip,
            autenticado_escudo,
            r.status().as_u16(),
            crate::util::agora_unix(),
        );
    }
    if cl == Classe::Web {
        let mut origens_dinamicas = Vec::new();
        if let Some(plugins) = crate::c4_ponte::origem_plugins_atual(&srv).await {
            origens_dinamicas.push(plugins);
        }
        if let Some(caminho) = crate::c4_ponte::origem_caminho_atual(&srv).await {
            origens_dinamicas.push(caminho);
        }
        return cabecalhos_web(&srv, r, &origens_dinamicas);
    }
    if r.status().as_u16() >= 400
        && r.status() != StatusCode::RANGE_NOT_SATISFIABLE
        && !e_json(r.headers())
    {
        // Erro que nasceu fora das rotas (extrator do axum): formato único.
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
        let erro = ErroApi::novo(status, codigo, mensagem, s >= 500);
        let mut nova = com_retry_after_original(erro, r.headers());
        if let Some(a) = r.headers().get(header::ALLOW).cloned() {
            nova.headers_mut().insert(header::ALLOW, a);
        }
        r = nova;
    }
    if cl == Classe::Ponte {
        return cabecalhos_ponte(&srv, &caminho, r);
    }
    let status = r.status();
    let csp = csp_da_rota_api(&caminho);
    let h = r.headers_mut();
    // GET /api/v1/publico/aparencia entrega dados públicos com ETag + Cache-Control: no-cache;
    // todas as demais rotas da API v1 mantêm no-store forçado.
    let preservar_cache_control = metodo == Method::GET
        && caminho == "/api/v1/publico/aparencia"
        && matches!(status, StatusCode::OK | StatusCode::NOT_MODIFIED)
        && h.contains_key(header::CACHE_CONTROL);
    if !preservar_cache_control {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if rota_arquivos_vps(&caminho) {
        h.insert(
            "cross-origin-resource-policy",
            HeaderValue::from_static("same-origin"),
        );
    }
    if csp == CSP_PREVIA {
        h.insert("x-dns-prefetch-control", HeaderValue::from_static("off"));
    }
    if cl == Classe::ApiV1 {
        // C-9: a versão dos ativos em toda resposta da API.
        if let Ok(v) = HeaderValue::from_str(&srv.ativos.versao) {
            h.insert("x-versao-ativos", v);
        }
        if srv.cfg.tls_consumo.is_some() {
            h.insert(
                header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static(crate::web::HSTS),
            );
        }
        if gz && r.status() != StatusCode::PARTIAL_CONTENT {
            r = comprimir_json(r).await;
        }
    }
    r
}

/// Z1 (F11): no reembrulho de erro não-JSON, mantém o `Retry-After` que a
/// resposta original trazia; em segundos, também vai para `detalhes.retry_after_s`.
fn com_retry_after_original(erro: ErroApi, original: &HeaderMap) -> Response {
    let Some(ra) = original.get(header::RETRY_AFTER).cloned() else {
        return erro.into_response();
    };
    let segundos = ra.to_str().ok().and_then(|v| v.trim().parse::<u64>().ok());
    let erro = match segundos {
        Some(s) if erro.detalhes.is_none() => {
            erro.com_detalhes(serde_json::json!({ "retry_after_s": s }))
        }
        _ => erro,
    };
    let mut r = erro.into_response();
    r.headers_mut().insert(header::RETRY_AFTER, ra);
    r
}

/// I-2h (N3A §5): `Permissions-Policy` do portal com o microfone liberado para a própria origem,
/// para o ditado. Igual a `web::PERMISSIONS_POLICY` salvo `microphone=(self)`.
pub const PERMISSIONS_POLICY_MICROFONE: &str = "camera=(), microphone=(self), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), display-capture=()";

/// `Permissions-Policy` com microfone (I-2h). Só vale quando
/// `cfg.cadernos.c5_ditado.microfone_no_portal()` liga (ver [`permissions_policy_do_portal`]).
pub fn permissions_policy_microfone() -> &'static str {
    PERMISSIONS_POLICY_MICROFONE
}

/// `Permissions-Policy` das páginas do portal: a de sempre, ou com microfone se a I-2h ligar.
pub fn permissions_policy_do_portal(srv: &Srv) -> &'static str {
    if srv.cfg.cadernos.c5_ditado.microfone_no_portal()
        || srv.voz_ativa.load(std::sync::atomic::Ordering::Relaxed)
    {
        permissions_policy_microfone()
    } else {
        crate::web::PERMISSIONS_POLICY
    }
}

/// C-8 / PS-C4: cabeçalhos das páginas e dos ativos (CSP `frame-src` fechada, jamais `COEP`).
/// `origens_dinamicas` inclui vistas de plugin e o host da hospedagem por caminho no `frame-src`.
fn cabecalhos_web(srv: &Srv, mut r: Response, origens_dinamicas: &[String]) -> Response {
    let h = r.headers_mut();
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    let csp_valor = if srv.cfg.origens_apps_permitidas.is_empty() && origens_dinamicas.is_empty() {
        HeaderValue::from_static(crate::web::CSP_WEB)
    } else {
        let mut origens = srv.cfg.origens_apps_permitidas.clone();
        origens.extend(origens_dinamicas.iter().cloned());
        let csp = crate::web::csp_web_com_origens(&origens);
        HeaderValue::from_str(&csp)
            .unwrap_or_else(|_| HeaderValue::from_static(crate::web::CSP_WEB))
    };
    h.insert(header::CONTENT_SECURITY_POLICY, csp_valor);
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static(crate::web::COOP),
    );
    h.insert(
        "permissions-policy",
        HeaderValue::from_static(permissions_policy_do_portal(srv)),
    );
    if srv.cfg.tls_consumo.is_some() {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(crate::web::HSTS),
        );
    }
    r
}

/// I-2e: CSP padrão da classe Ponte quando a rota não fixou a sua (erros, `204`, `303`).
pub const CSP_PONTE: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// I-2e (C4-04.4): teto de corpo das rotas da ponte, abaixo do teto geral.
fn limite_corpo_ponte(metodo: &Method, caminho: &str) -> Option<usize> {
    match (metodo.as_str(), caminho) {
        ("POST", "/_nucleo/entrar") | ("POST", "/_nucleo/pub-senha") => Some(4 * 1024),
        ("POST", "/_nucleo/ponte/rascunho")
        | ("POST", "/_nucleo/ponte/rotear")
        | ("POST", "/_nucleo/ponte/conversas") => Some(64 * 1024),
        ("POST", "/_nucleo/ponte/tela") => Some(4 * 1024),
        ("POST", "/_nucleo/publicado/mensagem") => Some(16 * 1024),
        ("PUT", "/_nucleo/previa/estado") => Some(1024 * 1024),
        _ if rota_do_host_isolado(caminho) => Some(4 * 1024),
        _ => None,
    }
}

/// I-2e (C4-06.4): cabeçalhos da classe Ponte. Mantém a CSP, o `Referrer-Policy` e o
/// `Cache-Control` que a rota fixou (tabela do caderno) e completa o resto; nunca CORS; só
/// `Set-Cookie` `__Host-{app|pub|previa}_*` e só em `/_nucleo/*` (lançador do portal: nenhum).
fn cabecalhos_ponte(srv: &Srv, caminho: &str, mut r: Response) -> Response {
    let isolado = rota_do_host_isolado(caminho);
    let h = r.headers_mut();
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP_PONTE),
        );
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if !h.contains_key(header::REFERRER_POLICY) {
        h.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let sem_moldura = h
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| v.contains("frame-ancestors 'none'") || !v.contains("frame-ancestors"));
    if sem_moldura {
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    } else {
        h.remove(header::X_FRAME_OPTIONS);
    }
    if !h.contains_key("cross-origin-opener-policy") {
        h.insert(
            "cross-origin-opener-policy",
            HeaderValue::from_static(crate::web::COOP),
        );
    }
    if isolado && !h.contains_key("cross-origin-resource-policy") {
        h.insert(
            "cross-origin-resource-policy",
            HeaderValue::from_static("same-origin"),
        );
    }
    if !h.contains_key("permissions-policy") {
        h.insert(
            "permissions-policy",
            HeaderValue::from_static(crate::web::PERMISSIONS_POLICY),
        );
    }
    let cors: Vec<header::HeaderName> = h
        .keys()
        .filter(|k| k.as_str().starts_with("access-control-"))
        .cloned()
        .collect();
    for k in cors {
        h.remove(k);
    }
    let biscoitos: Vec<HeaderValue> = h.get_all(header::SET_COOKIE).iter().cloned().collect();
    h.remove(header::SET_COOKIE);
    if isolado {
        for b in biscoitos {
            let ok = b.to_str().is_ok_and(|t| {
                ["__Host-app_", "__Host-pub_", "__Host-previa_"]
                    .iter()
                    .any(|p| t.starts_with(p))
            });
            if ok {
                h.append(header::SET_COOKIE, b);
            }
        }
    }
    if srv.cfg.tls_consumo.is_some() {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(crate::web::HSTS),
        );
    }
    r
}

/// C-5 / PS-A9: JSON da API em `gzip` quando anunciado (o fluxo ao vivo, `206` e binários não).
async fn comprimir_json(r: Response) -> Response {
    if r.status() == StatusCode::PARTIAL_CONTENT
        || r.status() == StatusCode::NOT_MODIFIED
        || r.status() == StatusCode::RANGE_NOT_SATISFIABLE
        || !e_json(r.headers())
        || r.headers().contains_key(header::CONTENT_ENCODING)
    {
        return r;
    }
    let (mut partes, corpo) = r.into_parts();
    let Ok(b) = axum::body::to_bytes(corpo, 64 * 1024 * 1024).await else {
        return ErroApi::interno("corpo da resposta").into_response();
    };
    partes
        .headers
        .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    if b.len() < 64 {
        return Response::from_parts(partes, Body::from(b));
    }
    match crate::web::gzip(&b) {
        Some(z) => {
            partes.headers.remove(header::CONTENT_LENGTH);
            partes
                .headers
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            Response::from_parts(partes, Body::from(z))
        }
        None => Response::from_parts(partes, Body::from(b)),
    }
}

fn e_json(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"))
}

// ------------------------------------------------------------ Z1: IP do cliente (F1)

/// Z1 (F1): `[cadernos.ip_cliente]` — de quem aceitar o IP encaminhado, e por qual cabeçalho.
///
/// **Emenda proposta ao C3-04.1, pendente do ok do Leo (PLANO-Z, Q1).** O caderno só confia
/// em proxy por soquete Unix com `SO_PEERCRED` e, em TCP, ignora todo cabeçalho encaminhado.
/// O `servico` escuta em TCP atrás do gateway, então pelo caderno todo teto "por IP" vira
/// global. A emenda: uma lista fechada de proxies confiáveis (IP exato ou faixa CIDR do
/// **par TCP**), vazia por padrão, e **um** cabeçalho escolhido aqui. Com a lista vazia, ou
/// com o par fora dela, vale o IP do soquete e o cabeçalho é ignorado. Nunca se confia em
/// `cf-connecting-ip`, `x-real-ip` ou `x-forwarded-for` só porque o par é privado ou loopback.
/// Soquete Unix do caderno: `soquete_proxy` abre um soquete Unix só para o proxy da
/// borda; cada conexão tem o UID conferido por `SO_PEERCRED` contra `uids_proxy` e, passando,
/// o cabeçalho escolhido vale sempre. **Laço local nunca entra em `proxies_confiaveis`**
/// (`127.0.0.0/8`, `::1`, ou faixa que os contenha): qualquer processo da máquina conecta no
/// laço, então confiar nele é confiar em todo processo. Proxy na mesma máquina usa o soquete.
///
/// Também guarda `ids_extensao_chrome` (F9): os ids de extensão cuja `Origin`
/// `chrome-extension://<id>` é aceita nas rotas da extensão (lista vazia: nenhum).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigIpCliente {
    /// IPs ou faixas CIDR (`127.0.0.1`, `10.0.0.0/8`, `::1`) do par TCP em quem se confia.
    pub proxies_confiaveis: Vec<String>,
    /// O único cabeçalho lido do proxy confiável: `cf-connecting-ip`, `x-real-ip` ou
    /// `x-forwarded-for` (vale o último salto). Sem ele, o cabeçalho nunca é lido.
    pub cabecalho: Option<String>,
    /// F9: ids (32 letras `a`..`p`) das extensões Chrome aceitas como `Origin`.
    pub ids_extensao_chrome: Vec<String>,
    /// Caminho do soquete Unix do proxy (ex.: `/run/orq/proxy.sock`). Sem ele, não há
    /// soquete.
    pub soquete_proxy: Option<std::path::PathBuf>,
    /// UIDs aceitos no soquete do proxy (`SO_PEERCRED`). Obrigatório com `soquete_proxy`.
    pub uids_proxy: Vec<u32>,
}

impl ConfigIpCliente {
    /// Avisos da subida (não impedem subir): entrada de `proxies_confiaveis` que cobre o laço
    /// local. Ela é ignorada sempre ([`par_confiavel`]); quem atualiza com `127.0.0.1` na lista
    /// sobe, com o aviso, e o IP encaminhado pelo laço deixa de valer até o proxy passar para
    /// `soquete_proxy`.
    pub fn avisos(&self) -> Vec<String> {
        self.proxies_confiaveis
            .iter()
            .filter(|p| faixa_de_ip(p).is_some_and(faixa_cobre_laco))
            .map(|p| {
                format!(
                    "proxies_confiaveis: \"{p}\" cobre o laço local e é ignorado (qualquer \
                     processo da máquina conecta no laço); proxy na mesma máquina usa soquete_proxy."
                )
            })
            .collect()
    }
}

/// A faixa contém algum endereço de laço local (`127.0.0.0/8` ou `::1`)?
fn faixa_cobre_laco((rede, bits): (IpAddr, u8)) -> bool {
    match rede {
        IpAddr::V4(_) => {
            ip_na_faixa(
                IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 0)),
                (rede, bits),
            ) || (bits >= 8 && normalizar_laco(rede))
        }
        IpAddr::V6(_) => ip_na_faixa(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), (rede, bits)),
    }
}

fn normalizar_laco(ip: IpAddr) -> bool {
    nucleo_equipe::c3::middleware_e_ip::normalizar_ip(ip).is_loopback()
}

/// Cabeçalhos que a config pode escolher (um só).
const CABECALHOS_IP_ENCAMINHADO: &[&str] = &["cf-connecting-ip", "x-real-ip", "x-forwarded-for"];

impl ConfigIpCliente {
    /// Conferência na subida (`ConfigCadernos::conferir`).
    pub fn conferir(&self) -> Result<(), String> {
        for p in &self.proxies_confiaveis {
            if faixa_de_ip(p).is_none() {
                return Err(format!(
                    "proxies_confiaveis: \"{p}\" não é IP nem faixa CIDR válida (prefixo /0 recusado)."
                ));
            }
        }
        if let Some(caminho) = &self.soquete_proxy {
            if !caminho.is_absolute() {
                return Err("soquete_proxy deve ser caminho absoluto.".to_owned());
            }
            if self.uids_proxy.is_empty() {
                return Err("soquete_proxy pede uids_proxy (os UIDs do proxy).".to_owned());
            }
            if self.cabecalho.is_none() {
                return Err("soquete_proxy pede cabecalho (o IP do cliente vem dele).".to_owned());
            }
        } else if !self.uids_proxy.is_empty() {
            return Err("uids_proxy sem soquete_proxy.".to_owned());
        }
        if let Some(c) = &self.cabecalho
            && !CABECALHOS_IP_ENCAMINHADO.contains(&c.as_str())
        {
            return Err(
                "cabecalho deve ser cf-connecting-ip, x-real-ip ou x-forwarded-for.".to_owned(),
            );
        }
        for id in &self.ids_extensao_chrome {
            if !id_de_extensao_valido(id) {
                return Err(format!(
                    "ids_extensao_chrome: \"{id}\" não é id de extensão (32 letras de a a p)."
                ));
            }
        }
        Ok(())
    }
}

/// O IP do cliente, resolvido pelo filtro e deixado nas extensões do pedido (F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCliente(pub IpAddr);

/// `IP` ou `IP/prefixo` (normalizado; prefixo `0` recusado).
fn faixa_de_ip(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = match s.trim().split_once('/') {
        Some((ip, b)) => (ip, Some(b.parse::<u8>().ok()?)),
        None => (s.trim(), None),
    };
    let ip = nucleo_equipe::c3::middleware_e_ip::normalizar_ip(ip.parse::<IpAddr>().ok()?);
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(max);
    if bits == 0 || bits > max {
        return None;
    }
    Some((ip, bits))
}

fn ip_na_faixa(ip: IpAddr, (rede, bits): (IpAddr, u8)) -> bool {
    match (ip, rede) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    }
}

/// O par TCP está na lista de proxies confiáveis? (Lista vazia: nunca; laço local: nunca,
/// mesmo que a lista o traga.)
fn par_confiavel(cfg: &ConfigIpCliente, ip_par: IpAddr) -> bool {
    !normalizar_laco(ip_par)
        && cfg
            .proxies_confiaveis
            .iter()
            .filter_map(|p| faixa_de_ip(p))
            .any(|f| ip_na_faixa(ip_par, f))
}

/// Por que o cabeçalho do proxy confiável foi recusado (o filtro responde `400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErroIpEncaminhado {
    Duplicado,
    Invalido,
}

/// F1, a conta em si: o IP do soquete, salvo par confiável com o cabeçalho escolhido.
/// Par confiável: o soquete Unix do proxy (UID já conferido) ou par TCP da lista, fora do laço.
/// Par confiável sem o cabeçalho: IP do par. Cabeçalho repetido ou ilegível: erro.
fn ip_encaminhado(
    cfg: &ConfigIpCliente,
    par: &Par,
    cab: &HeaderMap,
) -> Result<IpAddr, ErroIpEncaminhado> {
    use nucleo_equipe::c3::middleware_e_ip::normalizar_ip;
    let ip_par = normalizar_ip(par.0.ip());
    let Some(nome) = cfg.cabecalho.as_deref() else {
        return Ok(ip_par);
    };
    let confiavel = match par.1 {
        ViaPar::ProxyUds { .. } => true,
        ViaPar::Tcp => par_confiavel(cfg, ip_par),
    };
    if !confiavel {
        return Ok(ip_par);
    }
    let mut valores = cab.get_all(nome).iter();
    let Some(v) = valores.next() else {
        return Ok(ip_par);
    };
    if valores.next().is_some() {
        return Err(ErroIpEncaminhado::Duplicado);
    }
    let v = v.to_str().map_err(|_| ErroIpEncaminhado::Invalido)?;
    let cru = if nome == "x-forwarded-for" {
        // O último salto é o que o proxy confiável acrescentou; os anteriores vêm do cliente.
        v.rsplit(',').next().unwrap_or_default()
    } else {
        v
    };
    cru.trim()
        .parse::<IpAddr>()
        .map(normalizar_ip)
        .map_err(|_| ErroIpEncaminhado::Invalido)
}

/// Filtro: resolve o IP e recusa com `400` o cabeçalho repetido ou ilegível de proxy confiável.
pub(crate) fn resolver_ip_cliente(
    srv: &Srv,
    par: &Par,
    cab: &HeaderMap,
) -> Result<IpAddr, ErroApi> {
    ip_encaminhado(&srv.cfg.cadernos.ip_cliente, par, cab).map_err(|e| {
        let m = match e {
            ErroIpEncaminhado::Duplicado => "Cabeçalho de IP encaminhado repetido.",
            ErroIpEncaminhado::Invalido => "Cabeçalho de IP encaminhado inválido.",
        };
        ErroApi::novo(400, "pedido.invalido", m, false).com_detalhes(serde_json::json!({
            "regra": "C3-04.1"
        }))
    })
}

/// Z1 (F1, contrato da seção 2.0 do PLANO-Z): o IP do cliente, para todo limitador.
/// Nunca falha: sem proxy confiável (padrão), é o IP do soquete; com proxy confiável, o
/// cabeçalho escolhido em `[cadernos.ip_cliente]`. O cabeçalho repetido ou ilegível o filtro
/// já recusou com `400`; se chegar aqui assim mesmo, vale o IP do par. IPv4 mapeado em IPv6
/// sai como IPv4. Dentro de uma rota, prefira a extensão [`IpCliente`], que é o mesmo valor.
pub fn ip_do_cliente(srv: &Srv, par: &Par, cab: &HeaderMap) -> IpAddr {
    ip_encaminhado(&srv.cfg.cadernos.ip_cliente, par, cab)
        .unwrap_or_else(|_| nucleo_equipe::c3::middleware_e_ip::normalizar_ip(par.0.ip()))
}

/// Z1 (F1, contrato da seção 2.0): chave de contagem por IP (`C3-04.2`): `a.b.c.d/32` ou o
/// prefixo IPv6 `/64` (todo um /64 conta como um cliente).
pub fn chave_ip(ip: IpAddr) -> String {
    nucleo_equipe::c3::middleware_e_ip::chave_ip_normalizada(ip, 64).unwrap_or_else(|_| {
        // Inalcançável (64 é prefixo aceito); falha fechada no endereço inteiro.
        let ip = nucleo_equipe::c3::middleware_e_ip::normalizar_ip(ip);
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        format!("{ip}/{bits}")
    })
}

/// Z1 (F9, C7:338-344): rotas em que a extensão Chrome fala direto com o servidor.
fn rota_da_extensao_chrome(caminho: &str) -> bool {
    let p: Vec<&str> = caminho.split('/').collect();
    matches!(
        p.as_slice(),
        [
            "",
            "api",
            "v1",
            "conexoes",
            "navegadores",
            "extensao",
            "parear" | "poll" | "caixa" | "equipe"
        ] | [
            "",
            "api",
            "v1",
            "conexoes",
            "navegadores",
            "extensao",
            "comandos",
            _,
            "responder"
        ]
    )
}

/// Z1 (F9): `Origin: chrome-extension://<id>` só vale nas rotas da extensão, só para ids de
/// `[cadernos.ip_cliente].ids_extensao_chrome` (vazia por padrão: falha fechada) e só sem
/// credencial de ambiente (`Cookie` ou cabeçalho do proxy: `CADERNO-3:56`, item 2).
fn origem_da_extensao_aceita(cfg: &ConfigIpCliente, caminho: &str, c: &HeaderMap, o: &str) -> bool {
    let Some(id) = o.strip_prefix("chrome-extension://") else {
        return false;
    };
    rota_da_extensao_chrome(caminho)
        && !c.contains_key(header::COOKIE)
        && !c.contains_key(crate::autenticacao::CABECALHO_PROXY)
        && id_de_extensao_valido(id)
        && cfg.ids_extensao_chrome.iter().any(|x| x == id)
}

/// F9: id de extensão Chrome (32 letras de `a` a `p`).
fn id_de_extensao_valido(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

#[cfg(test)]
mod testes {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn classe_da_ponte() {
        assert_eq!(classe("/_nucleo/entrar"), Classe::Ponte);
        assert_eq!(classe("/_nucleo"), Classe::Ponte);
        assert_eq!(classe("/apps/achados/abrir"), Classe::Ponte);
        assert_eq!(classe("/publicados/site/abrir"), Classe::Ponte);
        assert_eq!(classe("/previas/pvx/abrir"), Classe::Ponte);
        assert_eq!(classe("/apps//abrir"), Classe::Web);
        assert_eq!(classe("/apps/achados/abrir/x"), Classe::Web);
        assert_eq!(classe("/apps/achados"), Classe::Web);
        assert_eq!(classe("/_nucleox"), Classe::Web);
        assert_eq!(classe("/api/v1/apps/x/abrir"), Classe::ApiV1);
        assert!(rota_do_host_isolado("/_nucleo/pub-senha"));
        assert!(!rota_do_host_isolado("/apps/achados/abrir"));
    }

    #[test]
    fn teto_de_corpo_da_ponte() {
        assert_eq!(
            limite_corpo_ponte(&Method::POST, "/_nucleo/entrar"),
            Some(4096)
        );
        assert_eq!(
            limite_corpo_ponte(&Method::POST, "/_nucleo/publicado/mensagem"),
            Some(16 * 1024)
        );
        assert_eq!(
            limite_corpo_ponte(&Method::PUT, "/_nucleo/previa/estado"),
            Some(1 << 20)
        );
        assert_eq!(limite_corpo_ponte(&Method::POST, "/_nucleo/x"), Some(4096));
        assert_eq!(limite_corpo_ponte(&Method::POST, "/api/v1/x"), None);
        assert!(!CSP_PONTE.contains("unsafe"));
    }

    #[test]
    fn origem_do_referer() {
        assert_eq!(
            origem_de_url("https://tela.exemplo:8443/a/b?c"),
            Some("https://tela.exemplo:8443")
        );
        assert_eq!(origem_de_url("http://x"), Some("http://x"));
        assert_eq!(origem_de_url("ftp://x/"), None);
        assert_eq!(origem_de_url("sem-esquema"), None);
    }

    #[test]
    fn parametros_proibidos_na_url() {
        use crate::autenticacao::parametro_proibido as p;
        for q in [
            "token=xyz",
            "limite=1&motor_web=xyz",
            "MOTOR_WEB=1",
            "__Host-motor_web=1",
            "tok%65n=1",
            "access_token",
            "motor_sessao=a",
        ] {
            assert!(p(Some(q)), "{q}");
        }
        for q in ["limite=1&cursor=abc", "desde_evento=3", "tokens=1", "%zz=1"] {
            assert!(!p(Some(q)), "{q}");
        }
        assert!(!p(None));
    }

    #[test]
    fn rotas_com_anexos() {
        assert!(rota_com_anexos(&Method::POST, "/v1/nos/no-1/sessoes"));
        assert!(rota_com_anexos(&Method::POST, "/v1/sessoes/s1/enviar"));
        assert!(!rota_com_anexos(&Method::POST, "/v1/sessoes/s1/definir"));
        assert!(!rota_com_anexos(&Method::GET, "/v1/nos/no-1/sessoes"));
    }

    #[test]
    fn taxa_por_minuto() {
        let t = Taxa::default();
        assert!(t.contar("ana", "escrita", 2));
        assert!(t.contar("ana", "escrita", 2));
        assert!(!t.contar("ana", "escrita", 2));
        assert!(t.contar("bia", "escrita", 2));
    }

    #[test]
    fn vagas_voltam() {
        let v = Arc::new(Vagas::default());
        let a = v.pegar("ana", 1);
        assert!(a.is_some());
        assert!(v.pegar("ana", 1).is_none());
        drop(a);
        assert!(v.pegar("ana", 1).is_some());
    }

    #[test]
    fn fluxos_e_entrada_onda3() {
        assert!(caminho_de_fluxo(
            "/api/v1/areas/trabalho/navegador/abas/aba-1/fluxo"
        ));
        assert!(caminho_de_fluxo(
            "/api/v1/areas/trabalho/terminal/sessoes/term-1/fluxo"
        ));
        assert!(!caminho_de_fluxo(
            "/api/v1/areas/trabalho/navegador/abas/aba-1/navegar"
        ));
        assert!(rota_entrada_interativa(
            &Method::POST,
            "/api/v1/areas/trabalho/navegador/abas/aba-1/entrada"
        ));
        assert!(rota_entrada_interativa(
            &Method::POST,
            "/api/v1/areas/trabalho/terminal/sessoes/term-1/entrada"
        ));
        assert!(!rota_entrada_interativa(
            &Method::GET,
            "/api/v1/areas/trabalho/terminal/sessoes/term-1/entrada"
        ));
        assert!(rota_upload_navegador(
            &Method::POST,
            "/api/v1/areas/trabalho/navegador/abas/aba-1/upload"
        ));
    }

    #[test]
    fn leitura_tem_balde_proprio_5834() {
        assert!(rota_leitura(&Method::POST, "/api/v1/leituras"));
        assert!(!rota_leitura(&Method::GET, "/api/v1/leituras"));
        assert!(!rota_leitura(&Method::POST, "/api/v1/leituras/x"));
        assert!(!rota_leitura(&Method::POST, "/api/v1/sincronizar/delta"));
        assert!(!rota_entrada_interativa(&Method::POST, "/api/v1/leituras"));
    }

    #[test]
    fn costura_i2() {
        assert!(caminho_de_fluxo("/api/v1/rede/ao-vivo"));
        assert!(caminho_de_fluxo(
            "/api/v1/conexoes/navegadores/p1/sessoes/s1/fluxo"
        ));
        assert!(!caminho_de_fluxo(
            "/api/v1/conexoes/navegadores/p1/sessoes/s1/navegar"
        ));
        assert!(rota_entrada_interativa(
            &Method::POST,
            "/api/v1/conexoes/navegadores/p1/sessoes/s1/entrada"
        ));
        assert!(rota_fatia_upload(&Method::PATCH, "/api/v1/uploads/u1"));
        assert!(!rota_fatia_upload(&Method::POST, "/api/v1/uploads/u1"));
        assert!(!rota_fatia_upload(
            &Method::PATCH,
            "/api/v1/uploads/u1/concluir"
        ));
        assert!(rota_ditado(&Method::POST, "/api/v1/ditado/transcrever"));
        assert!(!rota_ditado(&Method::POST, "/api/v1/ditado/aquecer"));
        for c in ROTAS_PRE_LOGIN_COM_ORIGEM {
            assert!(rota_pre_login_com_origem(c), "{c}");
        }
        assert!(!rota_pre_login_com_origem("/api/v1/webhooks/x"));
        assert!(rota_agentes_c10_c6("/api/v1/agenda/rotinas"));
        assert!(rota_agentes_c10_c6("/api/v1/por-ti/avisos"));
        assert!(rota_agentes_c10_c6("/api/v1/avisos/emitir"));
        assert!(rota_agentes_c10_c6("/api/v1/leituras"));
        assert!(!rota_agentes_c10_c6("/api/v1/webhooks/x"));
        assert!(!rota_agentes_c10_c6("/api/v1/apps/x/avisos"));
        assert_eq!(
            PERMISSIONS_POLICY_MICROFONE,
            crate::web::PERMISSIONS_POLICY.replace("microphone=()", "microphone=(self)")
        );
    }

    // ------------------------------------------------------------ Z1

    fn cfg_ip(proxies: &[&str], cabecalho: Option<&str>) -> ConfigIpCliente {
        ConfigIpCliente {
            proxies_confiaveis: proxies.iter().map(|p| (*p).to_owned()).collect(),
            cabecalho: cabecalho.map(str::to_owned),
            ..ConfigIpCliente::default()
        }
    }

    fn cab(pares: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pares {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn ip(s: &str) -> IpAddr {
        s.parse::<IpAddr>().unwrap()
    }

    fn tcp(s: &str) -> Par {
        Par::tcp(SocketAddr::new(ip(s), 40_000))
    }

    const UDS: Par = Par(PAR_SOQUETE_UNIX, ViaPar::ProxyUds { uid: 1000 });

    #[test]
    fn z1_ip_sem_proxy_confiavel_ignora_cabecalho_forjado() {
        let forjado = cab(&[
            ("cf-connecting-ip", "203.0.113.9"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
        ]);
        // Padrão: lista vazia; nem loopback nem rede privada ganham confiança.
        let padrao = ConfigIpCliente::default();
        for par in ["127.0.0.1", "10.1.2.3", "192.168.0.7", "::1"] {
            assert_eq!(ip_encaminhado(&padrao, &tcp(par), &forjado), Ok(ip(par)));
        }
        // Cabeçalho escolhido mas lista vazia: também ignora.
        let sem_lista = cfg_ip(&[], Some("cf-connecting-ip"));
        assert_eq!(
            ip_encaminhado(&sem_lista, &tcp("10.1.2.3"), &forjado),
            Ok(ip("10.1.2.3"))
        );
        // Lista sem cabeçalho escolhido: ignora (inclusive no soquete do proxy).
        let sem_cab = cfg_ip(&["10.0.0.0/8"], None);
        assert_eq!(
            ip_encaminhado(&sem_cab, &tcp("10.1.2.3"), &forjado),
            Ok(ip("10.1.2.3"))
        );
        assert_eq!(ip_encaminhado(&sem_cab, &UDS, &forjado), Ok(ip("::1")));
        // Par externo forjando o cabeçalho do proxy: fica o IP do par.
        let cf = cfg_ip(&["10.0.0.0/8"], Some("cf-connecting-ip"));
        assert_eq!(
            ip_encaminhado(&cf, &tcp("198.51.100.4"), &forjado),
            Ok(ip("198.51.100.4"))
        );
    }

    #[test]
    fn proxy_laco_local_nunca_e_proxy_confiavel() {
        let forjado = cab(&[("cf-connecting-ip", "203.0.113.9")]);
        // Mesmo com a lista trazendo o laço (config antiga, sem passar por `conferir`).
        let cf = cfg_ip(
            &["127.0.0.1", "::1", "10.0.0.0/8"],
            Some("cf-connecting-ip"),
        );
        for par in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            let esperado = nucleo_equipe::c3::middleware_e_ip::normalizar_ip(ip(par));
            assert_eq!(ip_encaminhado(&cf, &tcp(par), &forjado), Ok(esperado));
        }
        // O soquete Unix do proxy (UID conferido no accept) lê o cabeçalho.
        assert_eq!(ip_encaminhado(&cf, &UDS, &forjado), Ok(ip("203.0.113.9")));
        // A subida avisa do laço na lista, direto ou por faixa (e sobe: quem atualiza não trava).
        for p in [
            "127.0.0.1",
            "127.0.0.0/8",
            "127.1.0.0/16",
            "::1",
            "::/1",
            "0.0.0.0/1",
            "64.0.0.0/2",
        ] {
            let c = cfg_ip(&[p], Some("x-real-ip"));
            assert!(c.conferir().is_ok(), "{p}");
            assert_eq!(c.avisos().len(), 1, "{p} deveria gerar aviso");
        }
        assert!(
            cfg_ip(&["128.0.0.0/1", "10.0.0.0/8"], Some("x-real-ip"))
                .avisos()
                .is_empty()
        );
        // Uma faixa que cobre o laço não leva junto os outros IPs dela: a faixa inteira é só
        // ignorada no laço, o resto dela segue valendo.
        let larga = cfg_ip(&["0.0.0.0/1"], Some("cf-connecting-ip"));
        assert_eq!(
            ip_encaminhado(&larga, &tcp("10.9.8.7"), &forjado),
            Ok(ip("203.0.113.9"))
        );
    }

    #[test]
    fn proxy_soquete_do_proxy_confere() {
        let base = cfg_ip(&[], Some("x-real-ip"));
        let com = |soquete: Option<&str>, uids: &[u32], cabecalho: Option<&str>| ConfigIpCliente {
            soquete_proxy: soquete.map(std::path::PathBuf::from),
            uids_proxy: uids.to_vec(),
            cabecalho: cabecalho.map(str::to_owned),
            ..base.clone()
        };
        assert!(
            com(Some("/run/orq/proxy.sock"), &[998], Some("x-real-ip"))
                .conferir()
                .is_ok()
        );
        assert!(
            com(Some("proxy.sock"), &[998], Some("x-real-ip"))
                .conferir()
                .is_err()
        );
        assert!(
            com(Some("/run/orq/proxy.sock"), &[], Some("x-real-ip"))
                .conferir()
                .is_err()
        );
        assert!(
            com(Some("/run/orq/proxy.sock"), &[998], None)
                .conferir()
                .is_err()
        );
        assert!(com(None, &[998], Some("x-real-ip")).conferir().is_err());
        let r: Result<ConfigIpCliente, _> = toml::from_str(
            "soquete_proxy = \"/run/orq/proxy.sock\"\nuids_proxy = [998]\ncabecalho = \"x-real-ip\"\n",
        );
        assert!(r.unwrap().conferir().is_ok());
    }

    #[test]
    fn z1_ip_de_proxy_confiavel_le_so_o_cabecalho_escolhido() {
        let cf = cfg_ip(&["10.0.0.0/8"], Some("cf-connecting-ip"));
        let h = cab(&[
            ("cf-connecting-ip", "203.0.113.9"),
            ("x-real-ip", "1.1.1.1"),
        ]);
        assert_eq!(ip_encaminhado(&cf, &UDS, &h), Ok(ip("203.0.113.9")));
        assert_eq!(
            ip_encaminhado(&cf, &tcp("10.9.8.7"), &h),
            Ok(ip("203.0.113.9"))
        );
        // IPv4 mapeado em IPv6 no par também casa com a lista IPv4.
        assert_eq!(
            ip_encaminhado(&cf, &tcp("::ffff:10.9.8.7"), &h),
            Ok(ip("203.0.113.9"))
        );
        // Sem o cabeçalho: IP do par.
        assert_eq!(
            ip_encaminhado(&cf, &tcp("10.9.8.7"), &cab(&[("x-real-ip", "1.1.1.1")])),
            Ok(ip("10.9.8.7"))
        );
        // Repetido ou ilegível: erro (o filtro responde 400).
        let dup = cab(&[
            ("cf-connecting-ip", "1.1.1.1"),
            ("cf-connecting-ip", "2.2.2.2"),
        ]);
        assert_eq!(
            ip_encaminhado(&cf, &UDS, &dup),
            Err(ErroIpEncaminhado::Duplicado)
        );
        assert_eq!(
            ip_encaminhado(&cf, &UDS, &cab(&[("cf-connecting-ip", "nao-e-ip")])),
            Err(ErroIpEncaminhado::Invalido)
        );
        // x-forwarded-for: vale o último salto.
        let xff = cfg_ip(&[], Some("x-forwarded-for"));
        let h = cab(&[("x-forwarded-for", "9.9.9.9, 203.0.113.9")]);
        assert_eq!(ip_encaminhado(&xff, &UDS, &h), Ok(ip("203.0.113.9")));
    }

    #[test]
    fn z1_config_ip_cliente_confere() {
        assert!(ConfigIpCliente::default().conferir().is_ok());
        assert!(
            cfg_ip(&["10.0.0.0/8", "fd00::/8", "192.0.2.7"], Some("x-real-ip"))
                .conferir()
                .is_ok()
        );
        assert!(cfg_ip(&["0.0.0.0/0"], None).conferir().is_err());
        assert!(cfg_ip(&["::/0"], None).conferir().is_err());
        assert!(cfg_ip(&["10.0.0.0/33"], None).conferir().is_err());
        assert!(cfg_ip(&["proxy.local"], None).conferir().is_err());
        assert!(cfg_ip(&[], Some("forwarded")).conferir().is_err());
        assert!(cfg_ip(&[], Some("CF-Connecting-IP")).conferir().is_err());
        let r: Result<ConfigIpCliente, _> = toml::from_str("inventado = 1\n");
        assert!(r.is_err());
    }

    #[test]
    fn z1_chave_ip_agrupa_ipv6_por_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(chave_ip(ip("203.0.113.9")), "203.0.113.9/32");
        assert_eq!(chave_ip(ip("::ffff:203.0.113.9")), "203.0.113.9/32");
        assert_eq!(chave_ip(ip("2001:db8:1:2:aaaa::1")), "2001:db8:1:2::/64");
        assert_eq!(
            chave_ip(ip("2001:db8:1:2:ffff:ffff:ffff:ffff")),
            chave_ip(ip("2001:db8:1:2::1"))
        );
        assert_ne!(
            chave_ip(ip("2001:db8:1:3::1")),
            chave_ip(ip("2001:db8:1:2::1"))
        );
    }

    const ANON: Expulsao = Expulsao::AbaixoDoTeto;
    const PESSOA: Expulsao = Expulsao::Nunca;

    fn tem(j: &Janelas, k: &str) -> bool {
        j.mapa.contains_key(&(k.to_owned(), "t"))
    }

    #[test]
    fn z1_taxa_anonima_cheia_expulsa_abaixo_do_teto_sem_crescer() {
        let mut j = Janelas::default();
        let agora = Instant::now();
        for i in 0..10 {
            assert!(j.contar(&format!("ip{i}"), "t", 5, 4, ANON, agora).is_ok());
            assert!(j.mapa.len() <= 4);
            assert_eq!(j.mapa.len(), j.ordem.len());
        }
        // As 4 mais novas ficaram; a mais velha (abaixo do teto) saiu.
        assert!(tem(&j, "ip9"));
        assert!(!tem(&j, "ip0"));
        // Chave que já existe não expulsa ninguém.
        assert!(j.contar("ip9", "t", 5, 4, ANON, agora).is_ok());
        assert_eq!(j.mapa.len(), 4);
    }

    #[test]
    fn z1_taxa_anonima_nunca_expulsa_balde_no_teto() {
        let mut j = Janelas::default();
        let agora = Instant::now();
        // "a" e "b" no teto (1 de 1); "c" abaixo (1 de 5).
        assert!(j.contar("a", "t", 1, 3, ANON, agora).is_ok());
        assert!(j.contar("b", "t", 1, 3, ANON, agora).is_ok());
        assert!(j.contar("c", "t", 5, 3, ANON, agora).is_ok());
        // Cheio: sai "c" (o único abaixo do teto), mesmo sendo o mais novo.
        assert!(j.contar("d", "t", 1, 3, ANON, agora).is_ok());
        assert!(tem(&j, "a") && tem(&j, "b") && tem(&j, "d") && !tem(&j, "c"));
        // Agora todos no teto: a chave nova é recusada com espera, ninguém sai.
        assert_eq!(
            j.contar("e", "t", 1, 3, ANON, agora),
            Err(TAXA_ESPERA_MAPA_CHEIO_S)
        );
        assert!(tem(&j, "a") && tem(&j, "b") && tem(&j, "d") && !tem(&j, "e"));
        assert_eq!(
            j.contar("a", "t", 1, 3, ANON, agora).map_err(|_| ()),
            Err(())
        );
        assert_eq!(j.mapa.len(), j.ordem.len());
    }

    #[test]
    fn z1_taxa_por_pessoa_cheia_recusa_sem_expulsar_viva() {
        let mut j = Janelas::default();
        let agora = Instant::now();
        // Três janelas vivas abaixo do teto: nenhuma sai.
        for k in ["ana", "bia", "caio"] {
            assert!(j.contar(k, "t", 5, 3, PESSOA, agora).is_ok());
        }
        assert_eq!(
            j.contar("davi", "t", 5, 3, PESSOA, agora),
            Err(TAXA_ESPERA_MAPA_CHEIO_S)
        );
        assert!(tem(&j, "ana") && tem(&j, "bia") && tem(&j, "caio") && !tem(&j, "davi"));
        // Quem já tem janela segue contando normalmente.
        assert!(j.contar("ana", "t", 5, 3, PESSOA, agora).is_ok());
        // Vencida a janela de alguém, a vaga abre (mesmo sem a varredura de fundo, que só
        // roda acima de 1.024 chaves).
        let depois = agora + MINUTO + Duration::from_secs(1);
        assert!(j.contar("davi", "t", 5, 3, PESSOA, depois).is_ok());
        assert!(tem(&j, "davi"));
        assert_eq!(j.mapa.len(), 3);
        assert_eq!(j.mapa.len(), j.ordem.len());
    }

    #[test]
    fn z1_taxa_mapa_cheio_trabalho_limitado() {
        // Mais vivas do que o teto de trabalho: a chamada olha no máximo
        // `TAXA_TRABALHO_MAPA_CHEIO` entradas e recusa; a ordem não perde chave.
        let mut j = Janelas::default();
        let agora = Instant::now();
        let n = TAXA_TRABALHO_MAPA_CHEIO + 10;
        for i in 0..n {
            assert!(j.contar(&format!("p{i}"), "t", 5, n, PESSOA, agora).is_ok());
        }
        assert_eq!(
            j.contar("nova", "t", 5, n, PESSOA, agora),
            Err(TAXA_ESPERA_MAPA_CHEIO_S)
        );
        assert_eq!(j.mapa.len(), n);
        assert_eq!(j.ordem.len(), n);
    }

    #[test]
    fn z1_taxa_varre_vencidas_em_lote_limitado() {
        let mut j = Janelas::default();
        let velho = Instant::now();
        for i in 0..(TAXA_VARRER_ACIMA_DE + 300) {
            assert!(
                j.contar(&format!("k{i}"), "t", 5, usize::MAX, PESSOA, velho)
                    .is_ok()
            );
        }
        let depois = velho + MINUTO + Duration::from_secs(1);
        let antes = j.mapa.len();
        assert!(j.contar("novo", "t", 5, usize::MAX, PESSOA, depois).is_ok());
        // Uma chamada tira no máximo a varredura, e entra a chave nova.
        assert_eq!(j.mapa.len(), antes - TAXA_VARREDURA_POR_CHAMADA + 1);
        assert_eq!(j.mapa.len(), j.ordem.len());
    }

    #[test]
    fn z1_taxa_anonima_separada_da_pessoa() {
        let t = Taxa::default();
        assert!(t.contar_anonimo("203.0.113.9/32", "entrar", 1).is_ok());
        let espera = t.contar_anonimo("203.0.113.9/32", "entrar", 1).unwrap_err();
        assert!((1..=60).contains(&espera));
        // Mesmo texto de chave no mapa por pessoa: outro balde.
        assert!(t.contar_com_espera("203.0.113.9/32", "entrar", 1).is_ok());
        assert!(t.contar_anonimo("198.51.100.1/32", "entrar", 1).is_ok());
    }

    #[test]
    fn z1_aparelho_leitura_so_muta_a_lista_fechada() {
        assert!(mutacao_do_aparelho_leitura(
            &Method::POST,
            "/api/v1/leituras"
        ));
        assert!(!mutacao_do_aparelho_leitura(
            &Method::POST,
            "/api/v1/leituras/x"
        ));
        assert!(!mutacao_do_aparelho_leitura(
            &Method::POST,
            "/api/v1/leituras/"
        ));
        assert!(!mutacao_do_aparelho_leitura(
            &Method::DELETE,
            "/api/v1/leituras"
        ));
        assert!(!mutacao_do_aparelho_leitura(
            &Method::PUT,
            "/api/v1/leituras"
        ));
        assert!(!mutacao_do_aparelho_leitura(
            &Method::POST,
            "/api/v1/avisos/emitir"
        ));
    }

    #[test]
    fn z1_tetos_de_corpo_do_c7() {
        let cfg: crate::config_cadernos::ConfigCadernos = Default::default();
        let responder = cfg.c7_extensao.resposta_max_bytes;
        assert_eq!(responder, 6 * 1024 * 1024);
        let casos: [(&str, Option<usize>); 6] = [
            (
                "/api/v1/conexoes/navegadores/extensao/comandos/c1/responder",
                Some(responder),
            ),
            (
                "/api/v1/conexoes/navegadores/extensao/caixa",
                Some(LIMITE_CORPO_CAIXA_EXTENSAO_BYTES),
            ),
            (
                "/api/v1/conexoes/navegadores/p1/cookies/importar",
                Some(LIMITE_CORPO_COOKIES_BYTES),
            ),
            ("/api/v1/conexoes/navegadores/extensao/poll", None),
            ("/api/v1/conexoes/navegadores/extensao/comandos/c1", None),
            ("/api/v1/habilidades/pacote/instalar", None),
        ];
        for (c, esperado) in casos {
            assert_eq!(limite_corpo_c7_cfg(&cfg, &Method::POST, c), esperado, "{c}");
            assert_eq!(limite_corpo_c7_cfg(&cfg, &Method::GET, c), None, "{c}");
        }
    }

    #[test]
    fn z1_origem_da_extensao_so_na_lista_e_nas_rotas_dela() {
        let id = "abcdefghijklmnopabcdefghijklmnop";
        let outro = "pponmlkjihgfedcbapponmlkjihgfedcb";
        let o = format!("chrome-extension://{id}");
        let mut cfg = ConfigIpCliente::default();
        let poll = "/api/v1/conexoes/navegadores/extensao/poll";
        let vazio = HeaderMap::new();
        // Lista vazia (padrão): nenhuma extensão.
        assert!(!origem_da_extensao_aceita(&cfg, poll, &vazio, &o));
        cfg.ids_extensao_chrome = vec![id.to_owned()];
        assert!(cfg.conferir().is_ok());
        for r in [
            poll,
            "/api/v1/conexoes/navegadores/extensao/parear",
            "/api/v1/conexoes/navegadores/extensao/caixa",
            "/api/v1/conexoes/navegadores/extensao/equipe",
            "/api/v1/conexoes/navegadores/extensao/comandos/c1/responder",
        ] {
            assert!(origem_da_extensao_aceita(&cfg, r, &vazio, &o), "{r}");
        }
        // Fora das rotas da extensão, id fora da lista, sufixo ou cookie: não.
        for r in [
            "/api/v1/conexoes/navegadores/extensao/comandos",
            "/api/v1/conexoes/navegadores/extensao/pareamentos",
            "/api/v1/sessao-web/entrar",
            "/api/v1/conexoes/navegadores/extensao/poll/x",
        ] {
            assert!(!origem_da_extensao_aceita(&cfg, r, &vazio, &o), "{r}");
        }
        let alheia = format!("chrome-extension://{outro}");
        assert!(!origem_da_extensao_aceita(&cfg, poll, &vazio, &alheia));
        assert!(!origem_da_extensao_aceita(
            &cfg,
            poll,
            &vazio,
            &format!("{o}/")
        ));
        assert!(!origem_da_extensao_aceita(&cfg, poll, &vazio, id));
        let com_cookie = cab(&[("cookie", "x=1")]);
        assert!(!origem_da_extensao_aceita(&cfg, poll, &com_cookie, &o));
        // Config recusa id malformado.
        cfg.ids_extensao_chrome = vec!["ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP".to_owned()];
        assert!(cfg.conferir().is_err());
    }

    #[test]
    fn z1_413_do_ditado_tem_codigo_proprio() {
        let d = grande_demais_da_rota(&Method::POST, "/api/v1/ditado/transcrever");
        assert_eq!((d.status, d.codigo.as_str()), (413, "ditado.grande_demais"));
        let g = grande_demais_da_rota(&Method::POST, "/api/v1/sessoes");
        assert_eq!((g.status, g.codigo.as_str()), (413, "pedido.grande_demais"));
        let g = grande_demais_da_rota(&Method::PUT, "/api/v1/ditado/transcrever");
        assert_eq!(g.codigo, "pedido.grande_demais");
    }

    #[test]
    fn z1_muitos_leva_retry_after_s() {
        // `muitos` (concorrência) não inventa espera: sem detalhes e sem cabeçalho.
        let e = muitos("x");
        assert_eq!(e.status, 429);
        assert!(e.detalhes.is_none());
        let r = muitos("x").into_response();
        assert!(r.headers().get(header::RETRY_AFTER).is_none());
        let e = muitos_em("x", 0);
        assert_eq!(e.detalhes.as_deref().unwrap()["retry_after_s"], 1);
        let r = muitos_em("x", 17).into_response();
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("17")
        );
    }

    #[test]
    fn z1_reembrulho_preserva_retry_after() {
        let corpo = |r: Response| async move {
            let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&b).unwrap()
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        // Em segundos: cabeçalho mantido e refletido em `detalhes`.
        let h = cab(&[("retry-after", "7")]);
        let r = com_retry_after_original(muitos("x"), &h);
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );
        let v = rt.block_on(corpo(r));
        assert_eq!(v["erro"]["detalhes"]["retry_after_s"], 7);
        // Data HTTP: cabeçalho mantido como veio, sem `detalhes`.
        let data = "Wed, 21 Oct 2026 07:28:00 GMT";
        let h = cab(&[("retry-after", data)]);
        let r = com_retry_after_original(muitos("x"), &h);
        assert_eq!(
            r.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some(data)
        );
        assert!(rt.block_on(corpo(r))["erro"]["detalhes"].is_null());
        // Sem `Retry-After` na original: nada muda.
        let r = com_retry_after_original(muitos("x"), &HeaderMap::new());
        assert!(r.headers().get(header::RETRY_AFTER).is_none());
    }
}
