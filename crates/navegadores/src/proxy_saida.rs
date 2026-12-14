#![forbid(unsafe_code)]

//! Proxy HTTP/1.1 + `CONNECT` anti-SSRF `R12` (Camada 1, `PS-N2`).
//!
//! Regras normativas implementadas:
//! - Escuta exclusivamente em IP de laço exclusivo configurável (padrão `127.0.1.7:3128`; porta
//!   efêmera `:0` permitida em testes);
//! - Resolve DNS **uma única vez** por destino (`tokio::net::lookup_host`), valida o nome
//!   (`host_nome_bloqueado_r12`) e valida **todos** os IPs resolvidos via
//!   [`validar_ips_resolvidos_r12`] (incluindo IPs da própria VPS, RFC1918, CGNAT `100.64.0.0/10`,
//!   `169.254.0.0/16`, `172.16.0.0/12`, IPv6 `::1`, `::ffff:0:0/96`, NAT64 `64:ff9b::/96` e 6to4
//!   `2002::/16`), conectando diretamente no `SocketAddr` validado (**zero DNS rebinding**);
//! - Normaliza notações alternativas de IPv4 (`2130706433`, `0x7f000001`, `127.1`, `0177.0.0.1`)
//!   tanto em requisições HTTP absolutas quanto em túneis `CONNECT`;
//! - Inspeciona cabeçalho `Location` em respostas `3xx` HTTP/1.1 e bloqueia imediatamente redirects
//!   para destinos proibidos por `R12` ou esquemas não HTTP(S);
//! - **Zero exceção de loopback na Fase 2 (`D6`):** a política efetiva do proxy ignora
//!   `excecoes_dev_local` e aplica perfil não-efêmero (`PersistentePessoa`), garantindo recusa
//!   integral de loopback e redes privadas.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use url::{Host, Url};

use crate::c7::politica_cdp::{
    ContextoValidacaoR12, IP_PROXY_SAIDA_PADRAO, PORTA_PROXY_SAIDA_PADRAO, PoliticaSsrfNavegador,
    TipoPerfil, auditoria_url_sem_vazamento, host_nome_bloqueado_r12, ip_bloqueado_r12,
    normalizar_host_r12, validar_ips_resolvidos_r12, validar_url_navegador_r12,
};
use crate::c7::{
    ERRO_PROXY_BIND_NAO_LOOPBACK, ERRO_SSRF_DESTINO_BLOQUEADO, ERRO_SSRF_ESQUEMA_PROIBIDO, ErroC7,
};

pub const MAX_CABECALHOS_PROXY_BYTES: usize = 64 * 1024;
pub const TIMEOUT_LEITURA_CABECALHO_S: u64 = 10;
pub const TIMEOUT_CONEXAO_DESTINO_S: u64 = 15;
pub const TIMEOUT_RESPOSTA_DESTINO_S: u64 = 30;
pub const MAX_CONEXOES_SIMULTANEAS_PADRAO: usize = 256;

/// Future boxed usada nas portas assíncronas do proxy de saída.
pub type FutProxy<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Stream de saída empacotado em `Box<dyn FluxoSaidaProxy>`.
pub type FluxoSaidaBox = Box<dyn FluxoSaidaProxy>;

/// Trait de resolução DNS única usada pelo proxy (`PS-N2` DNS pinning).
pub trait ResolvedorDns: Send + Sync {
    fn resolver<'a>(
        &'a self,
        host: &'a str,
        porta: u16,
    ) -> FutProxy<'a, Result<Vec<IpAddr>, String>>;
}

/// Implementação padrão de resolução DNS via `tokio::net::lookup_host` (chamada única por destino).
#[derive(Debug, Default, Clone, Copy)]
pub struct ResolvedorDnsSistema;

impl ResolvedorDns for ResolvedorDnsSistema {
    fn resolver<'a>(
        &'a self,
        host: &'a str,
        porta: u16,
    ) -> FutProxy<'a, Result<Vec<IpAddr>, String>> {
        Box::pin(async move {
            let addrs = lookup_host((host, porta))
                .await
                .map_err(|e| format!("Falha ao resolver DNS para \"{host}\": {e}"))?;
            let mut vistos = HashSet::new();
            let mut ips = Vec::new();
            for sa in addrs {
                let ip = sa.ip();
                if vistos.insert(ip) {
                    ips.push(ip);
                }
            }
            Ok(ips)
        })
    }
}

/// Stream abstrato de saída do proxy (permite injeção de conector controlado em testes sem
/// enfraquecer a validação `R12`, que ocorre sempre ANTES do conector ser chamado).
pub trait FluxoSaidaProxy: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FluxoSaidaProxy for T {}

/// Conector TCP por `SocketAddr` já pinado e aprovado por `R12`.
pub trait ConectorSaidaProxy: Send + Sync {
    fn conectar<'a>(&'a self, destino: SocketAddr) -> FutProxy<'a, Result<FluxoSaidaBox, String>>;
}

/// Conector padrão: abre `TcpStream::connect` diretamente no `SocketAddr` validado (zero DNS).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConectorTcpReal;

impl ConectorSaidaProxy for ConectorTcpReal {
    fn conectar<'a>(&'a self, destino: SocketAddr) -> FutProxy<'a, Result<FluxoSaidaBox, String>> {
        Box::pin(async move {
            let stream = TcpStream::connect(destino)
                .await
                .map_err(|e| format!("Falha ao conectar em {destino}: {e}"))?;
            let _ = stream.set_nodelay(true);
            let boxed: FluxoSaidaBox = Box::new(stream);
            Ok(boxed)
        })
    }
}

/// Configuração do proxy de saída anti-SSRF `R12` (`PS-N2`).
#[derive(Debug, Clone)]
pub struct ConfigProxySaida {
    pub endereco_escuta: SocketAddr,
    pub politica_ssrf: PoliticaSsrfNavegador,
    pub max_conexoes_simultaneas: usize,
    pub timeout_leitura_cabecalho: Duration,
    pub timeout_conexao: Duration,
    pub timeout_resposta: Duration,
}

impl Default for ConfigProxySaida {
    fn default() -> Self {
        Self {
            endereco_escuta: SocketAddr::from((IP_PROXY_SAIDA_PADRAO, PORTA_PROXY_SAIDA_PADRAO)),
            politica_ssrf: PoliticaSsrfNavegador::default(),
            max_conexoes_simultaneas: MAX_CONEXOES_SIMULTANEAS_PADRAO,
            timeout_leitura_cabecalho: Duration::from_secs(TIMEOUT_LEITURA_CABECALHO_S),
            timeout_conexao: Duration::from_secs(TIMEOUT_CONEXAO_DESTINO_S),
            timeout_resposta: Duration::from_secs(TIMEOUT_RESPOSTA_DESTINO_S),
        }
    }
}

impl ConfigProxySaida {
    /// Cria configuração na porta efêmera `127.0.0.1:0` (ou outro loopback) para testes locais.
    pub fn para_teste(ip_loopback: IpAddr, politica_ssrf: PoliticaSsrfNavegador) -> Self {
        Self {
            endereco_escuta: SocketAddr::new(ip_loopback, 0),
            politica_ssrf,
            ..Self::default()
        }
    }

    /// Garante a política efetiva da Fase 2 (`D6`): zero exceção de loopback, mesmo que a
    /// estrutura de entrada tenha `excecoes_dev_local` preenchido.
    pub fn politica_efetiva_fase2(&self) -> PoliticaSsrfNavegador {
        let mut p = self.politica_ssrf.clone();
        p.excecoes_dev_local.clear();
        p
    }
}

/// Snapshot serializável de contadores do proxy (sem nunca expor URL completa ou payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SnapshotMetricasProxy {
    pub requisicoes_total: u64,
    pub requisicoes_http: u64,
    pub requisicoes_connect: u64,
    pub bloqueios_r12: u64,
    pub bloqueios_redirect_r12: u64,
    pub erros_upstream: u64,
}

/// Contadores atômicos de auditoria do proxy de saída.
#[derive(Debug, Default)]
pub struct MetricasProxySaida {
    pub requisicoes_total: AtomicU64,
    pub requisicoes_http: AtomicU64,
    pub requisicoes_connect: AtomicU64,
    pub bloqueios_r12: AtomicU64,
    pub bloqueios_redirect_r12: AtomicU64,
    pub erros_upstream: AtomicU64,
}

impl MetricasProxySaida {
    pub fn snapshot(&self) -> SnapshotMetricasProxy {
        SnapshotMetricasProxy {
            requisicoes_total: self.requisicoes_total.load(Ordering::Relaxed),
            requisicoes_http: self.requisicoes_http.load(Ordering::Relaxed),
            requisicoes_connect: self.requisicoes_connect.load(Ordering::Relaxed),
            bloqueios_r12: self.bloqueios_r12.load(Ordering::Relaxed),
            bloqueios_redirect_r12: self.bloqueios_redirect_r12.load(Ordering::Relaxed),
            erros_upstream: self.erros_upstream.load(Ordering::Relaxed),
        }
    }
}

/// Destino resolvido e pinado em `SocketAddr` após validação integral `R12`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinoProxyPinado {
    pub host: String,
    pub porta: u16,
    pub enderecos: Vec<SocketAddr>,
    pub host_auditoria: String,
}

struct EstadoProxy {
    politica: PoliticaSsrfNavegador,
    resolvedor: Arc<dyn ResolvedorDns>,
    conector: Arc<dyn ConectorSaidaProxy>,
    metricas: Arc<MetricasProxySaida>,
    semaforo: Arc<Semaphore>,
    timeout_leitura_cabecalho: Duration,
    timeout_conexao: Duration,
    timeout_resposta: Duration,
}

/// Servidor ativo do proxy HTTP/1.1 + `CONNECT` anti-SSRF `R12` (`PS-N2`).
pub struct ServidorProxySaida {
    endereco_local: SocketAddr,
    metricas: Arc<MetricasProxySaida>,
    desligar_tx: watch::Sender<bool>,
    tarefa: JoinHandle<()>,
}

impl ServidorProxySaida {
    /// Inicia o proxy de saída usando o resolvedor DNS do sistema e conector TCP real.
    pub async fn iniciar(config: ConfigProxySaida) -> Result<Self, ErroC7> {
        Self::iniciar_com_adaptadores(
            config,
            Arc::new(ResolvedorDnsSistema),
            Arc::new(ConectorTcpReal),
        )
        .await
    }

    /// Inicia o proxy de saída com adaptadores injetados de DNS e saída TCP (útil para provas
    /// determinísticas de DNS rebinding e redirects `302` sem depender de rede externa).
    pub async fn iniciar_com_adaptadores(
        config: ConfigProxySaida,
        resolvedor: Arc<dyn ResolvedorDns>,
        conector: Arc<dyn ConectorSaidaProxy>,
    ) -> Result<Self, ErroC7> {
        if !config.endereco_escuta.ip().is_loopback() {
            return Err(ErroC7::entrada_invalida(
                ERRO_PROXY_BIND_NAO_LOOPBACK,
                format!(
                    "Proxy de saída PS-N2 aceita bind exclusivamente em loopback (recebido: {}).",
                    config.endereco_escuta
                ),
            )
            .com_regra("PS-N2"));
        }

        let listener = TcpListener::bind(config.endereco_escuta)
            .await
            .map_err(|e| {
                ErroC7::indisponivel(
                    "proxy.falha_bind",
                    format!(
                        "Falha ao escutar proxy de saída em {}: {e}",
                        config.endereco_escuta
                    ),
                )
                .com_regra("PS-N2")
            })?;

        let endereco_local = listener.local_addr().map_err(|e| {
            ErroC7::indisponivel("proxy.falha_bind", format!("Falha ao ler local_addr: {e}"))
                .com_regra("PS-N2")
        })?;

        let max_con = config.max_conexoes_simultaneas.max(1);
        let metricas = Arc::new(MetricasProxySaida::default());
        let estado = Arc::new(EstadoProxy {
            politica: config.politica_efetiva_fase2(),
            resolvedor,
            conector,
            metricas: Arc::clone(&metricas),
            semaforo: Arc::new(Semaphore::new(max_con)),
            timeout_leitura_cabecalho: config.timeout_leitura_cabecalho,
            timeout_conexao: config.timeout_conexao,
            timeout_resposta: config.timeout_resposta,
        });

        let (desligar_tx, mut desligar_rx) = watch::channel(false);
        let tarefa = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = desligar_rx.changed() => {
                        if *desligar_rx.borrow() {
                            break;
                        }
                    }
                    aceito = listener.accept() => {
                        let Ok((socket, _peer)) = aceito else {
                            continue;
                        };
                        let _ = socket.set_nodelay(true);
                        let Ok(permissao) = Arc::clone(&estado.semaforo).try_acquire_owned() else {
                            let mut s = socket;
                            let _ = escrever_erro_http(
                                &mut s,
                                503,
                                "Service Unavailable",
                                "proxy.limite_conexoes",
                                "Limite de conexões simultâneas do proxy atingido.",
                            ).await;
                            continue;
                        };
                        let estado_cl = Arc::clone(&estado);
                        tokio::spawn(async move {
                            let _guard = permissao;
                            tratar_conexao_cliente(socket, estado_cl).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            endereco_local,
            metricas,
            desligar_tx,
            tarefa,
        })
    }

    pub const fn endereco_local(&self) -> SocketAddr {
        self.endereco_local
    }

    pub fn metricas(&self) -> Arc<MetricasProxySaida> {
        Arc::clone(&self.metricas)
    }

    pub async fn encerrar(self) {
        let _ = self.desligar_tx.send(true);
        let _ = self.tarefa.await;
    }
}

/// Descobre de forma segura (sem `unsafe`) os endereços IP locais configurados nas interfaces da
/// máquina Linux lendo `/proc/net/fib_trie` e `/proc/net/if_inet6`. Útil para popular
/// `PoliticaSsrfNavegador::ips_proprios_host` e impedir laço pelo IP público da própria VPS.
pub fn descobrir_ips_proprios_host_linux() -> Vec<IpAddr> {
    let mut vistos = HashSet::new();
    let mut saida = Vec::new();

    if let Ok(fib) = std::fs::read_to_string("/proc/net/fib_trie") {
        let linhas: Vec<&str> = fib.lines().collect();
        for (idx, linha) in linhas.iter().enumerate() {
            if linha.contains("/32 host LOCAL") && idx > 0 {
                let prev = linhas[idx - 1].trim();
                let candidato = prev
                    .trim_start_matches("|--")
                    .trim_start_matches("+--")
                    .trim();
                if let Ok(v4) = candidato.parse::<Ipv4Addr>()
                    && !v4.is_loopback()
                    && !v4.is_unspecified()
                    && vistos.insert(IpAddr::V4(v4))
                {
                    saida.push(IpAddr::V4(v4));
                }
            }
        }
    }

    if let Ok(if6) = std::fs::read_to_string("/proc/net/if_inet6") {
        for linha in if6.lines() {
            let Some(hex) = linha.split_whitespace().next() else {
                continue;
            };
            if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            if let Ok(valor) = u128::from_str_radix(hex, 16) {
                let v6 = Ipv6Addr::from(valor);
                if !v6.is_loopback() && !v6.is_unspecified() && vistos.insert(IpAddr::V6(v6)) {
                    saida.push(IpAddr::V6(v6));
                }
            }
        }
    }

    saida
}

/// Interpreta representações numéricas/alternativas de IPv4 usadas em bypasses SSRF
/// (`2130706433`, `0x7f000001`, `127.1`, `0177.0.0.1`, `127.0.1`).
pub fn parsear_ipv4_alternativo(host: &str) -> Option<Ipv4Addr> {
    let norm = host.trim().trim_end_matches('.');
    if norm.is_empty() {
        return None;
    }
    if let Ok(v4) = norm.parse::<Ipv4Addr>() {
        return Some(v4);
    }

    let partes: Vec<&str> = norm.split('.').collect();
    if partes.is_empty() || partes.len() > 4 {
        return None;
    }

    let mut nums = Vec::with_capacity(partes.len());
    for parte in &partes {
        if parte.is_empty() {
            return None;
        }
        let val = if let Some(hex) = parte
            .strip_prefix("0x")
            .or_else(|| parte.strip_prefix("0X"))
        {
            if hex.is_empty() {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if parte.starts_with('0') && parte.len() > 1 {
            u64::from_str_radix(&parte[1..], 8).ok()?
        } else {
            parte.parse::<u64>().ok()?
        };
        nums.push(val);
    }

    match nums.as_slice() {
        [a] => {
            let v = u32::try_from(*a).ok()?;
            Some(Ipv4Addr::from(v))
        }
        [a, b] => {
            if *a > 0xff || *b > 0x00ff_ffff {
                return None;
            }
            let v = ((*a as u32) << 24) | (*b as u32);
            Some(Ipv4Addr::from(v))
        }
        [a, b, c] => {
            if *a > 0xff || *b > 0xff || *c > 0xffff {
                return None;
            }
            let v = ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32);
            Some(Ipv4Addr::from(v))
        }
        [a, b, c, d] => {
            if *a > 0xff || *b > 0xff || *c > 0xff || *d > 0xff {
                return None;
            }
            Some(Ipv4Addr::new(*a as u8, *b as u8, *c as u8, *d as u8))
        }
        _ => None,
    }
}

/// Analisa autoridade `host:porta` de `CONNECT` de forma estrita, rejeitando credenciais,
/// caminhos, portas inválidas e canonicalizando formatos alternativos de IPv4/IPv6.
pub fn parsear_autoridade_connect(autoridade: &str) -> Result<(String, u16), ErroC7> {
    let trimmed = autoridade.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\' | b',')
        })
    {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            "Autoridade CONNECT malformada.",
        )
        .com_regra("PS-N2"));
    }

    let (host_bruto, porta_str) = if let Some(sem_abre) = trimmed.strip_prefix('[') {
        let Some((ipv6_str, resto)) = sem_abre.split_once("]:") else {
            return Err(ErroC7::entrada_invalida(
                ERRO_SSRF_DESTINO_BLOQUEADO,
                "Autoridade IPv6 CONNECT deve seguir o formato [ipv6]:porta.",
            )
            .com_regra("PS-N2"));
        };
        (format!("[{ipv6_str}]"), resto)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(ErroC7::entrada_invalida(
                ERRO_SSRF_DESTINO_BLOQUEADO,
                "Autoridade CONNECT deve conter :porta explícita.",
            )
            .com_regra("PS-N2"));
        };
        if h.contains(':') {
            return Err(ErroC7::entrada_invalida(
                ERRO_SSRF_DESTINO_BLOQUEADO,
                "Endereço IPv6 em CONNECT deve estar entre colchetes.",
            )
            .com_regra("PS-N2"));
        }
        (h.to_owned(), p)
    };

    let porta: u16 = porta_str.parse().map_err(|_| {
        ErroC7::entrada_invalida(ERRO_SSRF_DESTINO_BLOQUEADO, "Porta CONNECT inválida.")
            .com_regra("PS-N2")
    })?;
    if porta == 0 {
        return Err(ErroC7::entrada_invalida(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            "Porta 0 não é permitida em CONNECT.",
        )
        .com_regra("PS-N2"));
    }

    // Checagem explícita de notações alternativas de IPv4 (decimal, hex, octal, curta)
    let sem_colchetes = host_bruto.trim_start_matches('[').trim_end_matches(']');
    if let Some(v4_alt) = parsear_ipv4_alternativo(sem_colchetes) {
        return Ok((v4_alt.to_string(), porta));
    }

    let url_sintetica = format!("https://{host_bruto}:{porta}/");
    let parsed = Url::parse(&url_sintetica).map_err(|_| {
        ErroC7::entrada_invalida(ERRO_SSRF_DESTINO_BLOQUEADO, "Host CONNECT inválido.")
            .com_regra("PS-N2")
    })?;

    let host_canonico = match parsed.host() {
        Some(Host::Domain(d)) => normalizar_host_r12(d),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => {
            return Err(ErroC7::entrada_invalida(
                ERRO_SSRF_DESTINO_BLOQUEADO,
                "Autoridade CONNECT sem host.",
            )
            .com_regra("PS-N2"));
        }
    };

    if host_canonico.is_empty() {
        return Err(
            ErroC7::entrada_invalida(ERRO_SSRF_DESTINO_BLOQUEADO, "Host CONNECT vazio.")
                .com_regra("PS-N2"),
        );
    }

    Ok((host_canonico, porta))
}

/// Resolve DNS uma única vez e valida integralmente host + todos os IPs sob a guarda `R12`
/// (`PoliticaSsrfNavegador`, sem exceção de loopback na Fase 2 / `D6`).
pub async fn resolver_e_validar_destino_proxy(
    url_ou_autoridade: &str,
    eh_connect: bool,
    politica: &PoliticaSsrfNavegador,
    resolvedor: &dyn ResolvedorDns,
) -> Result<DestinoProxyPinado, ErroC7> {
    // Fase 2 (D6): zero exceção de loopback na política efetiva do proxy.
    let mut politica_d6 = politica.clone();
    politica_d6.excecoes_dev_local.clear();

    let contexto = ContextoValidacaoR12 {
        tipo_perfil: TipoPerfil::PersistentePessoa,
        permitir_about_blank: false,
    };

    let (url_para_r12, host_canonico, porta) = if eh_connect {
        let (h, p) = parsear_autoridade_connect(url_ou_autoridade)?;
        let host_url = match h.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => h.clone(),
        };
        (format!("https://{host_url}:{p}/"), h, p)
    } else {
        let destino = validar_url_navegador_r12(url_ou_autoridade, contexto, &politica_d6)?;
        let p = destino
            .porta
            .unwrap_or(if destino.esquema == "https" { 443 } else { 80 });
        (destino.url_normalizada, destino.host, p)
    };

    // Reaplica `validar_url_navegador_r12` mesmo no fluxo CONNECT (cobre esquemas, porta 0,
    // hosts bloqueados e IPs literais incluindo IPv4 embutido e IPs próprios da VPS).
    let validado = validar_url_navegador_r12(&url_para_r12, contexto, &politica_d6)?;
    let host_final = if host_canonico.is_empty() {
        validado.host
    } else {
        host_canonico
    };

    if let Some(v4_alt) = parsear_ipv4_alternativo(&host_final)
        && ip_bloqueado_r12(IpAddr::V4(v4_alt), &politica_d6.ips_proprios_host)
    {
        return Err(ErroC7::proibido(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            format!("Endereço IPv4 bloqueado pela guarda R12: {v4_alt}."),
        )
        .com_regra("PS-N2"));
    }

    if host_nome_bloqueado_r12(&host_final, &politica_d6.hosts_internos_bloqueados) {
        return Err(ErroC7::proibido(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            format!("Host interno bloqueado pela guarda R12: \"{host_final}\"."),
        )
        .com_regra("PS-N2"));
    }

    let ips = if let Ok(ip_literal) = host_final.parse::<IpAddr>() {
        vec![ip_literal]
    } else {
        resolvedor
            .resolver(&host_final, porta)
            .await
            .map_err(|msg| ErroC7::indisponivel("proxy.dns_indisponivel", msg).com_regra("PS-N2"))?
    };

    // Valida TODOS os IPs retornados pela resolução única via `validar_ips_resolvidos_r12`.
    let _ = validar_ips_resolvidos_r12(&host_final, porta, &ips, contexto, &politica_d6)?;

    let enderecos: Vec<SocketAddr> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, porta))
        .collect();
    let host_auditoria = auditoria_url_sem_vazamento(&url_para_r12)
        .map(|a| a.host)
        .unwrap_or_else(|_| host_final.clone());

    Ok(DestinoProxyPinado {
        host: host_final,
        porta,
        enderecos,
        host_auditoria,
    })
}

#[derive(Debug)]
struct CabecalhoHttpLido {
    primeira_linha: String,
    cabecalhos: Vec<(String, String)>,
    sobra_corpo: Vec<u8>,
}

async fn ler_cabecalho_http<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    timeout: Duration,
) -> Result<CabecalhoHttpLido, (u16, &'static str, String)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let fim = loop {
        if let Some(pos) = encontrar_fim_cabecalhos(&buf) {
            break pos;
        }
        if buf.len() >= MAX_CABECALHOS_PROXY_BYTES {
            return Err((
                431,
                "Request Header Fields Too Large",
                "Cabeçalhos HTTP excedem o limite máximo de 64 KiB.".to_owned(),
            ));
        }
        let lidos = tokio::time::timeout(timeout, stream.read(&mut tmp))
            .await
            .map_err(|_| {
                (
                    408,
                    "Request Timeout",
                    "Tempo esgotado lendo cabeçalhos HTTP.".to_owned(),
                )
            })?
            .map_err(|e| {
                (
                    400,
                    "Bad Request",
                    format!("Falha de leitura na conexão HTTP: {e}"),
                )
            })?;
        if lidos == 0 {
            return Err((
                400,
                "Bad Request",
                "Conexão encerrada antes dos cabeçalhos.".to_owned(),
            ));
        }
        buf.extend_from_slice(&tmp[..lidos]);
    };

    let cabecalho_bytes = &buf[..fim];
    let sobra_corpo = buf[fim + 4..].to_vec();

    let texto = std::str::from_utf8(cabecalho_bytes).map_err(|_| {
        (
            400,
            "Bad Request",
            "Cabeçalhos HTTP contêm bytes UTF-8 inválidos.".to_owned(),
        )
    })?;

    let mut linhas = texto.split("\r\n");
    let Some(primeira) = linhas.next() else {
        return Err((400, "Bad Request", "Requisição HTTP vazia.".to_owned()));
    };
    if primeira.is_empty() || primeira.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err((
            400,
            "Bad Request",
            "Linha inicial HTTP vazia ou com caracteres de controle.".to_owned(),
        ));
    }

    let mut cabecalhos = Vec::new();
    for linha in linhas {
        if linha.is_empty() {
            continue;
        }
        let Some((nome, valor)) = linha.split_once(':') else {
            return Err((400, "Bad Request", "Cabeçalho HTTP malformado.".to_owned()));
        };
        let n = nome.trim();
        let v = valor.trim();
        if n.is_empty()
            || n.bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b':' | b'(' | b')'))
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err((
                400,
                "Bad Request",
                "Nome ou valor de cabeçalho HTTP inválido.".to_owned(),
            ));
        }
        cabecalhos.push((n.to_owned(), v.to_owned()));
    }

    Ok(CabecalhoHttpLido {
        primeira_linha: primeira.to_owned(),
        cabecalhos,
        sobra_corpo,
    })
}

fn encontrar_fim_cabecalhos(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn escrever_erro_http<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    razao: &str,
    codigo: &str,
    mensagem: &str,
) -> std::io::Result<()> {
    let corpo = format!("{codigo}: {mensagem}\n");
    let resp = format!(
        "HTTP/1.1 {status} {razao}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         X-Nucleo-Proxy-Erro: {codigo}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n\
         {corpo}",
        corpo.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn mapear_erro_r12_para_http(erro: &ErroC7) -> (u16, &'static str) {
    if erro.codigo == ERRO_SSRF_DESTINO_BLOQUEADO || erro.codigo == ERRO_SSRF_ESQUEMA_PROIBIDO {
        (403, "Forbidden")
    } else if erro.status == 503 {
        (502, "Bad Gateway")
    } else if erro.status == 403 {
        (403, "Forbidden")
    } else {
        (400, "Bad Request")
    }
}

async fn conectar_primeiro_endereco_pinado(
    enderecos: &[SocketAddr],
    conector: &dyn ConectorSaidaProxy,
    timeout: Duration,
) -> Result<Box<dyn FluxoSaidaProxy>, String> {
    let mut ultimo_erro = "Nenhum endereço validado disponível.".to_owned();
    for &sa in enderecos {
        match tokio::time::timeout(timeout, conector.conectar(sa)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => ultimo_erro = e,
            Err(_) => ultimo_erro = format!("Tempo esgotado conectando em {sa}."),
        }
    }
    Err(ultimo_erro)
}

async fn tratar_conexao_cliente(mut cliente: TcpStream, estado: Arc<EstadoProxy>) {
    estado
        .metricas
        .requisicoes_total
        .fetch_add(1, Ordering::Relaxed);

    let req = match ler_cabecalho_http(&mut cliente, estado.timeout_leitura_cabecalho).await {
        Ok(r) => r,
        Err((st, razao, msg)) => {
            let _ = escrever_erro_http(&mut cliente, st, razao, "proxy.requisicao_invalida", &msg)
                .await;
            return;
        }
    };

    let partes: Vec<&str> = req.primeira_linha.split_whitespace().collect();
    if partes.len() != 3 {
        let _ = escrever_erro_http(
            &mut cliente,
            400,
            "Bad Request",
            "proxy.requisicao_invalida",
            "Linha de requisição HTTP inválida.",
        )
        .await;
        return;
    }

    let (metodo, alvo, versao) = (partes[0], partes[1], partes[2]);
    if versao != "HTTP/1.1" && versao != "HTTP/1.0" {
        let _ = escrever_erro_http(
            &mut cliente,
            505,
            "HTTP Version Not Supported",
            "proxy.versao_http_nao_suportada",
            "Apenas HTTP/1.0 e HTTP/1.1 são suportados.",
        )
        .await;
        return;
    }

    if metodo.eq_ignore_ascii_case("CONNECT") {
        estado
            .metricas
            .requisicoes_connect
            .fetch_add(1, Ordering::Relaxed);
        tratar_connect(cliente, alvo, estado).await;
    } else {
        estado
            .metricas
            .requisicoes_http
            .fetch_add(1, Ordering::Relaxed);
        tratar_http_forward(
            cliente,
            metodo,
            alvo,
            req.cabecalhos,
            req.sobra_corpo,
            estado,
        )
        .await;
    }
}

async fn tratar_connect(mut cliente: TcpStream, autoridade: &str, estado: Arc<EstadoProxy>) {
    let pinado = match resolver_e_validar_destino_proxy(
        autoridade,
        true,
        &estado.politica,
        estado.resolvedor.as_ref(),
    )
    .await
    {
        Ok(p) => p,
        Err(erro) => {
            if erro.codigo == ERRO_SSRF_DESTINO_BLOQUEADO
                || erro.codigo == ERRO_SSRF_ESQUEMA_PROIBIDO
            {
                estado
                    .metricas
                    .bloqueios_r12
                    .fetch_add(1, Ordering::Relaxed);
            }
            let (st, razao) = mapear_erro_r12_para_http(&erro);
            let _ = escrever_erro_http(&mut cliente, st, razao, &erro.codigo, &erro.mensagem).await;
            return;
        }
    };

    let mut destino = match conectar_primeiro_endereco_pinado(
        &pinado.enderecos,
        estado.conector.as_ref(),
        estado.timeout_conexao,
    )
    .await
    {
        Ok(s) => s,
        Err(msg) => {
            estado
                .metricas
                .erros_upstream
                .fetch_add(1, Ordering::Relaxed);
            let _ = escrever_erro_http(
                &mut cliente,
                502,
                "Bad Gateway",
                "proxy.falha_upstream",
                &msg,
            )
            .await;
            return;
        }
    };

    if cliente
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || cliente.flush().await.is_err()
    {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut cliente, &mut destino).await;
}

fn extrair_host_header(cabecalhos: &[(String, String)]) -> Option<&str> {
    cabecalhos
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
}

fn validar_anti_smuggling(cabecalhos: &[(String, String)]) -> Result<(Option<u64>, bool), String> {
    let mut content_length: Option<u64> = None;
    let mut tem_te = false;

    for (k, v) in cabecalhos {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            tem_te = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            let parsed: u64 = v
                .trim()
                .parse()
                .map_err(|_| "Cabeçalho Content-Length inválido.".to_owned())?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err("Múltiplos Content-Length divergentes recusados.".to_owned());
            }
            content_length = Some(parsed);
        }
    }

    if tem_te && content_length.is_some() {
        return Err(
            "Combinação simultânea de Transfer-Encoding e Content-Length recusada.".to_owned(),
        );
    }

    Ok((content_length, tem_te))
}

fn validar_consistencia_host(
    host_header: Option<&str>,
    host_uri: &str,
    porta_uri: u16,
) -> Result<(), String> {
    let Some(hh) = host_header else {
        return Ok(());
    };
    let hh_trim = hh.trim();
    if hh_trim.is_empty() {
        return Err("Cabeçalho Host vazio.".to_owned());
    }

    let sintetica = format!("http://{hh_trim}/");
    let Ok(parsed) = Url::parse(&sintetica) else {
        return Err("Cabeçalho Host inválido.".to_owned());
    };
    let host_h = match parsed.host() {
        Some(Host::Domain(d)) => normalizar_host_r12(d),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => v6.to_string(),
        None => return Err("Cabeçalho Host sem domínio/IP.".to_owned()),
    };
    let porta_h = parsed.port_or_known_default().unwrap_or(80);
    if host_h != host_uri || porta_h != porta_uri {
        return Err("Cabeçalho Host diverge do destino da URL.".to_owned());
    }
    Ok(())
}

fn eh_cabecalho_hop_by_hop(nome: &str, manter_upgrade: bool) -> bool {
    if nome.eq_ignore_ascii_case("proxy-connection")
        || nome.eq_ignore_ascii_case("proxy-authorization")
        || nome.eq_ignore_ascii_case("proxy-authenticate")
        || nome.eq_ignore_ascii_case("keep-alive")
        || nome.eq_ignore_ascii_case("te")
        || nome.eq_ignore_ascii_case("trailer")
    {
        return true;
    }
    if !manter_upgrade
        && (nome.eq_ignore_ascii_case("connection") || nome.eq_ignore_ascii_case("upgrade"))
    {
        return true;
    }
    false
}

fn extrair_status_http(primeira_linha_resposta: &str) -> Option<u16> {
    let mut partes = primeira_linha_resposta.split_whitespace();
    let _versao = partes.next()?;
    let codigo_str = partes.next()?;
    codigo_str.parse::<u16>().ok()
}

fn validar_location_redirect(
    url_base: &Url,
    location: &str,
    politica: &PoliticaSsrfNavegador,
) -> Result<(), ErroC7> {
    let resolvida = url_base.join(location.trim()).map_err(|_| {
        ErroC7::proibido(
            ERRO_SSRF_DESTINO_BLOQUEADO,
            "Cabeçalho Location de redirecionamento inválido.",
        )
        .com_regra("PS-N2")
    })?;

    let contexto = ContextoValidacaoR12 {
        tipo_perfil: TipoPerfil::PersistentePessoa,
        permitir_about_blank: false,
    };

    let _ = validar_url_navegador_r12(resolvida.as_str(), contexto, politica)?;
    Ok(())
}

async fn tratar_http_forward(
    mut cliente: TcpStream,
    metodo: &str,
    alvo: &str,
    cabecalhos: Vec<(String, String)>,
    sobra_corpo: Vec<u8>,
    estado: Arc<EstadoProxy>,
) {
    if !metodo.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        || metodo.is_empty()
        || metodo.len() > 24
    {
        let _ = escrever_erro_http(
            &mut cliente,
            400,
            "Bad Request",
            "proxy.metodo_invalido",
            "Método HTTP inválido.",
        )
        .await;
        return;
    }

    let (content_length, tem_te) = match validar_anti_smuggling(&cabecalhos) {
        Ok(v) => v,
        Err(msg) => {
            let _ = escrever_erro_http(
                &mut cliente,
                400,
                "Bad Request",
                "proxy.smuggling_recusado",
                &msg,
            )
            .await;
            return;
        }
    };

    let pinado = match resolver_e_validar_destino_proxy(
        alvo,
        false,
        &estado.politica,
        estado.resolvedor.as_ref(),
    )
    .await
    {
        Ok(p) => p,
        Err(erro) => {
            if erro.codigo == ERRO_SSRF_DESTINO_BLOQUEADO
                || erro.codigo == ERRO_SSRF_ESQUEMA_PROIBIDO
            {
                estado
                    .metricas
                    .bloqueios_r12
                    .fetch_add(1, Ordering::Relaxed);
            }
            let (st, razao) = mapear_erro_r12_para_http(&erro);
            let _ = escrever_erro_http(&mut cliente, st, razao, &erro.codigo, &erro.mensagem).await;
            return;
        }
    };

    let Ok(url_parsed) = Url::parse(alvo.trim()) else {
        let _ = escrever_erro_http(
            &mut cliente,
            400,
            "Bad Request",
            "proxy.url_invalida",
            "URL absoluta inválida.",
        )
        .await;
        return;
    };

    if url_parsed.scheme() != "http" {
        let _ = escrever_erro_http(
            &mut cliente,
            403,
            "Forbidden",
            ERRO_SSRF_ESQUEMA_PROIBIDO,
            "Requisições HTTP diretas no proxy exigem esquema http:// (use CONNECT para https).",
        )
        .await;
        return;
    }

    if let Err(msg) =
        validar_consistencia_host(extrair_host_header(&cabecalhos), &pinado.host, pinado.porta)
    {
        let _ = escrever_erro_http(
            &mut cliente,
            400,
            "Bad Request",
            "proxy.host_inconsistente",
            &msg,
        )
        .await;
        return;
    }

    let mut destino = match conectar_primeiro_endereco_pinado(
        &pinado.enderecos,
        estado.conector.as_ref(),
        estado.timeout_conexao,
    )
    .await
    {
        Ok(s) => s,
        Err(msg) => {
            estado
                .metricas
                .erros_upstream
                .fetch_add(1, Ordering::Relaxed);
            let _ = escrever_erro_http(
                &mut cliente,
                502,
                "Bad Gateway",
                "proxy.falha_upstream",
                &msg,
            )
            .await;
            return;
        }
    };

    let caminho_rel = match url_parsed.query() {
        Some(q) => format!("{}?{q}", url_parsed.path()),
        None => url_parsed.path().to_owned(),
    };
    let host_formatado = match pinado.host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            if pinado.porta == 80 {
                format!("[{v6}]")
            } else {
                format!("[{v6}]:{}", pinado.porta)
            }
        }
        _ => {
            if pinado.porta == 80 {
                pinado.host.clone()
            } else {
                format!("{}:{}", pinado.host, pinado.porta)
            }
        }
    };

    let quer_upgrade = cabecalhos
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("upgrade"));

    let mut cabecalho_saida =
        format!("{metodo} {caminho_rel} HTTP/1.1\r\nHost: {host_formatado}\r\n");
    for (k, v) in &cabecalhos {
        if k.eq_ignore_ascii_case("host") || eh_cabecalho_hop_by_hop(k, quer_upgrade) {
            continue;
        }
        cabecalho_saida.push_str(k);
        cabecalho_saida.push_str(": ");
        cabecalho_saida.push_str(v);
        cabecalho_saida.push_str("\r\n");
    }
    if !quer_upgrade {
        cabecalho_saida.push_str("Connection: close\r\n");
    }
    cabecalho_saida.push_str("\r\n");

    if destino.write_all(cabecalho_saida.as_bytes()).await.is_err() {
        estado
            .metricas
            .erros_upstream
            .fetch_add(1, Ordering::Relaxed);
        let _ = escrever_erro_http(
            &mut cliente,
            502,
            "Bad Gateway",
            "proxy.falha_escrita_upstream",
            "Falha ao encaminhar cabeçalhos para o destino.",
        )
        .await;
        return;
    }

    // Encaminha corpo de requisição conforme Content-Length (ou chunked).
    if let Some(cl) = content_length {
        let enviar_da_sobra = sobra_corpo.len().min(cl as usize);
        if enviar_da_sobra > 0
            && destino
                .write_all(&sobra_corpo[..enviar_da_sobra])
                .await
                .is_err()
        {
            return;
        }
        let restante = cl.saturating_sub(enviar_da_sobra as u64);
        if restante > 0 {
            let mut limitado = (&mut cliente).take(restante);
            if tokio::io::copy(&mut limitado, &mut destino).await.is_err() {
                return;
            }
        }
    } else if tem_te {
        if !sobra_corpo.is_empty() && destino.write_all(&sobra_corpo).await.is_err() {
            return;
        }
        // Em chunked sem length fixo, o cliente finaliza com o chunk terminal `0\r\n\r\n`.
        let mut buf_te = [0u8; 4096];
        let mut cauda = sobra_corpo;
        while !cauda.windows(5).any(|w| w == b"0\r\n\r\n") {
            let Ok(Ok(n)) =
                tokio::time::timeout(estado.timeout_leitura_cabecalho, cliente.read(&mut buf_te))
                    .await
            else {
                break;
            };
            if n == 0 {
                break;
            }
            if destino.write_all(&buf_te[..n]).await.is_err() {
                return;
            }
            cauda.extend_from_slice(&buf_te[..n]);
            if cauda.len() > 16 {
                let cortar = cauda.len().saturating_sub(16);
                cauda.drain(..cortar);
            }
        }
    }

    if destino.flush().await.is_err() {
        return;
    }

    let resp = match ler_cabecalho_http(&mut destino, estado.timeout_resposta).await {
        Ok(r) => r,
        Err((_st, _razao, msg)) => {
            estado
                .metricas
                .erros_upstream
                .fetch_add(1, Ordering::Relaxed);
            let _ = escrever_erro_http(
                &mut cliente,
                502,
                "Bad Gateway",
                "proxy.resposta_upstream_invalida",
                &msg,
            )
            .await;
            return;
        }
    };

    // Guarda R12 em redirecionamentos HTTP 3xx (PS-N2 / PS-G6)
    let status_resp = extrair_status_http(&resp.primeira_linha);
    if matches!(status_resp, Some(301 | 302 | 303 | 307 | 308)) {
        for (k, v) in &resp.cabecalhos {
            if k.eq_ignore_ascii_case("location")
                && let Err(erro) = validar_location_redirect(&url_parsed, v, &estado.politica)
            {
                estado
                    .metricas
                    .bloqueios_r12
                    .fetch_add(1, Ordering::Relaxed);
                estado
                    .metricas
                    .bloqueios_redirect_r12
                    .fetch_add(1, Ordering::Relaxed);
                let _ = escrever_erro_http(
                    &mut cliente,
                    403,
                    "Forbidden",
                    &erro.codigo,
                    "Redirecionamento bloqueado pela guarda anti-SSRF R12.",
                )
                .await;
                return;
            }
        }
    }

    let eh_upgrade_101 = status_resp == Some(101) && quer_upgrade;
    let mut resp_bruta = format!("{}\r\n", resp.primeira_linha);
    for (k, v) in &resp.cabecalhos {
        if eh_cabecalho_hop_by_hop(k, eh_upgrade_101) {
            continue;
        }
        resp_bruta.push_str(k);
        resp_bruta.push_str(": ");
        resp_bruta.push_str(v);
        resp_bruta.push_str("\r\n");
    }
    if !eh_upgrade_101 {
        resp_bruta.push_str("Connection: close\r\n");
    }
    resp_bruta.push_str("\r\n");

    if cliente.write_all(resp_bruta.as_bytes()).await.is_err() {
        return;
    }
    if !resp.sobra_corpo.is_empty() && cliente.write_all(&resp.sobra_corpo).await.is_err() {
        return;
    }
    if cliente.flush().await.is_err() {
        return;
    }

    if eh_upgrade_101 {
        let _ = tokio::io::copy_bidirectional(&mut cliente, &mut destino).await;
    } else if !metodo.eq_ignore_ascii_case("HEAD") {
        let _ = tokio::io::copy(&mut destino, &mut cliente).await;
        let _ = cliente.flush().await;
    }
}
