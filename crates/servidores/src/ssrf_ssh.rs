//! Guarda anti-SSRF do transporte SSH (`C13-09`) sobre a régua única de `nucleo_fundacao::ssrf`
//! (via [`crate::dominio::ssrf_e_transporte`]).
//!
//! A resolução DNS acontece **uma vez por tentativa de conexão ou reconexão** e TODOS os
//! endereços devolvidos são conferidos; o socket conecta no `SocketAddr` aprovado, nunca no
//! nome (anti-rebinding, `C13-09.4`). O resolvedor é injetável para provar o rebinding em teste.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;

use nucleo_fundacao::recusa::Recusa;

use crate::dominio::ssrf_e_transporte::{
    resolver_destino_para_proxy_jump, validar_host_e_ips_destino,
};

/// Futuro devolvido por [`ResolvedorDns::resolver`].
pub type FuturoResolucao<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// Resolve um nome em endereços IP (sem cache: cada chamada é uma resolução nova).
pub trait ResolvedorDns: Send + Sync {
    fn resolver<'a>(&'a self, host: &'a str) -> FuturoResolucao<'a>;
}

/// Resolvedor do sistema (`getaddrinfo` pelo `tokio`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ResolvedorSistema;

impl ResolvedorDns for ResolvedorSistema {
    fn resolver<'a>(&'a self, host: &'a str) -> FuturoResolucao<'a> {
        Box::pin(async move {
            let enderecos = tokio::net::lookup_host((host, 0u16)).await?;
            let mut ips: Vec<IpAddr> = Vec::new();
            for e in enderecos {
                if !ips.contains(&e.ip()) {
                    ips.push(e.ip());
                }
            }
            Ok(ips)
        })
    }
}

fn sem_colchetes(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Política de destino privado gravada no servidor (`permitir_destino_privado`, `permitir_loopback`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoliticaDestino {
    pub permitir_destino_privado: bool,
    pub permitir_loopback: bool,
}

async fn resolver_validando(
    resolvedor: &dyn ResolvedorDns,
    host: &str,
    politica: PoliticaDestino,
) -> Result<IpAddr, Recusa> {
    // Nome bloqueado (metadados, `localhost` sem opt-in) ou sintaxe inválida: recusa antes de
    // perguntar ao DNS.
    if IpAddr::from_str(sem_colchetes(host)).is_ok() {
        return validar_host_e_ips_destino(
            host,
            &[],
            politica.permitir_destino_privado,
            politica.permitir_loopback,
        );
    }
    crate::dominio::modelo::validar_host_sintaxe(host)?;
    if crate::dominio::ssrf_e_transporte::hostname_metadados_absoluto(host) {
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }
    let ips = resolvedor
        .resolver(host)
        .await
        .map_err(|_| Recusa::nova(502, "servidor.dns_falhou"))?;
    validar_host_e_ips_destino(
        host,
        &ips,
        politica.permitir_destino_privado,
        politica.permitir_loopback,
    )
}

/// Destino de `direto` (e o primeiro salto de `proxy_jump`): resolve uma vez, confere todos os
/// IPs e devolve o `SocketAddr` aprovado (`403 servidor.destino_bloqueado_ssrf` se qualquer um
/// violar a política).
pub async fn resolver_destino_direto(
    resolvedor: &dyn ResolvedorDns,
    host: &str,
    porta: u16,
    politica: PoliticaDestino,
) -> Result<SocketAddr, Recusa> {
    crate::dominio::modelo::validar_porta(porta)?;
    let ip = resolver_validando(resolvedor, host, politica).await?;
    Ok(SocketAddr::new(ip, porta))
}

/// Destino entregue ao bastion em `channel_open_direct_tcpip` (`C13-07.3`): com
/// `permitir_destino_privado == false` sai sempre o IP literal validado aqui (o `sshd` do
/// bastion não resolve nada); com opt-in, o nome só passa se a resolução local falhar e o nome
/// não cair na lista absoluta.
pub async fn resolver_destino_salto(
    resolvedor: &dyn ResolvedorDns,
    host: &str,
    politica: PoliticaDestino,
) -> Result<String, Recusa> {
    let ips = if IpAddr::from_str(sem_colchetes(host)).is_ok() {
        Vec::new()
    } else {
        crate::dominio::modelo::validar_host_sintaxe(host)?;
        if crate::dominio::ssrf_e_transporte::hostname_metadados_absoluto(host) {
            return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
        }
        match resolvedor.resolver(host).await {
            Ok(ips) => ips,
            Err(_) if politica.permitir_destino_privado => Vec::new(),
            Err(_) => return Err(Recusa::nova(502, "servidor.dns_falhou")),
        }
    };
    resolver_destino_para_proxy_jump(
        host,
        &ips,
        politica.permitir_destino_privado,
        politica.permitir_loopback,
    )
}
