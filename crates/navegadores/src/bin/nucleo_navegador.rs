#![forbid(unsafe_code)]

//! Binário `nucleo-navegador` (`PS-N1`, `PS-N2`).
//!
//! Subcomandos suportados:
//! - `proxy`: inicia o proxy HTTP/1.1 + `CONNECT` anti-SSRF `R12` (Camada 1, padrão `127.0.1.7:3128`);
//! - `daemon`: inicia o daemon UDS `0660` com os 20 comandos fechados de `ComandoUdsNavegador`;
//!   com `--cliente-unico`, só o primeiro cliente registrado com segredo é atendido
//!   (`nucleo_navegadores::cliente_unico`).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use nucleo_navegadores::c7::politica_cdp::{
    IP_PROXY_SAIDA_PADRAO, MAX_ABAS_PADRAO, MAX_LIGADOS_PADRAO, PORTA_PROXY_SAIDA_PADRAO,
    PoliticaSsrfNavegador,
};
use nucleo_navegadores::cdp_pipe::{
    BINARIO_CHROME_PADRAO, ConfigMotorCdp, GerenciadorCdpPipe, LancadorChromeReal,
};
use nucleo_navegadores::daemon::{ConfigDaemonNavegador, ServidorDaemonNavegador};
use nucleo_navegadores::proxy_saida::{
    ConfigProxySaida, ServidorProxySaida, descobrir_ips_proprios_host_linux,
};

const AJUDA: &str = "\
Uso:
  nucleo-navegador proxy [--escuta 127.0.1.7:3128] [--host-bloqueado HOST]... [--ip-proprio IP]...
  nucleo-navegador daemon [--socket /run/nucleo-navegador/daemon.sock] [--perfis-dir /var/lib/nucleo-navegador] [--uploads-dir DIR] [--chrome-bin /usr/bin/google-chrome] [--proxy 127.0.1.7:3128] [--max-perfis 2] [--max-abas 8] [--host-bloqueado HOST]... [--ip-proprio IP]... [--cliente-unico]
  nucleo-navegador --ajuda | --versao
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(subcomando) = args.first().map(String::as_str) else {
        eprint!("{AJUDA}");
        return ExitCode::from(2);
    };

    match subcomando {
        "--ajuda" | "-h" | "--help" => {
            print!("{AJUDA}");
            ExitCode::SUCCESS
        }
        "--versao" | "-V" | "--version" => {
            println!("nucleo-navegador {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "proxy" => match executar_proxy(&args[1..]).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("erro: {msg}");
                ExitCode::FAILURE
            }
        },
        "daemon" => match executar_daemon(&args[1..]).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("erro: {msg}");
                ExitCode::FAILURE
            }
        },
        outro => {
            eprintln!("subcomando desconhecido: \"{outro}\"\n{AJUDA}");
            ExitCode::from(2)
        }
    }
}

fn construir_politica_ssrf(
    hosts_extras: Vec<String>,
    ips_extras: Vec<IpAddr>,
) -> PoliticaSsrfNavegador {
    let mut ips = descobrir_ips_proprios_host_linux();
    for ip in ips_extras {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if let Ok(env_ips) = std::env::var("NUCLEO_NAVEGADOR_IPS_PROPRIOS") {
        for pedaco in env_ips.split([',', ';', ' ']) {
            let t = pedaco.trim();
            if let Ok(ip) = t.parse::<IpAddr>()
                && !ips.contains(&ip)
            {
                ips.push(ip);
            }
        }
    }

    let mut hosts = hosts_extras;
    if let Ok(env_hosts) = std::env::var("NUCLEO_NAVEGADOR_HOSTS_BLOQUEADOS") {
        for pedaco in env_hosts.split([',', ';', ' ']) {
            let t = pedaco.trim();
            if !t.is_empty() {
                hosts.push(t.to_owned());
            }
        }
    }

    PoliticaSsrfNavegador {
        hosts_internos_bloqueados: hosts,
        ips_proprios_host: ips,
        porta_nucleo: None,
        porta_ajudante: None,
        portas_reservadas_extras: Vec::new(),
        excecoes_dev_local: Vec::new(),
    }
}

async fn aguardar_sinal_desligamento() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn executar_proxy(args: &[String]) -> Result<(), String> {
    let mut escuta = SocketAddr::from((IP_PROXY_SAIDA_PADRAO, PORTA_PROXY_SAIDA_PADRAO));
    let mut hosts_bloqueados = Vec::new();
    let mut ips_proprios = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--escuta" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --escuta.".to_owned())?;
                escuta = val
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("Endereço --escuta inválido: \"{val}\"."))?;
                i += 2;
            }
            "--host-bloqueado" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --host-bloqueado.".to_owned())?;
                hosts_bloqueados.push(val.clone());
                i += 2;
            }
            "--ip-proprio" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --ip-proprio.".to_owned())?;
                let ip = val
                    .parse::<IpAddr>()
                    .map_err(|_| format!("IP inválido em --ip-proprio: \"{val}\"."))?;
                ips_proprios.push(ip);
                i += 2;
            }
            outro => return Err(format!("Argumento desconhecido em proxy: \"{outro}\".")),
        }
    }

    let cfg = ConfigProxySaida {
        endereco_escuta: escuta,
        politica_ssrf: construir_politica_ssrf(hosts_bloqueados, ips_proprios),
        ..ConfigProxySaida::default()
    };

    let servidor = ServidorProxySaida::iniciar(cfg)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!(
        "nucleo-navegador proxy ativo em {} (R12 Fase 2 / zero loopback)",
        servidor.endereco_local()
    );
    aguardar_sinal_desligamento().await;
    servidor.encerrar().await;
    Ok(())
}

async fn executar_daemon(args: &[String]) -> Result<(), String> {
    let mut caminho_socket = PathBuf::from("/run/nucleo-navegador/daemon.sock");
    let mut pasta_perfis = PathBuf::from("/var/lib/nucleo-navegador");
    let mut pasta_uploads: Option<PathBuf> = None;
    let mut binario_chrome = PathBuf::from(BINARIO_CHROME_PADRAO);
    let mut endereco_proxy = SocketAddr::from((IP_PROXY_SAIDA_PADRAO, PORTA_PROXY_SAIDA_PADRAO));
    let mut max_perfis = MAX_LIGADOS_PADRAO;
    let mut max_abas = MAX_ABAS_PADRAO;
    let mut hosts_bloqueados = Vec::new();
    let mut ips_proprios = Vec::new();
    let mut cliente_unico = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--cliente-unico" => {
                cliente_unico = true;
                i += 1;
            }
            "--socket" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --socket.".to_owned())?;
                caminho_socket = PathBuf::from(val);
                i += 2;
            }
            "--perfis-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --perfis-dir.".to_owned())?;
                pasta_perfis = PathBuf::from(val);
                i += 2;
            }
            "--uploads-dir" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --uploads-dir.".to_owned())?;
                pasta_uploads = Some(PathBuf::from(val));
                i += 2;
            }
            "--chrome-bin" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --chrome-bin.".to_owned())?;
                binario_chrome = PathBuf::from(val);
                i += 2;
            }
            "--proxy" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --proxy.".to_owned())?;
                endereco_proxy = val
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("Endereço --proxy inválido: \"{val}\"."))?;
                i += 2;
            }
            "--max-perfis" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --max-perfis.".to_owned())?;
                max_perfis = val
                    .parse::<usize>()
                    .map_err(|_| format!("Valor inválido em --max-perfis: \"{val}\"."))?;
                i += 2;
            }
            "--max-abas" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --max-abas.".to_owned())?;
                max_abas = val
                    .parse::<usize>()
                    .map_err(|_| format!("Valor inválido em --max-abas: \"{val}\"."))?;
                i += 2;
            }
            "--host-bloqueado" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --host-bloqueado.".to_owned())?;
                hosts_bloqueados.push(val.clone());
                i += 2;
            }
            "--ip-proprio" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Falta valor para --ip-proprio.".to_owned())?;
                let ip = val
                    .parse::<IpAddr>()
                    .map_err(|_| format!("IP inválido em --ip-proprio: \"{val}\"."))?;
                ips_proprios.push(ip);
                i += 2;
            }
            outro => return Err(format!("Argumento desconhecido em daemon: \"{outro}\".")),
        }
    }

    let mut cfg_motor = ConfigMotorCdp::padrao(pasta_perfis);
    cfg_motor.pasta_uploads_permitida = pasta_uploads;
    cfg_motor.endereco_proxy = endereco_proxy;
    cfg_motor.max_perfis_simultaneos = max_perfis;
    cfg_motor.max_abas_por_perfil = max_abas;
    cfg_motor.politica_ssrf = construir_politica_ssrf(hosts_bloqueados, ips_proprios);

    let lancador = Arc::new(LancadorChromeReal::com_binario(binario_chrome));
    let gerenciador = GerenciadorCdpPipe::novo(cfg_motor, lancador);
    let servidor = ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(caminho_socket).com_cliente_unico(cliente_unico),
        gerenciador,
    )
    .await
    .map_err(|e| e.to_string())?;
    match servidor.instancia_cliente_unico() {
        Some(inst) => eprintln!(
            "nucleo-navegador daemon UDS 0660 ativo em {} (cliente único, instância {inst})",
            servidor.caminho_socket().display()
        ),
        None => eprintln!(
            "nucleo-navegador daemon UDS 0660 ativo em {}",
            servidor.caminho_socket().display()
        ),
    }
    aguardar_sinal_desligamento().await;
    servidor.encerrar().await;
    Ok(())
}
