//! Sonda de telemetria somente leitura (`C13-17`): um comando fixo, sem nenhum texto de
//! agente ou pessoa, lido de `/proc` e `df`. O cache de `30 s`, o `?forcar=1` limitado e o
//! histórico em `eventos.db` ficam no `servico` (`S2-WIRE`).

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::pool::Emprestimo;
use crate::transporte::{ErroSsh, exec_fixo};

/// Comando fixo da sonda. Cada bloco começa com um marcador para o parser.
pub const COMANDO_SONDA: &str = "LC_ALL=C; export LC_ALL; \
echo '#uname'; uname -sr 2>/dev/null; \
echo '#uptime'; cat /proc/uptime 2>/dev/null; \
echo '#loadavg'; cat /proc/loadavg 2>/dev/null; \
echo '#nproc'; nproc 2>/dev/null; \
echo '#meminfo'; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null; \
echo '#df'; df -Pk / 2>/dev/null | tail -n 1";

/// Telemetria lida pela sonda.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Telemetria {
    pub sistema: Option<String>,
    pub uptime_s: Option<u64>,
    pub carga_1m: Option<f64>,
    pub carga_5m: Option<f64>,
    pub carga_15m: Option<f64>,
    pub cpus: Option<u32>,
    pub memoria_total_kib: Option<u64>,
    pub memoria_disponivel_kib: Option<u64>,
    pub disco_total_kib: Option<u64>,
    pub disco_usado_kib: Option<u64>,
    pub rtt_ms: u64,
}

/// Interpreta a saída de [`COMANDO_SONDA`] (campos ausentes ficam `None`).
pub fn interpretar(saida: &str, rtt_ms: u64) -> Telemetria {
    let mut t = Telemetria {
        rtt_ms,
        ..Default::default()
    };
    let mut bloco = "";
    for linha in saida.lines() {
        if let Some(nome) = linha.strip_prefix('#') {
            bloco = match nome {
                "uname" => "uname",
                "uptime" => "uptime",
                "loadavg" => "loadavg",
                "nproc" => "nproc",
                "meminfo" => "meminfo",
                "df" => "df",
                _ => "",
            };
            continue;
        }
        let campos: Vec<&str> = linha.split_whitespace().collect();
        match bloco {
            "uname" if t.sistema.is_none() => {
                let s: String = linha
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(120)
                    .collect();
                t.sistema = Some(s);
            }
            "uptime" => {
                t.uptime_s = campos
                    .first()
                    .and_then(|v| v.split('.').next())
                    .and_then(|v| v.parse().ok());
            }
            "loadavg" => {
                t.carga_1m = campos.first().and_then(|v| v.parse().ok());
                t.carga_5m = campos.get(1).and_then(|v| v.parse().ok());
                t.carga_15m = campos.get(2).and_then(|v| v.parse().ok());
            }
            "nproc" => t.cpus = campos.first().and_then(|v| v.parse().ok()),
            "meminfo" => match campos.first().copied() {
                Some("MemTotal:") => {
                    t.memoria_total_kib = campos.get(1).and_then(|v| v.parse().ok())
                }
                Some("MemAvailable:") => {
                    t.memoria_disponivel_kib = campos.get(1).and_then(|v| v.parse().ok());
                }
                _ => {}
            },
            "df" => {
                t.disco_total_kib = campos.get(1).and_then(|v| v.parse().ok());
                t.disco_usado_kib = campos.get(2).and_then(|v| v.parse().ok());
            }
            _ => {}
        }
    }
    t
}

/// Roda a sonda num canal do empréstimo (`64 KiB` de teto, `10 s` de prazo).
pub async fn sondar(emprestimo: &Emprestimo) -> Result<Telemetria, ErroSsh> {
    let inicio = Instant::now();
    let (_, saida) = exec_fixo(
        emprestimo.sessao(),
        COMANDO_SONDA,
        64 * 1024,
        Duration::from_secs(10),
    )
    .await?;
    let rtt = u64::try_from(inicio.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(interpretar(&String::from_utf8_lossy(&saida), rtt))
}
