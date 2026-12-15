//! Bloco `carga` de `no.estado` (contrato revisão 9, `docs/distribuicao-entre-nos.md` 3.1).
//!
//! O que o nó mede da própria máquina para o servidor decidir para onde mandar trabalho novo:
//! CPU, carga, memória disponível (com o teto do cgroup), pressão (PSI), disco livre da pasta
//! de dados, fila local e os tetos da política. Vai em todo `no.estado`, inclusive no sinal de
//! vida de 30 s, sem mensagem nem frequência novas.
//!
//! Regras desta coleta:
//! - só lê arquivos (`/proc`, `/sys/fs/cgroup`) e faz um `statvfs`: nenhum processo filho;
//! - o que não deu para ler fica **ausente**, nunca zero: o servidor trata ausente como
//!   desconhecido (falha fechada);
//! - `cpu_pct` é a diferença entre duas leituras de `/proc/stat`: ausente na primeira;
//! - `saturado` aqui é a opinião do nó; o servidor recalcula e vale o pior dos dois.
//!
//! As funções de leitura de texto são puras e recebem o conteúdo do arquivo, para teste.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Map, Value, json};

/// Memória disponível abaixo disto (fração do total) satura o nó.
pub const LIVRE_MIN_FRACAO: f64 = 0.10;
/// Piso absoluto de memória disponível (1 GiB).
pub const LIVRE_MIN_BYTES: u64 = 1 << 30;
/// Disco livre da pasta de dados abaixo disto (2 GiB) satura o nó.
pub const DISCO_MIN_BYTES: u64 = 2 << 30;

/// Os tetos da política vigente, repetidos no bloco (o sinal de vida não leva a política).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tetos {
    pub sessoes_acordadas: u32,
    pub memoria_no_mb: u64,
}

/// O que o motor sabe de si sem ler a máquina.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contagens {
    pub sessoes_acordadas: u32,
    pub memoria_bytes: u64,
    pub fila_local: u32,
}

/// Uma leitura da máquina. `None` = não deu para ler.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Medida {
    pub cpus: Option<u32>,
    pub carga_1m: Option<f64>,
    pub cpu_pct: Option<f64>,
    pub mem_total_bytes: Option<u64>,
    pub mem_disponivel_bytes: Option<u64>,
    pub psi_cpu_some10: Option<f64>,
    pub psi_mem_some10: Option<f64>,
    pub disco_total_bytes: Option<u64>,
    pub disco_livre_bytes: Option<u64>,
    pub rede_rx_bps: Option<u64>,
    pub rede_tx_bps: Option<u64>,
}

/// `(total, ocioso)` em jiffies da linha `cpu` de `/proc/stat`.
pub fn ler_stat_cpu(texto: &str) -> Option<(u64, u64)> {
    let linha = texto.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = linha
        .split_whitespace()
        .skip(1)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    if v.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest já está em user/nice).
    let total: u64 = v.iter().take(8).sum();
    let ocioso = v[3] + v.get(4).copied().unwrap_or(0);
    Some((total, ocioso))
}

/// Uso de CPU entre duas leituras de `/proc/stat`, em 0..=100.
pub fn cpu_pct_entre(antes: (u64, u64), agora: (u64, u64)) -> Option<f64> {
    let dt = agora.0.checked_sub(antes.0)?;
    let di = agora.1.checked_sub(antes.1)?;
    if dt == 0 || di > dt {
        return None;
    }
    Some(arredondar(100.0 * (dt - di) as f64 / dt as f64))
}

/// Primeiro número de `/proc/loadavg`.
pub fn ler_loadavg(texto: &str) -> Option<f64> {
    let v: f64 = texto.split_whitespace().next()?.parse().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

/// `(MemTotal, MemAvailable)` em bytes de `/proc/meminfo`.
pub fn ler_meminfo(texto: &str) -> (Option<u64>, Option<u64>) {
    let campo = |nome: &str| {
        texto
            .lines()
            .find_map(|l| l.strip_prefix(nome))
            .and_then(|r| r.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .map(|kb| kb.saturating_mul(1024))
    };
    (campo("MemTotal:"), campo("MemAvailable:"))
}

/// `avg10` da linha `some` de `/proc/pressure/{cpu,memory}`.
pub fn ler_psi_some10(texto: &str) -> Option<f64> {
    let linha = texto.lines().find(|l| l.starts_with("some "))?;
    let v: f64 = linha
        .split_whitespace()
        .find_map(|p| p.strip_prefix("avg10="))?
        .parse()
        .ok()?;
    (v.is_finite() && v >= 0.0).then_some(v)
}

/// Caminho do cgroup v2 do processo, da linha `0::<caminho>` de `/proc/self/cgroup`.
pub fn ler_caminho_cgroup_v2(texto: &str) -> Option<String> {
    let c = texto.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    (c.starts_with('/') && !c.split('/').any(|p| p == "..")).then(|| c.to_owned())
}

/// `memory.max` do cgroup v2: `None` para `max` (sem teto) ou ilegível.
pub fn ler_memory_max(texto: &str) -> Option<u64> {
    let t = texto.trim();
    if t == "max" { None } else { t.parse().ok() }
}

/// Valor de `inactive_file` (em bytes) de `memory.stat` do cgroup v2.
///
/// Somente `inactive_file` é descontado de `memory.current`: `active_file`, `anon`
/// e `shmem` permanecem contabilizados para não mascarar risco real de OOM.
pub fn ler_memory_stat_inactive_file(texto: &str) -> Option<u64> {
    texto.lines().find_map(|linha| {
        let mut partes = linha.split_whitespace();
        if partes.next()? != "inactive_file" {
            return None;
        }
        let valor = partes.next()?;
        if partes.next().is_some() {
            return None;
        }
        valor.parse::<u64>().ok()
    })
}

/// CPUs que o `cpu.max` do cgroup v2 deixa usar (`"<quota> <periodo>"`), arredondado para cima.
pub fn ler_cpu_max(texto: &str) -> Option<u32> {
    let mut p = texto.split_whitespace();
    let quota = p.next()?;
    if quota == "max" {
        return None;
    }
    let quota: u64 = quota.parse().ok()?;
    let periodo: u64 = p.next()?.parse().ok()?;
    if quota == 0 || periodo == 0 {
        return None;
    }
    u32::try_from(quota.div_ceil(periodo)).ok()
}

fn arredondar(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Soma de `(rx_bytes, tx_bytes)` de todas as interfaces de `/proc/net/dev` exceto `lo`.
pub fn ler_net_dev(texto: &str) -> Option<(u64, u64)> {
    let mut rx_tot: u64 = 0;
    let mut tx_tot: u64 = 0;
    let mut achou = false;
    for linha in texto.lines().skip(2) {
        let Some((iface, resto)) = linha.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let nums: Vec<u64> = resto
            .split_whitespace()
            .filter_map(|p| p.parse::<u64>().ok())
            .collect();
        if nums.len() >= 9 {
            rx_tot = rx_tot.saturating_add(nums[0]);
            tx_tot = tx_tot.saturating_add(nums[8]);
            achou = true;
        }
    }
    achou.then_some((rx_tot, tx_tot))
}

/// Taxa `(rx_bps, tx_bps)` entre duas leituras de `/proc/net/dev` separadas por `dt_s > 0`.
pub fn rede_bps_entre(antes: (u64, u64), agora: (u64, u64), dt_s: f64) -> Option<(u64, u64)> {
    if !dt_s.is_finite() || dt_s <= 0.0 {
        return None;
    }
    let drx = agora.0.checked_sub(antes.0)?;
    let dtx = agora.1.checked_sub(antes.1)?;
    Some((
        (drx as f64 / dt_s).round() as u64,
        (dtx as f64 / dt_s).round() as u64,
    ))
}

fn pct_usado(total: Option<u64>, livre: Option<u64>) -> Option<f64> {
    let t = total.filter(|&v| v > 0)?;
    let l = livre?;
    let usado = t.saturating_sub(l);
    Some(arredondar(
        (usado as f64 / t as f64 * 100.0).clamp(0.0, 100.0),
    ))
}

/// Opinião do nó: o primeiro motivo que satura, na ordem do contrato. `None` = não saturado
/// pelo que o nó sabe (CPU sustentada fica para o servidor, que vê as batidas em sequência).
pub fn motivo_saturado(m: &Medida, c: &Contagens, t: &Tetos) -> Option<&'static str> {
    if t.sessoes_acordadas > 0 && c.sessoes_acordadas >= t.sessoes_acordadas {
        return Some("teto_sessoes");
    }
    if t.memoria_no_mb > 0 && c.memoria_bytes >= t.memoria_no_mb.saturating_mul(1 << 20) {
        return Some("teto_memoria");
    }
    if let (Some(total), Some(livre)) = (m.mem_total_bytes, m.mem_disponivel_bytes) {
        let piso = ((total as f64 * LIVRE_MIN_FRACAO) as u64).max(LIVRE_MIN_BYTES);
        if livre < piso {
            return Some("memoria_host");
        }
    }
    if m.disco_livre_bytes.is_some_and(|d| d < DISCO_MIN_BYTES) {
        return Some("disco");
    }
    if c.fila_local > 0 {
        return Some("fila");
    }
    None
}

/// Monta o objeto `carga` (só com os campos lidos).
pub fn montar(lido_em: &str, m: &Medida, c: &Contagens, t: &Tetos) -> Value {
    let mut o = Map::new();
    o.insert("lido_em".into(), json!(lido_em));
    let mut por = |k: &str, v: Option<Value>| {
        if let Some(v) = v {
            o.insert(k.into(), v);
        }
    };
    por("cpus", m.cpus.map(|x| json!(x)));
    por("carga_1m", m.carga_1m.map(|x| json!(arredondar(x))));
    por("cpu_pct", m.cpu_pct.map(|x| json!(x)));
    por("mem_total_bytes", m.mem_total_bytes.map(|x| json!(x)));
    por(
        "mem_disponivel_bytes",
        m.mem_disponivel_bytes.map(|x| json!(x)),
    );
    por(
        "ram_pct",
        pct_usado(m.mem_total_bytes, m.mem_disponivel_bytes).map(|x| json!(x)),
    );
    por("psi_cpu_some10", m.psi_cpu_some10.map(|x| json!(x)));
    por("psi_mem_some10", m.psi_mem_some10.map(|x| json!(x)));
    por("disco_total_bytes", m.disco_total_bytes.map(|x| json!(x)));
    por("disco_livre_bytes", m.disco_livre_bytes.map(|x| json!(x)));
    por(
        "disco_pct",
        pct_usado(m.disco_total_bytes, m.disco_livre_bytes).map(|x| json!(x)),
    );
    por("rede_rx_bps", m.rede_rx_bps.map(|x| json!(x)));
    por("rede_tx_bps", m.rede_tx_bps.map(|x| json!(x)));
    o.insert("fila_local".into(), json!(c.fila_local));
    o.insert(
        "tetos".into(),
        json!({"sessoes_acordadas": t.sessoes_acordadas, "memoria_no_mb": t.memoria_no_mb}),
    );
    let motivo = motivo_saturado(m, c, t);
    o.insert("saturado".into(), json!(motivo.is_some()));
    o.insert("motivo".into(), json!(motivo.unwrap_or("")));
    Value::Object(o)
}

/// Lê a máquina. Guarda a última leitura de `/proc/stat` e `/proc/net/dev` para `cpu_pct` e rede.
pub struct LeitorCarga {
    raiz_proc: PathBuf,
    raiz_cgroup: PathBuf,
    ultima_cpu: Mutex<Option<(u64, u64)>>,
    ultima_rede: Mutex<Option<(std::time::Instant, u64, u64)>>,
}

impl Default for LeitorCarga {
    fn default() -> Self {
        Self::com_raizes("/proc", "/sys/fs/cgroup")
    }
}

impl LeitorCarga {
    /// Raízes trocáveis para teste (árvore falsa de `/proc` e do cgroup).
    pub fn com_raizes(proc_: impl Into<PathBuf>, cgroup: impl Into<PathBuf>) -> Self {
        Self {
            raiz_proc: proc_.into(),
            raiz_cgroup: cgroup.into(),
            ultima_cpu: Mutex::new(None),
            ultima_rede: Mutex::new(None),
        }
    }

    fn ler(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.raiz_proc.join(rel)).ok()
    }

    fn ler_cgroup(&self, caminho: &str, arquivo: &str) -> Option<String> {
        let rel = caminho.trim_start_matches('/');
        std::fs::read_to_string(self.raiz_cgroup.join(rel).join(arquivo)).ok()
    }

    /// Uma leitura. `disco` é a pasta de dados do motor (`statvfs` via `livre_em`).
    pub fn medir(&self, disco: &Path, livre_em: impl Fn(&Path) -> Option<u64>) -> Medida {
        self.medir_com_disco(disco, |p| livre_em(p).map(|l| (0, l)))
    }

    /// Uma leitura completa incluindo total/livre do disco e taxa de rede RX/TX.
    pub fn medir_com_disco(
        &self,
        disco: &Path,
        disco_em: impl Fn(&Path) -> Option<(u64, u64)>,
    ) -> Medida {
        let mut m = Medida {
            cpus: std::thread::available_parallelism()
                .ok()
                .and_then(|n| u32::try_from(n.get()).ok()),
            ..Medida::default()
        };
        m.carga_1m = self.ler("loadavg").as_deref().and_then(ler_loadavg);
        if let Some(agora) = self.ler("stat").as_deref().and_then(ler_stat_cpu) {
            let mut u = self.ultima_cpu.lock().unwrap_or_else(|e| e.into_inner());
            m.cpu_pct = u.and_then(|antes| cpu_pct_entre(antes, agora));
            *u = Some(agora);
        }
        let (total, disp) = self
            .ler("meminfo")
            .as_deref()
            .map(ler_meminfo)
            .unwrap_or((None, None));
        m.mem_total_bytes = total;
        m.mem_disponivel_bytes = disp;
        m.psi_cpu_some10 = self.ler("pressure/cpu").as_deref().and_then(ler_psi_some10);
        m.psi_mem_some10 = self
            .ler("pressure/memory")
            .as_deref()
            .and_then(ler_psi_some10);
        // cgroup v2: o teto do grupo vale mais que a máquina inteira.
        if let Some(cg) = self
            .ler("self/cgroup")
            .as_deref()
            .and_then(ler_caminho_cgroup_v2)
        {
            if let Some(q) = self
                .ler_cgroup(&cg, "cpu.max")
                .as_deref()
                .and_then(ler_cpu_max)
            {
                m.cpus = Some(m.cpus.map_or(q, |c| c.min(q)));
            }
            if let Some(max) = self
                .ler_cgroup(&cg, "memory.max")
                .as_deref()
                .and_then(ler_memory_max)
            {
                let usado = self
                    .ler_cgroup(&cg, "memory.current")
                    .and_then(|t| t.trim().parse::<u64>().ok());
                m.mem_total_bytes = Some(m.mem_total_bytes.map_or(max, |t| t.min(max)));
                if let Some(u) = usado {
                    let inactive_file = self
                        .ler_cgroup(&cg, "memory.stat")
                        .as_deref()
                        .and_then(ler_memory_stat_inactive_file)
                        .unwrap_or(0);
                    let uso_efetivo = u.saturating_sub(inactive_file);
                    let livre_grupo = max.saturating_sub(uso_efetivo);
                    m.mem_disponivel_bytes = Some(
                        m.mem_disponivel_bytes
                            .map_or(livre_grupo, |d| d.min(livre_grupo)),
                    );
                }
            }
        }
        if let Some((rx, tx)) = self.ler("net/dev").as_deref().and_then(ler_net_dev) {
            let agora = std::time::Instant::now();
            let mut u = self.ultima_rede.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((t_ant, rx_ant, tx_ant)) = *u
                && let Some((rx_bps, tx_bps)) = rede_bps_entre(
                    (rx_ant, tx_ant),
                    (rx, tx),
                    agora.saturating_duration_since(t_ant).as_secs_f64(),
                )
            {
                m.rede_rx_bps = Some(rx_bps);
                m.rede_tx_bps = Some(tx_bps);
            }
            *u = Some((agora, rx, tx));
        }
        if let Some((total, livre)) = disco_em(disco) {
            if total > 0 {
                m.disco_total_bytes = Some(total);
            }
            m.disco_livre_bytes = Some(livre);
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n";

    #[test]
    fn stat_loadavg_meminfo_psi() {
        assert_eq!(ler_stat_cpu(STAT), Some((1000, 850)));
        assert_eq!(ler_stat_cpu("cpu0 1 2 3 4\n"), None);
        assert_eq!(cpu_pct_entre((1000, 850), (2000, 1350)), Some(50.0));
        assert_eq!(cpu_pct_entre((2000, 0), (1000, 0)), None, "contador voltou");
        assert_eq!(
            cpu_pct_entre((1000, 850), (1000, 850)),
            None,
            "sem intervalo"
        );
        assert_eq!(ler_loadavg("2.50 1.00 0.50 3/400 123\n"), Some(2.5));
        assert_eq!(ler_loadavg(""), None);
        let mi = "MemTotal:       16000000 kB\nMemFree: 1 kB\nMemAvailable:    4000000 kB\n";
        assert_eq!(
            ler_meminfo(mi),
            (Some(16_000_000 * 1024), Some(4_000_000 * 1024))
        );
        assert_eq!(ler_meminfo("lixo"), (None, None));
        let psi = "some avg10=12.34 avg60=1.00 avg300=0.00 total=1\nfull avg10=99.00 avg60=0 avg300=0 total=0\n";
        assert_eq!(ler_psi_some10(psi), Some(12.34));
        assert_eq!(ler_psi_some10("full avg10=1.0"), None);
    }

    #[test]
    fn cgroup_v2() {
        assert_eq!(
            ler_caminho_cgroup_v2("0::/system.slice/motor.service\n").as_deref(),
            Some("/system.slice/motor.service")
        );
        assert_eq!(ler_caminho_cgroup_v2("1:name=systemd:/x\n"), None, "v1");
        assert_eq!(ler_caminho_cgroup_v2("0::/a/../b\n"), None);
        assert_eq!(ler_memory_max("max\n"), None);
        assert_eq!(ler_memory_max("2147483648\n"), Some(2 << 30));
        assert_eq!(
            ler_memory_stat_inactive_file(
                "anon 500\nactive_file 900\nshmem 300\ninactive_anon 100\ninactive_file 123456\n"
            ),
            Some(123_456)
        );
        assert_eq!(
            ler_memory_stat_inactive_file("anon 500\nactive_file 900\nshmem 300\n"),
            None
        );
        assert_eq!(
            ler_memory_stat_inactive_file("inactive_file_extra 999\ninactive_file lixo\n"),
            None
        );
        assert_eq!(
            ler_memory_stat_inactive_file("inactive_file 123 extra\n"),
            None
        );
        assert_eq!(ler_cpu_max("max 100000\n"), None);
        assert_eq!(ler_cpu_max("150000 100000\n"), Some(2));
        assert_eq!(ler_cpu_max("0 100000"), None);
    }

    fn contagens(acordadas: u32, fila: u32) -> Contagens {
        Contagens {
            sessoes_acordadas: acordadas,
            memoria_bytes: 0,
            fila_local: fila,
        }
    }

    const TETOS: Tetos = Tetos {
        sessoes_acordadas: 4,
        memoria_no_mb: 1024,
    };

    #[test]
    fn saturado_pela_ordem_e_ausente_nao_satura() {
        let vazio = Medida::default();
        assert_eq!(motivo_saturado(&vazio, &contagens(0, 0), &TETOS), None);
        assert_eq!(
            motivo_saturado(&vazio, &contagens(4, 1), &TETOS),
            Some("teto_sessoes")
        );
        let mut c = contagens(0, 0);
        c.memoria_bytes = 1024 << 20;
        assert_eq!(motivo_saturado(&vazio, &c, &TETOS), Some("teto_memoria"));
        let pouca = Medida {
            mem_total_bytes: Some(64 << 30),
            mem_disponivel_bytes: Some(5 << 30),
            ..Medida::default()
        };
        assert_eq!(
            motivo_saturado(&pouca, &contagens(0, 0), &TETOS),
            Some("memoria_host"),
            "10% de 64 GiB"
        );
        let maquina_pequena = Medida {
            mem_total_bytes: Some(4 << 30),
            mem_disponivel_bytes: Some((1 << 30) - 1),
            ..Medida::default()
        };
        assert_eq!(
            motivo_saturado(&maquina_pequena, &contagens(0, 0), &TETOS),
            Some("memoria_host"),
            "piso de 1 GiB"
        );
        let disco = Medida {
            disco_livre_bytes: Some(1 << 30),
            ..Medida::default()
        };
        assert_eq!(
            motivo_saturado(&disco, &contagens(0, 0), &TETOS),
            Some("disco")
        );
        assert_eq!(
            motivo_saturado(&vazio, &contagens(0, 2), &TETOS),
            Some("fila")
        );
        let sem_teto = Tetos {
            sessoes_acordadas: 0,
            memoria_no_mb: 0,
        };
        assert_eq!(motivo_saturado(&vazio, &contagens(9, 0), &sem_teto), None);
    }

    #[test]
    fn montar_omite_o_que_nao_leu() {
        let v = montar(
            "2026-12-08T00:00:00.000Z",
            &Medida::default(),
            &contagens(1, 0),
            &TETOS,
        );
        let o = v.as_object().unwrap();
        for k in [
            "cpus",
            "cpu_pct",
            "carga_1m",
            "mem_disponivel_bytes",
            "disco_livre_bytes",
        ] {
            assert!(!o.contains_key(k), "{k} ausente não vira zero: {v}");
        }
        assert_eq!(v["fila_local"], 0);
        assert_eq!(v["tetos"]["sessoes_acordadas"], 4);
        assert_eq!(v["saturado"], false);
        assert_eq!(v["motivo"], "");
    }

    #[test]
    fn leitor_sobre_arvore_falsa() {
        let base = std::env::temp_dir().join(format!("carga-{}", uuid::Uuid::new_v4()));
        struct Apagar(std::path::PathBuf);
        impl Drop for Apagar {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _apagar = Apagar(base.clone());
        let p = base.join("proc");
        let cg = base.join("cg");
        std::fs::create_dir_all(p.join("pressure")).unwrap();
        std::fs::create_dir_all(p.join("self")).unwrap();
        std::fs::create_dir_all(cg.join("motor.slice")).unwrap();
        std::fs::write(p.join("loadavg"), "3.00 2.00 1.00 1/2 3\n").unwrap();
        std::fs::write(p.join("stat"), STAT).unwrap();
        std::fs::write(
            p.join("meminfo"),
            "MemTotal: 16777216 kB\nMemAvailable: 8388608 kB\n",
        )
        .unwrap();
        std::fs::write(
            p.join("pressure/memory"),
            "some avg10=3.50 avg60=0 avg300=0 total=0\n",
        )
        .unwrap();
        std::fs::write(p.join("self/cgroup"), "0::/motor.slice\n").unwrap();
        std::fs::write(cg.join("motor.slice/cpu.max"), "100000 100000\n").unwrap();
        std::fs::write(
            cg.join("motor.slice/memory.max"),
            format!("{}\n", 4u64 << 30),
        )
        .unwrap();
        std::fs::write(
            cg.join("motor.slice/memory.current"),
            format!("{}\n", 3u64 << 30),
        )
        .unwrap();
        let l = LeitorCarga::com_raizes(&p, &cg);
        let m = l.medir(base.as_path(), |_| Some(10 << 30));
        assert_eq!(m.cpus, Some(1), "cpu.max limita");
        assert_eq!(m.carga_1m, Some(3.0));
        assert_eq!(m.cpu_pct, None, "primeira leitura");
        assert_eq!(
            m.mem_total_bytes,
            Some(4 << 30),
            "memory.max limita o total"
        );
        assert_eq!(m.mem_disponivel_bytes, Some(1 << 30), "max - current");
        assert_eq!(m.psi_mem_some10, Some(3.5));
        assert_eq!(m.psi_cpu_some10, None, "sem PSI de CPU: ausente");
        assert_eq!(m.disco_livre_bytes, Some(10 << 30));
        std::fs::write(p.join("stat"), "cpu  600 0 50 1300 50 0 0 0\n").unwrap();
        let m2 = l.medir(base.as_path(), |_| None);
        assert_eq!(m2.cpu_pct, Some(50.0));
        assert_eq!(m2.disco_livre_bytes, None);
        // Sem nada para ler: tudo ausente, sem pânico.
        let vazio =
            LeitorCarga::com_raizes(base.as_path().join("nada"), base.as_path().join("nada"));
        let m3 = vazio.medir(base.as_path(), |_| None);
        assert_eq!(m3.carga_1m, None);
        assert_eq!(m3.mem_disponivel_bytes, None);
    }

    #[test]
    fn cgroup_v2_desconta_somente_inactive_file() {
        let base = std::env::temp_dir().join(format!("carga-memstat-{}", uuid::Uuid::new_v4()));
        struct Apagar(std::path::PathBuf);
        impl Drop for Apagar {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _apagar = Apagar(base.clone());
        let p = base.join("proc");
        let cg = base.join("cg");
        std::fs::create_dir_all(p.join("self")).unwrap();
        std::fs::create_dir_all(cg.join("motor.slice")).unwrap();
        // Host com bastante RAM livre para que o limite efetivo venha do cgroup (2 GiB).
        std::fs::write(
            p.join("meminfo"),
            "MemTotal: 16777216 kB\nMemAvailable: 12582912 kB\n",
        )
        .unwrap();
        std::fs::write(p.join("self/cgroup"), "0::/motor.slice\n").unwrap();

        let gib: u64 = 1 << 30;
        let mib: u64 = 1 << 20;
        let max_2g = 2 * gib;
        let current_1800m = 1800 * mib;
        std::fs::write(cg.join("motor.slice/memory.max"), format!("{max_2g}\n")).unwrap();
        std::fs::write(
            cg.join("motor.slice/memory.current"),
            format!("{current_1800m}\n"),
        )
        .unwrap();

        let leitor = LeitorCarga::com_raizes(&p, &cg);
        let c = contagens(0, 0);

        // (c) Fallback sem memory.stat: usa current bruto (2 GiB - 1800 MiB = 248 MiB < 1 GiB -> satura).
        let m_sem_stat = leitor.medir(base.as_path(), |_| Some(10 * gib));
        assert_eq!(m_sem_stat.mem_total_bytes, Some(max_2g));
        assert_eq!(
            m_sem_stat.mem_disponivel_bytes,
            Some(max_2g - current_1800m)
        );
        assert_eq!(
            motivo_saturado(&m_sem_stat, &c, &TETOS),
            Some("memoria_host"),
            "fallback sem memory.stat deve usar memory.current"
        );

        // (c2) Fallback quando memory.stat existe mas não traz inactive_file.
        std::fs::write(
            cg.join("motor.slice/memory.stat"),
            format!(
                "anon {}\nactive_file {}\nshmem {}\n",
                800 * mib,
                700 * mib,
                300 * mib
            ),
        )
        .unwrap();
        let m_sem_campo = leitor.medir(base.as_path(), |_| Some(10 * gib));
        assert_eq!(
            m_sem_campo.mem_disponivel_bytes,
            Some(max_2g - current_1800m)
        );
        assert_eq!(
            motivo_saturado(&m_sem_campo, &c, &TETOS),
            Some("memoria_host"),
            "memory.stat sem inactive_file deve manter fallback para current"
        );

        // (a) inactive_file alto (1200 MiB de page cache inativo):
        // uso_efetivo = 1800 - 1200 = 600 MiB -> livre = 2048 - 600 = 1448 MiB >= 1 GiB -> NÃO satura.
        let inactive_alto = 1200 * mib;
        std::fs::write(
            cg.join("motor.slice/memory.stat"),
            format!(
                "anon {}\nactive_file {}\nshmem {}\ninactive_file {}\n",
                400 * mib,
                150 * mib,
                50 * mib,
                inactive_alto
            ),
        )
        .unwrap();
        let m_inactive_alto = leitor.medir(base.as_path(), |_| Some(10 * gib));
        assert_eq!(
            m_inactive_alto.mem_disponivel_bytes,
            Some(max_2g - (current_1800m - inactive_alto))
        );
        assert_eq!(
            motivo_saturado(&m_inactive_alto, &c, &TETOS),
            None,
            "inactive_file alto não deve marcar memoria_host"
        );

        // (b) active_file, anon e shmem altos (com inactive_file pequeno de 100 MiB):
        // somente inactive_file é descontado -> uso_efetivo = 1700 MiB -> livre = 348 MiB < 1 GiB -> CONTINUA saturando.
        let inactive_baixo = 100 * mib;
        std::fs::write(
            cg.join("motor.slice/memory.stat"),
            format!(
                "anon {}\nactive_file {}\nshmem {}\ninactive_anon {}\ninactive_file {}\n",
                700 * mib,
                700 * mib,
                300 * mib,
                200 * mib,
                inactive_baixo
            ),
        )
        .unwrap();
        let m_ativo_alto = leitor.medir(base.as_path(), |_| Some(10 * gib));
        assert_eq!(
            m_ativo_alto.mem_disponivel_bytes,
            Some(max_2g - (current_1800m - inactive_baixo))
        );
        assert_eq!(
            motivo_saturado(&m_ativo_alto, &c, &TETOS),
            Some("memoria_host"),
            "active_file/anon/shmem altos não podem ser descontados e devem continuar saturando"
        );
    }

    #[test]
    fn net_dev_rede_bps_e_pct_disco_ram() {
        let net = "Inter-|   Receive                                                |  Transmit\n\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
    lo:  999999   100    0    0    0     0          0         0   999999   100    0    0    0     0       0          0\n\
  eth0:   10000    10    0    0    0     0          0         0     5000     5    0    0    0     0       0          0\n\
 ens18:    2000     2    0    0    0     0          0         0     1000     1    0    0    0     0       0          0\n";
        assert_eq!(ler_net_dev(net), Some((12_000, 6_000)));
        assert_eq!(
            rede_bps_entre((12_000, 6_000), (22_000, 11_000), 10.0),
            Some((1_000, 500))
        );
        assert_eq!(
            rede_bps_entre((22_000, 11_000), (12_000, 6_000), 10.0),
            None
        );
        let m = Medida {
            mem_total_bytes: Some(1000),
            mem_disponivel_bytes: Some(250),
            disco_total_bytes: Some(2000),
            disco_livre_bytes: Some(500),
            rede_rx_bps: Some(1024),
            rede_tx_bps: Some(512),
            ..Medida::default()
        };
        let v = montar(
            "2026-12-15T00:00:00Z",
            &m,
            &Contagens {
                sessoes_acordadas: 0,
                memoria_bytes: 0,
                fila_local: 0,
            },
            &Tetos {
                sessoes_acordadas: 0,
                memoria_no_mb: 0,
            },
        );
        assert_eq!(v["ram_pct"].as_f64(), Some(75.0));
        assert_eq!(v["disco_pct"].as_f64(), Some(75.0));
        assert_eq!(v["rede_rx_bps"].as_u64(), Some(1024));
        assert_eq!(v["rede_tx_bps"].as_u64(), Some(512));
    }
}
