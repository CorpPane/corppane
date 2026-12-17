//! Coletor de rede sem privilégio (`C11-07`..`C11-13` por interface, `C11-32`..`C11-34`).
//!
//! Lê só o que qualquer usuário lê, sem comando e sem `ajudante`:
//!
//! - **Contagem por interface:** `/proc/net/dev` a cada `intervalo_coleta_s` (5..60 s, da
//!   `rede_config`), diferença contra a leitura anterior do mesmo boot
//!   (`/proc/sys/kernel/random/boot_id`), gravada em baldes de minuto
//!   (`registrar_amostras_balde`, que funde vários ticks no mesmo balde). A WAN é a
//!   `interface_wan` da configuração ou, vazia, a da rota padrão (`/proc/net/route`); o marco da
//!   WAN (`rede_marcos_interface`) deixa a contagem atravessar a religada do `servico`. O laço
//!   (`lo`) fica de fora; contador que voltou (interface recriada) só vira nova base.
//! - **Exposição:** `/proc/net/{tcp,tcp6,udp,udp6}`. TCP em `LISTEN` e UDP ligado sem par,
//!   fora do laço, viram item `exposto`. **O firewall não é conferido** (isso pede o
//!   `ajudante`): a resposta diz `firewall_conferido: false`. UDP na faixa efêmera
//!   (`/proc/sys/net/ipv4/ip_local_port_range`) é tratado como cliente e fica de fora. Sem dono
//!   do soquete (casar inode com `/proc/<pid>/fd` pede privilégio para processos de outros
//!   usuários). A cada 15 min e sob demanda (`POST /api/v1/rede/exposicao/verificar`, até 1 por
//!   minuto); item novo exposto vira aviso no sino dos administradores, deduplicado por item.
//!
//! A raiz de `/proc` vem de `[cadernos.c11_rede] raiz_proc` (testes usam uma pasta com arquivos
//! de exemplo). `[cadernos.c11_rede] coletor = false` desliga tudo.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use nucleo_regras::c11::banda_e_contagem::{
    AmostraBalde, ControladorTaxaExposicao, DiffExposicao, GraoUsoRede, ItemExposicao,
    MarcoInterfaceWan, SituacaoExposicao, TipoEntidadeRede,
};
use nucleo_regras::c11::{ErroC11, validar_interface_rede};

use crate::{Srv, util};

/// Auditoria periódica de exposição (`C11-32`).
pub const AUDITORIA_A_CADA_S: i64 = 15 * 60;
/// A primeira auditoria periódica espera a subida assentar (os serviços do próprio núcleo abrem
/// as portas logo depois).
pub const PRIMEIRA_AUDITORIA_S: i64 = 120;
/// Teto de itens numa auditoria (o mesmo do histórico).
const MAX_ITENS: usize = 2_000;
/// Teto de bytes lidos de cada arquivo de `/proc`.
const MAX_ARQUIVO: u64 = 8 * 1024 * 1024;

// ------------------------------------------------------------ leitura pura

/// `/proc/net/dev` → `interface → (bytes recebidos, bytes enviados)`. Nomes fora do padrão do
/// núcleo (`[a-zA-Z0-9._-]{1,15}`) ficam de fora.
pub fn ler_proc_net_dev(texto: &str) -> BTreeMap<String, (u64, u64)> {
    let mut m = BTreeMap::new();
    for linha in texto.lines().skip(2) {
        let Some((nome, resto)) = linha.split_once(':') else {
            continue;
        };
        let nome = nome.trim();
        if validar_interface_rede(nome).is_err() {
            continue;
        }
        let campos: Vec<&str> = resto.split_whitespace().collect();
        let (Some(rx), Some(tx)) = (campos.first(), campos.get(8)) else {
            continue;
        };
        if let (Ok(rx), Ok(tx)) = (rx.parse::<u64>(), tx.parse::<u64>()) {
            m.insert(nome.to_owned(), (rx, tx));
        }
    }
    m
}

/// `/proc/net/route` → a interface da rota padrão IPv4 (destino `00000000`, máscara zero).
pub fn rota_padrao(texto: &str) -> Option<String> {
    texto.lines().skip(1).find_map(|l| {
        let c: Vec<&str> = l.split_whitespace().collect();
        let (iface, destino, mascara) = (c.first()?, c.get(1)?, c.get(7)?);
        (*destino == "00000000" && *mascara == "00000000" && validar_interface_rede(iface).is_ok())
            .then(|| (*iface).to_owned())
    })
}

/// `ip_local_port_range` → `(início, fim)`; padrão do Linux se ilegível.
pub fn faixa_efemera(texto: &str) -> (u16, u16) {
    let mut p = texto
        .split_whitespace()
        .filter_map(|x| x.parse::<u16>().ok());
    match (p.next(), p.next()) {
        (Some(a), Some(b)) if a <= b => (a, b),
        _ => (32_768, 60_999),
    }
}

/// Um soquete escutando.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Escuta {
    pub proto: &'static str,
    pub endereco: IpAddr,
    pub porta: u16,
}

fn ip_v4_do_proc(hex: &str) -> Option<Ipv4Addr> {
    // Palavra de 32 bits na ordem do host (little-endian nas máquinas suportadas).
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(n.to_le_bytes()))
}

fn ip_v6_do_proc(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for (i, palavra) in b.chunks_mut(4).enumerate() {
        let inicio = i * 8;
        let n = u32::from_str_radix(hex.get(inicio..inicio + 8)?, 16).ok()?;
        palavra.copy_from_slice(&n.to_le_bytes());
    }
    Some(Ipv6Addr::from(b))
}

fn endereco_do_proc(campo: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (ip, porta) = campo.split_once(':')?;
    let porta = u16::from_str_radix(porta, 16).ok()?;
    let ip = if v6 {
        IpAddr::V6(ip_v6_do_proc(ip)?)
    } else {
        IpAddr::V4(ip_v4_do_proc(ip)?)
    };
    Some((ip, porta))
}

/// `/proc/net/{tcp,tcp6,udp,udp6}` → soquetes escutando. TCP: estado `0A` (`LISTEN`). UDP:
/// estado `07` sem par (`00…0:0000`).
pub fn ler_escutas(texto: &str, proto: &'static str, v6: bool) -> Vec<Escuta> {
    let tcp = proto == "tcp";
    texto
        .lines()
        .skip(1)
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            let (local, remoto, estado) = (c.get(1)?, c.get(2)?, c.get(3)?);
            let escutando = if tcp {
                *estado == "0A"
            } else {
                *estado == "07" && remoto.bytes().all(|b| b == b'0' || b == b':')
            };
            if !escutando {
                return None;
            }
            let (endereco, porta) = endereco_do_proc(local, v6)?;
            Some(Escuta {
                proto,
                endereco,
                porta,
            })
        })
        .collect()
}

fn eh_laco(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v| v.is_loopback()),
    }
}

/// Chave estável do item: `tcp/0.0.0.0:8080`, `udp/[::]:53`.
pub fn chave_item(e: &Escuta) -> String {
    match e.endereco {
        IpAddr::V4(v4) => format!("{}/{v4}:{}", e.proto, e.porta),
        IpAddr::V6(v6) => format!("{}/[{v6}]:{}", e.proto, e.porta),
    }
}

/// Linha devolvida em `GET /api/v1/rede/conexoes`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ConexaoRedeProc {
    pub proto: &'static str,
    pub local: String,
    pub remoto: String,
    pub estado: &'static str,
    pub processo: Option<String>,
}

/// Mascara IP remoto em `/24` (IPv4) ou `/48` (IPv6).
pub fn mascarar_ip_remoto(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                return format!("{a}.{b}.{c}.0/24");
            }
            let [g0, g1, g2, ..] = v6.segments();
            format!("{g0:x}:{g1:x}:{g2:x}::/48")
        }
    }
}

/// Formata `ip:porta` ou `[ip]:porta` para exibição.
pub fn formatar_ip_porta(ip: IpAddr, porta: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{porta}"),
        IpAddr::V6(v6) => format!("[{v6}]:{porta}"),
    }
}

fn traduzir_estado_proc(proto: &str, st: &str) -> &'static str {
    if proto == "udp" {
        return match st {
            "01" => "ESTAB",
            "07" => "UNCONN",
            _ => "OUTRO",
        };
    }
    match st {
        "01" => "ESTAB",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "OUTRO",
    }
}

/// Lê conexões de um texto no formato `/proc/net/{tcp,tcp6,udp,udp6}`.
pub fn ler_conexoes_texto(
    texto: &str,
    proto: &'static str,
    v6: bool,
    completo: bool,
    max: usize,
) -> (Vec<ConexaoRedeProc>, bool) {
    let mut out = Vec::new();
    let mut truncado = false;
    for l in texto.lines().skip(1) {
        let mut cols = l.split_whitespace();
        let _sl = cols.next();
        let (Some(loc), Some(rem), Some(st)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        let (Some((ip_l, p_l)), Some((ip_r, p_r))) =
            (endereco_do_proc(loc, v6), endereco_do_proc(rem, v6))
        else {
            continue;
        };
        if out.len() >= max {
            truncado = true;
            break;
        }
        let remoto = if ip_r.is_unspecified() && p_r == 0 {
            "—".to_owned()
        } else if completo {
            formatar_ip_porta(ip_r, p_r)
        } else {
            mascarar_ip_remoto(ip_r)
        };
        out.push(ConexaoRedeProc {
            proto,
            local: formatar_ip_porta(ip_l, p_l),
            remoto,
            estado: traduzir_estado_proc(proto, st),
            processo: None,
        });
    }
    (out, truncado)
}

/// Lê as conexões ativas diretamente de `/proc/net/{tcp,tcp6,udp,udp6}` sob `raiz_proc(srv)`.
pub async fn ler_conexoes_proc(
    srv: &Srv,
    completo: bool,
) -> Result<(Vec<ConexaoRedeProc>, bool), String> {
    let lidos = ler_varios(
        raiz_proc(srv),
        &["net/tcp", "net/tcp6", "net/udp", "net/udp6"],
    )
    .await;
    if lidos.iter().all(Option::is_none) {
        return Err("rede.proc_ilegivel".to_owned());
    }
    let fontes = [
        ("tcp", false, lidos.first().and_then(Option::as_deref)),
        ("tcp6", true, lidos.get(1).and_then(Option::as_deref)),
        ("udp", false, lidos.get(2).and_then(Option::as_deref)),
        ("udp6", true, lidos.get(3).and_then(Option::as_deref)),
    ];
    let mut todas = Vec::new();
    let mut truncado = false;
    for (proto, v6, txt_opt) in fontes {
        let Some(txt) = txt_opt else { continue };
        let falta = MAX_ITENS.saturating_sub(todas.len());
        if falta == 0 {
            truncado = true;
            break;
        }
        let (itens, cortou) = ler_conexoes_texto(txt, proto, v6, completo, falta);
        todas.extend(itens);
        if cortou {
            truncado = true;
            break;
        }
    }
    Ok((todas, truncado))
}

/// Desfaz [`chave_item`]: `(proto, endereço, porta)`.
pub fn partes_da_chave(chave: &str) -> Option<(&str, &str, u16)> {
    let (proto, resto) = chave.split_once('/')?;
    let (end, porta) = resto.rsplit_once(':')?;
    let end = end
        .strip_prefix('[')
        .and_then(|e| e.strip_suffix(']'))
        .unwrap_or(end);
    Some((proto, end, porta.parse().ok()?))
}

/// Itens da auditoria: fora do laço, sem UDP efêmero, sem repetição, até [`MAX_ITENS`].
pub fn itens_exposicao(escutas: &[Escuta], efemera: (u16, u16)) -> Vec<ItemExposicao> {
    let chaves: BTreeSet<String> = escutas
        .iter()
        .filter(|e| !eh_laco(e.endereco))
        .filter(|e| !(e.proto == "udp" && (efemera.0..=efemera.1).contains(&e.porta)))
        .map(chave_item)
        .collect();
    chaves
        .into_iter()
        .take(MAX_ITENS)
        .map(|item_chave| ItemExposicao {
            item_chave,
            situacao: SituacaoExposicao::Exposto,
        })
        .collect()
}

/// Diferença de contadores entre duas leituras do mesmo boot. Interface nova ou contador que
/// voltou não entra (vira só a nova base).
pub fn diferencas(
    anterior: &BTreeMap<String, (u64, u64)>,
    atual: &BTreeMap<String, (u64, u64)>,
) -> Vec<(String, u64, u64)> {
    atual
        .iter()
        .filter(|(nome, _)| nome.as_str() != "lo")
        .filter_map(|(nome, (rx, tx))| {
            let (rx0, tx0) = anterior.get(nome)?;
            let drx = rx.checked_sub(*rx0)?;
            let dtx = tx.checked_sub(*tx0)?;
            (drx > 0 || dtx > 0).then(|| (nome.clone(), drx, dtx))
        })
        .collect()
}

// ------------------------------------------------------------ estado e laço

#[derive(Debug, Clone)]
struct Leitura {
    boot_id: String,
    contadores: BTreeMap<String, (u64, u64)>,
}

/// Estado do coletor de uma instância (um por [`Srv`]).
#[derive(Debug, Default)]
pub struct ColetorRede {
    anterior: Mutex<Option<Leitura>>,
    ultima_auditoria: AtomicI64,
    taxa_manual: Mutex<ControladorTaxaExposicao>,
    laco_iniciado: AtomicBool,
}

fn travar<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn raiz_proc(srv: &Srv) -> PathBuf {
    srv.cfg
        .cadernos
        .c11_rede
        .raiz_proc
        .clone()
        .unwrap_or_else(|| PathBuf::from("/proc"))
}

fn ler_texto(caminho: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(caminho).ok()?;
    let mut s = String::new();
    f.take(MAX_ARQUIVO).read_to_string(&mut s).ok()?;
    Some(s)
}

/// `/proc/net/dev` + `/proc/net/route` -> `(interfaces não-lo ordenadas, rota padrão IPv4)`.
pub fn listar_interfaces_proc(srv: &Srv) -> (Vec<String>, Option<String>) {
    let raiz = raiz_proc(srv);
    let interfaces = ler_texto(&raiz.join("net/dev"))
        .map(|txt| {
            ler_proc_net_dev(&txt)
                .into_keys()
                .filter(|nome| nome != "lo")
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let padrao = ler_texto(&raiz.join("net/route")).and_then(|txt| rota_padrao(&txt));
    (interfaces, padrao)
}

/// Lê vários arquivos de `/proc` fora do runtime (o `servico` não liga `tokio::fs`).
async fn ler_varios(raiz: PathBuf, rel: &'static [&'static str]) -> Vec<Option<String>> {
    tokio::task::spawn_blocking(move || rel.iter().map(|r| ler_texto(&raiz.join(r))).collect())
        .await
        .unwrap_or_default()
}

/// Resultado de uma auditoria.
#[derive(Debug, Clone)]
pub struct Auditoria {
    pub verificado_em: i64,
    pub itens: Vec<ItemExposicao>,
    pub diff: DiffExposicao,
}

impl ColetorRede {
    /// Um tick de contagem. Devolve quantas amostras gravou.
    pub async fn coletar(&self, srv: &Srv, agora_s: i64) -> Result<usize, String> {
        let Some(nucleo) = srv.nucleo() else {
            return Ok(0);
        };
        let cfg = nucleo
            .c11
            .obter_config()
            .await
            .map_err(|e| e.codigo.clone())?;
        if !cfg.contagem_ligada {
            return Ok(0);
        }
        let mut lidos = ler_varios(
            raiz_proc(srv),
            &["net/dev", "net/route", "sys/kernel/random/boot_id"],
        )
        .await
        .into_iter();
        let dev = lidos.next().flatten().ok_or("rede.proc_ilegivel")?;
        let route = lidos.next().flatten().unwrap_or_default();
        let boot_id = lidos.next().flatten().unwrap_or_default().trim().to_owned();
        let atual = ler_proc_net_dev(&dev);
        let wan = if cfg.interface_wan.is_empty() {
            rota_padrao(&route)
        } else {
            Some(cfg.interface_wan.clone())
        };

        // Base: a leitura anterior do mesmo boot; na primeira volta, o marco da WAN gravado.
        let mut base = travar(&self.anterior)
            .clone()
            .filter(|l| l.boot_id == boot_id)
            .map(|l| l.contadores)
            .unwrap_or_default();
        if base.is_empty()
            && let Some(w) = &wan
            && let Ok(Some(m)) = nucleo.c11.obter_marco_interface(w).await
            && m.boot_id == boot_id
        {
            base.insert(w.clone(), (m.rx_bytes, m.tx_bytes));
        }
        *travar(&self.anterior) = Some(Leitura {
            boot_id: boot_id.clone(),
            contadores: atual.clone(),
        });

        let amostras: Vec<AmostraBalde> = diferencas(&base, &atual)
            .into_iter()
            .map(|(nome, rx, tx)| AmostraBalde {
                entidade_tipo: TipoEntidadeRede::Interface,
                entidade_ref: nome,
                bytes_entrada: rx,
                bytes_saida: tx,
                inclui_laco: false,
            })
            .collect();
        let n = amostras.len();
        if n > 0 {
            nucleo
                .c11
                .registrar_amostras_balde(GraoUsoRede::Minuto, agora_s, wan.as_deref(), amostras)
                .await
                .map_err(|e| e.codigo.clone())?;
        }
        if let Some(w) = &wan
            && let Some((rx, tx)) = atual.get(w)
            && boot_id.len() == 36
        {
            let marco = MarcoInterfaceWan {
                interface: w.clone(),
                boot_id,
                rx_bytes: *rx,
                tx_bytes: *tx,
                gravado_em: agora_s,
            };
            if let Err(e) = nucleo.c11.gravar_marco_interface(&marco).await {
                return Err(e.codigo);
            }
        }
        Ok(n)
    }

    /// Auditoria sob demanda: até 1 por minuto (`ControladorTaxaExposicao`, `C11-32`); a recusa
    /// é o `429` do domínio, com `retry_after_s` nos detalhes.
    pub async fn auditar_sob_demanda(
        &self,
        srv: &Srv,
        agora_s: i64,
    ) -> Result<Result<Auditoria, String>, ErroC11> {
        travar(&self.taxa_manual).tentar_verificar(agora_s)?;
        Ok(self.auditar(srv, agora_s).await)
    }

    /// Uma auditoria de exposição: lê, grava a rodada e avisa o item novo exposto.
    pub async fn auditar(&self, srv: &Srv, agora_s: i64) -> Result<Auditoria, String> {
        let Some(nucleo) = srv.nucleo() else {
            return Err("servidor.nao_ligado".to_owned());
        };
        let lidos = ler_varios(
            raiz_proc(srv),
            &[
                "net/tcp",
                "net/tcp6",
                "net/udp",
                "net/udp6",
                "sys/net/ipv4/ip_local_port_range",
            ],
        )
        .await;
        if lidos.iter().take(4).all(Option::is_none) {
            return Err("rede.proc_ilegivel".to_owned());
        }
        let texto = |i: usize| lidos.get(i).cloned().flatten().unwrap_or_default();
        let mut escutas = ler_escutas(&texto(0), "tcp", false);
        escutas.extend(ler_escutas(&texto(1), "tcp", true));
        escutas.extend(ler_escutas(&texto(2), "udp", false));
        escutas.extend(ler_escutas(&texto(3), "udp", true));
        let itens = itens_exposicao(&escutas, faixa_efemera(&texto(4)));
        let diff = nucleo
            .c11
            .registrar_auditoria_exposicao(agora_s, &itens)
            .await
            .map_err(|e| e.codigo)?;
        self.ultima_auditoria.store(agora_s, Ordering::SeqCst);
        if !diff.itens_novos_expostos.is_empty() {
            avisar_exposicao_nova(srv, &diff).await;
        }
        Ok(Auditoria {
            verificado_em: agora_s,
            itens,
            diff,
        })
    }

    /// Começa o laço desta instância (uma vez só, e só com `coletor` ligado).
    pub fn iniciar(self: &Arc<Self>, srv: &Arc<Srv>) {
        if !srv.cfg.cadernos.c11_rede.coletor {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self.laco_iniciado.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.ultima_auditoria.compare_exchange(
            0,
            util::agora_unix()
                .saturating_sub(AUDITORIA_A_CADA_S)
                .saturating_add(PRIMEIRA_AUDITORIA_S),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        let fraco: Weak<Srv> = Arc::downgrade(srv);
        let eu = Arc::clone(self);
        rt.spawn(async move {
            let mut falhando = false;
            loop {
                let intervalo = {
                    let Some(srv) = fraco.upgrade() else { break };
                    if srv.desligando.load(Ordering::SeqCst) {
                        break;
                    }
                    let agora = util::agora_unix();
                    let r = eu.coletar(&srv, agora).await;
                    let ultima = eu.ultima_auditoria.load(Ordering::SeqCst);
                    let r = match r {
                        Ok(_) if agora.saturating_sub(ultima) >= AUDITORIA_A_CADA_S => {
                            eu.auditar(&srv, agora).await.map(|_| 0)
                        }
                        outro => outro,
                    };
                    match r {
                        Ok(_) if falhando => {
                            util::registrar("coletor de rede: voltou a funcionar");
                            falhando = false;
                        }
                        Err(e) if !falhando => {
                            util::registrar(&format!("coletor de rede: falhou ({e})"));
                            falhando = true;
                        }
                        _ => {}
                    }
                    match srv.nucleo() {
                        Some(n) => n
                            .c11
                            .obter_config()
                            .await
                            .map(|c| u64::from(c.intervalo_coleta_s))
                            .unwrap_or(10),
                        None => 10,
                    }
                };
                tokio::time::sleep(Duration::from_secs(intervalo.clamp(5, 60))).await;
            }
        });
    }
}

/// `C11-34`: aviso no sino de cada administrador, deduplicado por item.
async fn avisar_exposicao_nova(srv: &Srv, diff: &DiffExposicao) {
    let Some(nucleo) = srv.nucleo() else { return };
    let admins: Vec<(String,)> = match sqlx::query_as(
        "SELECT pessoa FROM auth_contas WHERE papel = 'administrador' AND estado = 'ativa' \
         ORDER BY pessoa LIMIT 64",
    )
    .fetch_all(nucleo.c11.pool_nucleo())
    .await
    {
        Ok(v) => v,
        Err(e) => {
            util::registrar(&format!(
                "coletor de rede: sem administradores para avisar ({e})"
            ));
            return;
        }
    };
    // `chaves_dedup_avisos` vem na mesma ordem dos itens novos (`calcular_diff_exposicao`).
    for (item, chave) in diff
        .itens_novos_expostos
        .iter()
        .zip(diff.chaves_dedup_avisos.iter())
    {
        let titulo = "Serviço novo escutando fora do laço";
        let detalhe = format!(
            "{} passou a aceitar conexões fora do laço. Se não era para estar na internet, \
             faça o serviço escutar só em 127.0.0.1.",
            item.item_chave
        );
        for (pessoa,) in &admins {
            crate::m1_aparelhos::avisar_seguranca_no_sino(
                srv,
                pessoa,
                "rede_exposicao",
                chave,
                titulo,
                &detalhe,
            )
            .await;
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    const DEV: &str = "Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  123456     100    0    0    0     0          0         0   123456     100    0    0    0     0       0          0
  eth0: 1000000    2000    0    0    0     0          0         0   500000    1500    0    0    0     0       0          0
docker0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
";

    const ROUTE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    // 127.0.0.1:8080 LISTEN, 0.0.0.0:22 LISTEN, 10.0.0.5:443 ESTABLISHED.
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0500000A:01BB 0100000A:C350 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0000000000000000 100 0 0 10 0
";

    // [::]:443 LISTEN e [::1]:5432 LISTEN.
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0
";

    // 0.0.0.0:53 (servidor), 0.0.0.0:40000 (cliente efêmero).
    const UDP: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  1: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6 2 0000000000000000 0
  2: 00000000:9C40 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 7 2 0000000000000000 0
";

    #[test]
    fn le_contadores_e_rota_padrao() {
        let m = ler_proc_net_dev(DEV);
        assert_eq!(m.get("eth0"), Some(&(1_000_000, 500_000)));
        assert_eq!(m.get("lo"), Some(&(123_456, 123_456)));
        assert!(m.contains_key("docker0"));
        assert_eq!(rota_padrao(ROUTE).as_deref(), Some("eth0"));
        assert_eq!(rota_padrao(""), None);
    }

    #[test]
    fn diferencas_ignoram_laco_interface_nova_e_contador_que_voltou() {
        let mut a = BTreeMap::new();
        a.insert("eth0".to_owned(), (100, 50));
        a.insert("lo".to_owned(), (1, 1));
        a.insert("wg0".to_owned(), (900, 900));
        let mut b = BTreeMap::new();
        b.insert("eth0".to_owned(), (160, 80));
        b.insert("lo".to_owned(), (999, 999));
        b.insert("wg0".to_owned(), (10, 10));
        b.insert("veth1".to_owned(), (5, 5));
        assert_eq!(diferencas(&a, &b), vec![("eth0".to_owned(), 60, 30)]);
    }

    #[test]
    fn escutas_fora_do_laco_viram_itens() {
        let mut e = ler_escutas(TCP, "tcp", false);
        e.extend(ler_escutas(TCP6, "tcp", true));
        e.extend(ler_escutas(UDP, "udp", false));
        let itens = itens_exposicao(&e, faixa_efemera("32768\t60999\n"));
        let chaves: Vec<&str> = itens.iter().map(|i| i.item_chave.as_str()).collect();
        assert_eq!(
            chaves,
            vec!["tcp/0.0.0.0:22", "tcp/[::]:443", "udp/0.0.0.0:53"]
        );
        assert!(
            itens
                .iter()
                .all(|i| i.situacao == SituacaoExposicao::Exposto)
        );
    }

    #[test]
    fn chave_vai_e_volta() {
        assert_eq!(
            partes_da_chave("tcp/0.0.0.0:22"),
            Some(("tcp", "0.0.0.0", 22))
        );
        assert_eq!(partes_da_chave("udp/[::]:53"), Some(("udp", "::", 53)));
        assert_eq!(partes_da_chave("lixo"), None);
        assert_eq!(faixa_efemera("lixo"), (32_768, 60_999));
    }

    #[test]
    fn ler_conexoes_mascara_remoto_e_suporta_completo() {
        let (mascarado, trunc_m) = ler_conexoes_texto(TCP, "tcp", false, false, 100);
        assert!(!trunc_m);
        assert_eq!(mascarado.len(), 3);
        assert_eq!(mascarado[0].estado, "LISTEN");
        assert_eq!(mascarado[0].remoto, "—");
        assert_eq!(mascarado[2].local, "10.0.0.5:443");
        assert_eq!(mascarado[2].remoto, "10.0.0.0/24");
        assert_eq!(mascarado[2].estado, "ESTAB");

        let (completo, _) = ler_conexoes_texto(TCP, "tcp", false, true, 100);
        assert_eq!(completo[2].remoto, "10.0.0.1:50000");

        let mask_v6 = mascarar_ip_remoto(IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 1,
        )));
        assert_eq!(mask_v6, "2001:db8:abcd::/48");
    }
}
