//! `rede_ler` (15ª operação, `C11-36.3`): só leitura, devolve estrutura.
//!
//! - `estado` e `contadores`: `nft -j list tables` e, se `inet orq_rede` existir,
//!   `nft -j list table inet orq_rede` (os dois em [`crate::comando`], argumentos fixos). Mais a
//!   interface da rota padrão IPv4 lida de `/proc/net/route` (sem `ip`).
//! - `conexoes` e `exposicao`: `/proc/net/{tcp,tcp6,udp,udp6}`, sem comando nenhum. Sai protocolo,
//!   porta local, endereço e porta remotos e estado; nunca `uid`, inode, PID, linha de comando
//!   nem ambiente.
//!
//! Tudo o que vem do kernel passa por [`nome_rede_seguro`] antes de virar texto no fio.
//!
//! Fica para depois (`C11-36.3`): no `estado`, `vigia_armado`, `voltas_feitas`, portas de
//! emergência e provas (dependem da `rede_aplicar` da C1); em `conexoes`, o dono (unidade ou
//! contêiner), que pede casar inode com `/proc/<pid>/fd` e ler o cgroup.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use nucleo_ajudante_fio::fio::{
    AlcanceEscuta, CadeiaRede, ConexaoRede, ConexoesRede, ConjuntoRede, ContadorRede,
    ContadoresRede, DadosOperacao, EstadoConexaoRede, EstadoRede, ExposicaoRede,
    MAX_CADEIAS_OU_CONJUNTOS, MAX_CONEXOES_REDE, MAX_CONTADORES_REDE, MAX_PORTAS_EXPOSTAS,
    PortaEscutando, ProtocoloRede, nome_rede_seguro,
};
use nucleo_ajudante_fio::protocolo::EscopoRedeLer;
use serde_json::Value;

use crate::comando::{self, FalhaComando, NFT_LISTAR_TABELA_ORQ, NFT_LISTAR_TABELAS};
use crate::registro::{Ambiente, Falha};

/// Teto de leitura de cada arquivo de `/proc/net`.
const MAX_PROC_NET_BYTES: u64 = 8 * 1024 * 1024;

pub fn executar(escopo: EscopoRedeLer, amb: &Ambiente) -> Result<DadosOperacao, Falha> {
    match escopo {
        EscopoRedeLer::Estado => {
            let (presente, tabela) = ler_tabela_orq()?;
            let (rota, rota_cortada) =
                match ler_texto(&amb.raiz_proc.join("net/route"), MAX_PROC_NET_BYTES) {
                    Ok((t, cortado)) => (rota_padrao_v4(&t), cortado),
                    Err(_) => (None, false),
                };
            let mut estado = match tabela {
                Some(v) => estado_de_tabela(&v)?,
                None => EstadoRede {
                    tabela_orq_presente: false,
                    cadeias: vec![],
                    conjuntos: vec![],
                    regras_total: 0,
                    rota_padrao_v4: None,
                    truncado: false,
                },
            };
            estado.tabela_orq_presente = presente;
            estado.rota_padrao_v4 = rota;
            estado.truncado |= rota_cortada;
            Ok(DadosOperacao::RedeEstado(estado))
        }
        EscopoRedeLer::Contadores => {
            let (presente, tabela) = ler_tabela_orq()?;
            let (itens, truncado) = match tabela {
                Some(v) => contadores_de_tabela(&v)?,
                None => (vec![], false),
            };
            Ok(DadosOperacao::RedeContadores(ContadoresRede {
                tabela_orq_presente: presente,
                itens,
                truncado,
            }))
        }
        EscopoRedeLer::Conexoes => {
            let (linhas, cortado) = ler_proc_net(&amb.raiz_proc, MAX_PROC_NET_BYTES)?;
            let (itens, truncado) = conexoes(&linhas);
            Ok(DadosOperacao::RedeConexoes(ConexoesRede {
                itens,
                truncado: truncado || cortado,
            }))
        }
        EscopoRedeLer::Exposicao => {
            let (linhas, cortado) = ler_proc_net(&amb.raiz_proc, MAX_PROC_NET_BYTES)?;
            let (itens, truncado) = exposicao(&linhas);
            Ok(DadosOperacao::RedeExposicao(ExposicaoRede {
                itens,
                truncado: truncado || cortado,
            }))
        }
    }
}

fn falha_nft(f: FalhaComando) -> Falha {
    match f {
        FalhaComando::Indisponivel | FalhaComando::Status => Falha::NftIndisponivel,
        FalhaComando::Prazo => Falha::NftPrazo,
        FalhaComando::SaidaGrandeDemais => Falha::NftSaidaGrandeDemais,
    }
}

/// `(tabela presente, JSON da tabela)`. Tabela ausente não é erro.
fn ler_tabela_orq() -> Result<(bool, Option<Value>), Falha> {
    let tabelas = comando::rodar(&NFT_LISTAR_TABELAS).map_err(falha_nft)?;
    let v: Value = serde_json::from_slice(&tabelas).map_err(|_| Falha::NftSaidaInvalida)?;
    if !tabela_orq_presente(&v)? {
        return Ok((false, None));
    }
    let tabela = comando::rodar(&NFT_LISTAR_TABELA_ORQ).map_err(falha_nft)?;
    let v: Value = serde_json::from_slice(&tabela).map_err(|_| Falha::NftSaidaInvalida)?;
    Ok((true, Some(v)))
}

fn itens_nft(v: &Value) -> Result<&Vec<Value>, Falha> {
    v.get("nftables")
        .and_then(Value::as_array)
        .ok_or(Falha::NftSaidaInvalida)
}

/// `inet orq_rede` aparece em `nft -j list tables`.
pub fn tabela_orq_presente(v: &Value) -> Result<bool, Falha> {
    Ok(itens_nft(v)?.iter().any(|i| {
        i.get("table").is_some_and(|t| {
            t.get("family").and_then(Value::as_str) == Some("inet")
                && t.get("name").and_then(Value::as_str) == Some("orq_rede")
        })
    }))
}

fn da_tabela_orq(obj: &Value) -> bool {
    obj.get("family").and_then(Value::as_str) == Some("inet")
        && obj.get("table").and_then(Value::as_str) == Some("orq_rede")
}

fn texto_seguro(obj: &Value, campo: &str) -> Option<String> {
    obj.get(campo)
        .and_then(Value::as_str)
        .filter(|s| nome_rede_seguro(s))
        .map(str::to_owned)
}

/// Monta [`EstadoRede`] da saída de `nft -j list table inet orq_rede`.
pub fn estado_de_tabela(v: &Value) -> Result<EstadoRede, Falha> {
    let itens = itens_nft(v)?;
    let mut cadeias: Vec<CadeiaRede> = Vec::new();
    let mut conjuntos: Vec<ConjuntoRede> = Vec::new();
    let mut regras_total: u32 = 0;
    let mut truncado = false;
    for item in itens {
        if let Some(c) = item.get("chain").filter(|c| da_tabela_orq(c)) {
            let Some(nome) = texto_seguro(c, "name") else {
                continue;
            };
            if cadeias.len() < MAX_CADEIAS_OU_CONJUNTOS {
                cadeias.push(CadeiaRede {
                    nome,
                    gancho: texto_seguro(c, "hook"),
                    politica: texto_seguro(c, "policy"),
                    regras: 0,
                });
            } else {
                truncado = true;
            }
        } else if let Some(s) = item.get("set").filter(|s| da_tabela_orq(s)) {
            let Some(nome) = texto_seguro(s, "name") else {
                continue;
            };
            let elementos = s
                .get("elem")
                .and_then(Value::as_array)
                .map_or(0, |e| u32::try_from(e.len()).unwrap_or(u32::MAX));
            if conjuntos.len() < MAX_CADEIAS_OU_CONJUNTOS {
                conjuntos.push(ConjuntoRede { nome, elementos });
            } else {
                truncado = true;
            }
        } else if let Some(r) = item.get("rule").filter(|r| da_tabela_orq(r)) {
            regras_total = regras_total.saturating_add(1);
            if let Some(cad) = r.get("chain").and_then(Value::as_str)
                && let Some(c) = cadeias.iter_mut().find(|c| c.nome == cad)
            {
                c.regras = c.regras.saturating_add(1);
            }
        }
    }
    Ok(EstadoRede {
        tabela_orq_presente: true,
        cadeias,
        conjuntos,
        regras_total,
        rota_padrao_v4: None,
        truncado,
    })
}

/// Contadores de regra (com o comentário `orq:` ou `<cadeia>#<handle>`) e contadores nomeados.
pub fn contadores_de_tabela(v: &Value) -> Result<(Vec<ContadorRede>, bool), Falha> {
    let itens = itens_nft(v)?;
    let mut saida = Vec::new();
    let mut truncado = false;
    let mut empurrar = |c: ContadorRede, saida: &mut Vec<ContadorRede>| {
        if saida.len() < MAX_CONTADORES_REDE {
            saida.push(c);
        } else {
            truncado = true;
        }
    };
    for item in itens {
        if let Some(r) = item.get("rule").filter(|r| da_tabela_orq(r)) {
            let contador = r
                .get("expr")
                .and_then(Value::as_array)
                .and_then(|e| e.iter().find_map(|x| x.get("counter")));
            let Some(cont) = contador else {
                continue;
            };
            let nome = texto_seguro(r, "comment").or_else(|| {
                let cad = texto_seguro(r, "chain")?;
                let h = r.get("handle").and_then(Value::as_u64)?;
                Some(format!("{cad}#{h}")).filter(|n| nome_rede_seguro(n))
            });
            let Some(nome) = nome else {
                continue;
            };
            empurrar(
                ContadorRede {
                    nome,
                    pacotes: cont.get("packets").and_then(Value::as_u64).unwrap_or(0),
                    bytes: cont.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                },
                &mut saida,
            );
        } else if let Some(c) = item.get("counter").filter(|c| da_tabela_orq(c)) {
            let Some(nome) = texto_seguro(c, "name") else {
                continue;
            };
            empurrar(
                ContadorRede {
                    nome,
                    pacotes: c.get("packets").and_then(Value::as_u64).unwrap_or(0),
                    bytes: c.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                },
                &mut saida,
            );
        }
    }
    Ok((saida, truncado))
}

/// Interface da primeira rota padrão IPv4 ativa em `/proc/net/route`.
pub fn rota_padrao_v4(texto: &str) -> Option<String> {
    texto.lines().skip(1).find_map(|l| {
        let mut c = l.split_whitespace();
        let iface = c.next()?;
        let destino = c.next()?;
        let _gateway = c.next()?;
        let flags = u32::from_str_radix(c.next()?, 16).ok()?;
        let mascara = c.nth(3)?;
        (destino == "00000000"
            && mascara == "00000000"
            && flags & 0x1 != 0
            && nome_rede_seguro(iface))
        .then(|| iface.to_owned())
    })
}

// ------------------------------------------------------------ /proc/net

/// Uma linha de `/proc/net/{tcp,udp}{,6}` já decodificada.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinhaProcNet {
    pub proto: ProtocoloRede,
    pub local: IpAddr,
    pub local_porta: u16,
    pub remoto: IpAddr,
    pub remoto_porta: u16,
    /// Estado cru do kernel (`include/net/tcp_states.h`).
    pub estado: u8,
}

const TCP_ESTABELECIDA: u8 = 0x01;
const TCP_FECHADA: u8 = 0x07;
const TCP_ESCUTA: u8 = 0x0A;

/// Lê até `max` bytes e diz se havia mais (`true` = cortado). Lê `max + 1` para saber; cortado,
/// descarta a última linha incompleta, para nenhuma linha pela metade virar dado.
pub fn ler_texto(caminho: &Path, max: u64) -> Result<(String, bool), Falha> {
    let arq = std::fs::File::open(caminho).map_err(|_| Falha::ProcIlegivel)?;
    let mut b = Vec::new();
    arq.take(max.saturating_add(1))
        .read_to_end(&mut b)
        .map_err(|_| Falha::ProcIlegivel)?;
    let cortado = !u64::try_from(b.len()).is_ok_and(|n| n <= max);
    if cortado {
        let fim = b.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1);
        b.truncate(fim);
    }
    let s = String::from_utf8(b).map_err(|_| Falha::ProcIlegivel)?;
    Ok((s, cortado))
}

/// Linhas dos quatro arquivos e se algum veio cortado pelo teto `max`.
pub fn ler_proc_net(raiz_proc: &Path, max: u64) -> Result<(Vec<LinhaProcNet>, bool), Falha> {
    let mut cortado = false;
    let mut todas = Vec::new();
    let mut algum = false;
    for (arquivo, proto, v6) in [
        ("net/tcp", ProtocoloRede::Tcp, false),
        ("net/tcp6", ProtocoloRede::Tcp, true),
        ("net/udp", ProtocoloRede::Udp, false),
        ("net/udp6", ProtocoloRede::Udp, true),
    ] {
        // Sem IPv6 no kernel, `tcp6`/`udp6` não existem: não é erro.
        if let Ok((t, c)) = ler_texto(&raiz_proc.join(arquivo), max) {
            algum = true;
            cortado |= c;
            todas.extend(parsear_proc_net(&t, proto, v6));
        }
    }
    if algum {
        Ok((todas, cortado))
    } else {
        Err(Falha::ProcIlegivel)
    }
}

/// Decodifica o texto de um arquivo de `/proc/net`. Linha fora da forma é pulada.
pub fn parsear_proc_net(texto: &str, proto: ProtocoloRede, v6: bool) -> Vec<LinhaProcNet> {
    texto
        .lines()
        .skip(1)
        .filter_map(|l| {
            let mut c = l.split_whitespace();
            let _sl = c.next()?;
            let (local, local_porta) = endereco_e_porta(c.next()?, v6)?;
            let (remoto, remoto_porta) = endereco_e_porta(c.next()?, v6)?;
            let estado = u8::from_str_radix(c.next()?, 16).ok()?;
            Some(LinhaProcNet {
                proto,
                local,
                local_porta,
                remoto,
                remoto_porta,
                estado,
            })
        })
        .collect()
}

fn endereco_e_porta(campo: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (hex, porta) = campo.split_once(':')?;
    let porta = u16::from_str_radix(porta, 16).ok()?;
    Some((ip_de_hex(hex, v6)?, porta))
}

/// O kernel imprime cada palavra de 32 bits do endereço (em ordem de rede na memória) como
/// inteiro nativo em `%08X`; `to_ne_bytes` desfaz isso em qualquer arquitetura.
fn ip_de_hex(hex: &str, v6: bool) -> Option<IpAddr> {
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if v6 {
        if hex.len() != 32 {
            return None;
        }
        let mut b = [0u8; 16];
        for (i, pedaco) in b.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let w = u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok()?;
            *pedaco = w.to_ne_bytes();
        }
        Some(IpAddr::V6(Ipv6Addr::from(b)))
    } else {
        if hex.len() != 8 {
            return None;
        }
        let w = u32::from_str_radix(hex, 16).ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(w.to_ne_bytes())))
    }
}

fn escutando(l: &LinhaProcNet) -> bool {
    match l.proto {
        ProtocoloRede::Tcp => l.estado == TCP_ESCUTA,
        // UDP sem par: o kernel marca `TCP_CLOSE` e remoto zerado.
        ProtocoloRede::Udp => l.estado == TCP_FECHADA && l.remoto_porta == 0,
    }
}

fn estado_conexao(l: &LinhaProcNet) -> EstadoConexaoRede {
    if l.proto == ProtocoloRede::Udp {
        return if l.estado == TCP_ESTABELECIDA {
            EstadoConexaoRede::Estabelecida
        } else {
            EstadoConexaoRede::Outro
        };
    }
    match l.estado {
        0x01 => EstadoConexaoRede::Estabelecida,
        0x02 => EstadoConexaoRede::SynEnviado,
        0x03 => EstadoConexaoRede::SynRecebido,
        0x04 => EstadoConexaoRede::FinWait1,
        0x05 => EstadoConexaoRede::FinWait2,
        0x06 => EstadoConexaoRede::TimeWait,
        0x07 => EstadoConexaoRede::Fechada,
        0x08 => EstadoConexaoRede::CloseWait,
        0x09 => EstadoConexaoRede::LastAck,
        0x0A => EstadoConexaoRede::Escuta,
        0x0B => EstadoConexaoRede::Fechando,
        _ => EstadoConexaoRede::Outro,
    }
}

/// Tudo o que não está escutando, até [`MAX_CONEXOES_REDE`].
pub fn conexoes(linhas: &[LinhaProcNet]) -> (Vec<ConexaoRede>, bool) {
    let todas: Vec<ConexaoRede> = linhas
        .iter()
        .filter(|l| !escutando(l))
        .map(|l| ConexaoRede {
            proto: l.proto,
            local_porta: l.local_porta,
            remoto: l.remoto,
            remoto_porta: l.remoto_porta,
            estado: estado_conexao(l),
        })
        .collect();
    let truncado = todas.len() > MAX_CONEXOES_REDE;
    (
        todas.into_iter().take(MAX_CONEXOES_REDE).collect(),
        truncado,
    )
}

fn alcance(ip: &IpAddr) -> AlcanceEscuta {
    if ip.is_unspecified() {
        AlcanceEscuta::Todas
    } else if ip.is_loopback() || ipv4_mapeado_laco(ip) {
        AlcanceEscuta::Laco
    } else {
        AlcanceEscuta::Endereco
    }
}

fn ipv4_mapeado_laco(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
        IpAddr::V4(_) => false,
    }
}

/// Portas escutando, sem repetição, até [`MAX_PORTAS_EXPOSTAS`].
pub fn exposicao(linhas: &[LinhaProcNet]) -> (Vec<PortaEscutando>, bool) {
    let unicas: BTreeSet<(u8, IpAddr, u16)> = linhas
        .iter()
        .filter(|l| escutando(l))
        .map(|l| {
            let p = match l.proto {
                ProtocoloRede::Tcp => 0,
                ProtocoloRede::Udp => 1,
            };
            (p, l.local, l.local_porta)
        })
        .collect();
    let truncado = unicas.len() > MAX_PORTAS_EXPOSTAS;
    let itens = unicas
        .into_iter()
        .take(MAX_PORTAS_EXPOSTAS)
        .map(|(p, endereco, porta)| PortaEscutando {
            proto: if p == 0 {
                ProtocoloRede::Tcp
            } else {
                ProtocoloRede::Udp
            },
            alcance: alcance(&endereco),
            endereco,
            porta,
        })
        .collect();
    (itens, truncado)
}

#[cfg(test)]
mod testes {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 1 1 0000000000000000 100 0 0 10 0\n   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0\n   2: 0A00000A:0016 6400A8C0:D431 01 00000000:00000000 02:000A7D9A 00000000     0        0 3 4 0000000000000000 20 4 30 10 -1\n   3: lixo\n";

    #[test]
    fn proc_net_tcp_v4() {
        let l = parsear_proc_net(TCP, ProtocoloRede::Tcp, false);
        assert_eq!(l.len(), 3, "linha fora da forma pulada");
        if cfg!(target_endian = "little") {
            assert_eq!(l[0].local, IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(l[0].local_porta, 3306);
            assert_eq!(l[2].remoto, IpAddr::V4(Ipv4Addr::new(192, 168, 0, 100)));
        }
        let (exp, t) = exposicao(&l);
        assert!(!t);
        assert_eq!(exp.len(), 2);
        assert!(
            exp.iter()
                .any(|p| p.porta == 22 && p.alcance == AlcanceEscuta::Todas)
        );
        let (con, _) = conexoes(&l);
        assert_eq!(con.len(), 1);
        assert_eq!(con[0].estado, EstadoConexaoRede::Estabelecida);
        assert_eq!(con[0].local_porta, 22);
    }

    #[test]
    fn proc_net_tcp6_laco() {
        let t = "h\n 0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0\n";
        let l = parsear_proc_net(t, ProtocoloRede::Tcp, true);
        assert_eq!(l.len(), 1);
        if cfg!(target_endian = "little") {
            assert_eq!(l[0].local, IpAddr::V6(Ipv6Addr::LOCALHOST));
            let (exp, _) = exposicao(&l);
            assert_eq!(exp[0].alcance, AlcanceEscuta::Laco);
            assert_eq!(exp[0].porta, 8080);
        }
    }

    #[test]
    fn hex_fora_da_forma_nao_quebra() {
        assert!(ip_de_hex("ÇÇÇÇÇÇÇÇ", false).is_none());
        assert!(ip_de_hex("0100007", false).is_none());
        assert!(ip_de_hex("zz00007F", false).is_none());
        assert!(ip_de_hex(&"é".repeat(16), true).is_none());
    }

    #[test]
    fn rota_padrao() {
        let t = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(rota_padrao_v4(t), Some("eth0".to_owned()));
        let ruim = "Iface\n`rm -rf`\t00000000\t0\t0003\t0\t0\t0\t00000000\n";
        assert_eq!(rota_padrao_v4(ruim), None);
    }

    #[test]
    fn nft_estado_e_contadores() {
        let tabelas: Value = serde_json::json!({"nftables":[
            {"metainfo":{"version":"1.0.9"}},
            {"table":{"family":"inet","name":"orq_rede","handle":7}}
        ]});
        assert_eq!(tabela_orq_presente(&tabelas), Ok(true));
        let outra: Value =
            serde_json::json!({"nftables":[{"table":{"family":"ip","name":"orq_rede"}}]});
        assert_eq!(tabela_orq_presente(&outra), Ok(false));
        assert_eq!(
            tabela_orq_presente(&serde_json::json!({"x":1})),
            Err(Falha::NftSaidaInvalida)
        );

        let t: Value = serde_json::json!({"nftables":[
            {"table":{"family":"inet","name":"orq_rede","handle":7}},
            {"chain":{"family":"inet","table":"orq_rede","name":"entrada","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
            {"chain":{"family":"inet","table":"orq_rede","name":"nome com espaço","handle":2}},
            {"set":{"family":"inet","name":"bloqueio_v4","table":"orq_rede","type":"ipv4_addr","handle":3,"elem":["192.0.2.1","192.0.2.2"]}},
            {"rule":{"family":"inet","table":"orq_rede","chain":"entrada","handle":4,"comment":"orq:ssh","expr":[{"counter":{"packets":10,"bytes":600}},{"accept":null}]}},
            {"rule":{"family":"inet","table":"orq_rede","chain":"entrada","handle":5,"expr":[{"counter":{"packets":1,"bytes":60}}]}},
            {"rule":{"family":"inet","table":"orq_rede","chain":"entrada","handle":6,"comment":"`x`","expr":[{"counter":{"packets":2,"bytes":2}}]}},
            {"counter":{"family":"inet","name":"wan_in","table":"orq_rede","handle":8,"packets":5,"bytes":50}}
        ]});
        let e = estado_de_tabela(&t).unwrap_or_else(|_| EstadoRede {
            tabela_orq_presente: false,
            cadeias: vec![],
            conjuntos: vec![],
            regras_total: 0,
            rota_padrao_v4: None,
            truncado: true,
        });
        assert!(!e.truncado);
        assert_eq!(e.cadeias.len(), 1, "nome fora da forma descartado");
        assert_eq!(e.cadeias[0].regras, 3);
        assert_eq!(e.cadeias[0].gancho.as_deref(), Some("input"));
        assert_eq!(e.conjuntos[0].elementos, 2);
        assert_eq!(e.regras_total, 3);

        let (c, trunc) = contadores_de_tabela(&t).unwrap_or_default();
        assert!(!trunc);
        let nomes: Vec<&str> = c.iter().map(|x| x.nome.as_str()).collect();
        assert_eq!(nomes, ["orq:ssh", "entrada#5", "entrada#6", "wan_in"]);
    }

    #[test]
    fn leitura_alem_do_teto_marca_truncado() {
        let dir = tempfile::tempdir().ok();
        let Some(dir) = dir else {
            return;
        };
        let net = dir.path().join("net");
        assert!(std::fs::create_dir_all(&net).is_ok());
        // 1 cabeçalho + 3 linhas de escuta; o teto corta no meio da terceira.
        let texto = TCP.lines().take(3).collect::<Vec<_>>().join("\n") + "\n";
        assert!(std::fs::write(net.join("tcp"), &texto).is_ok());
        let max = u64::try_from(texto.len()).unwrap_or(0);

        let (l, cortado) = ler_proc_net(dir.path(), max).unwrap_or_default();
        assert!(!cortado, "no teto exato não corta");
        assert_eq!(l.len(), 2);

        let (l, cortado) = ler_proc_net(dir.path(), max - 10).unwrap_or_default();
        assert!(cortado, "um byte a mais que o teto já é corte");
        assert_eq!(l.len(), 1, "linha pela metade descartada, não parseada");
        let (itens, trunc) = exposicao(&l);
        assert!(!trunc && itens.len() == 1);

        let (t, c) = ler_texto(&net.join("tcp"), 5).unwrap_or_default();
        assert!(c && t.is_empty(), "sem fim de linha antes do teto: nada");
    }

    #[test]
    fn cadeias_e_conjuntos_alem_do_teto_marcam_truncado() {
        let mut itens = vec![serde_json::json!({"table":{"family":"inet","name":"orq_rede"}})];
        for i in 0..=MAX_CADEIAS_OU_CONJUNTOS {
            itens.push(serde_json::json!({"chain":{"family":"inet","table":"orq_rede","name":format!("c{i}")}}));
        }
        let v = serde_json::json!({ "nftables": itens });
        let e = estado_de_tabela(&v).ok();
        assert_eq!(
            e.as_ref().map(|e| (e.cadeias.len(), e.truncado)),
            Some((MAX_CADEIAS_OU_CONJUNTOS, true))
        );

        let mut itens = vec![];
        for i in 0..=MAX_CADEIAS_OU_CONJUNTOS {
            itens.push(serde_json::json!({"set":{"family":"inet","table":"orq_rede","name":format!("s{i}")}}));
        }
        let v = serde_json::json!({ "nftables": itens });
        let e = estado_de_tabela(&v).ok();
        assert_eq!(
            e.as_ref().map(|e| (e.conjuntos.len(), e.truncado)),
            Some((MAX_CADEIAS_OU_CONJUNTOS, true))
        );

        let mut itens = vec![];
        for i in 0..=MAX_CONTADORES_REDE {
            itens.push(serde_json::json!({"counter":{"family":"inet","table":"orq_rede","name":format!("k{i}"),"packets":1,"bytes":1}}));
        }
        let v = serde_json::json!({ "nftables": itens });
        let (c, trunc) = contadores_de_tabela(&v).unwrap_or_default();
        assert_eq!((c.len(), trunc), (MAX_CONTADORES_REDE, true));
    }
}
