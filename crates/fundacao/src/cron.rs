//! Expressões cron de 5 campos (minuto, hora, dia do mês, mês, dia da semana)
//! nos fusos `UTC` e `America/Sao_Paulo` (UTC-3 fixo, sem horário de verão).
//!
//! Puro e sem dependências externas: valida, calcula a próxima execução, estima o
//! intervalo entre disparos, define o limiar de falhas consecutivas e gera descrição
//! curta em português no horário de Brasília.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

const MIN_MS: i64 = 60_000;
const DIA_MS: i64 = 86_400_000;
const BRT_OFFSET_MS: i64 = -3 * 60 * MIN_MS;
const DIAS_PT: [&str; 7] = ["dom", "seg", "ter", "qua", "qui", "sex", "sáb"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FusoCron {
    #[serde(rename = "UTC")]
    Utc,
    #[serde(rename = "America/Sao_Paulo")]
    AmericaSaoPaulo,
}

impl FusoCron {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "UTC" => Some(Self::Utc),
            "America/Sao_Paulo" => Some(Self::AmericaSaoPaulo),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CamposCron {
    pub mi: BTreeSet<u8>,
    pub ho: BTreeSet<u8>,
    pub dm: BTreeSet<u8>,
    pub me: BTreeSet<u8>,
    pub ds: BTreeSet<u8>,
    pub livre_dm: bool,
    pub livre_ds: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PartesData {
    pub ano: i32,
    pub me: u8,
    pub dm: u8,
    pub ho: u8,
    pub mi: u8,
    pub seg: u8,
    pub ds: u8,
}

/// Decompõe um timestamp Unix em milissegundos para componentes civis UTC
/// (algoritmo civil-from-days de Howard Hinnant, exato para anos positivos e negativos).
pub(crate) fn partes_utc(ms: i64) -> PartesData {
    let dias = ms.div_euclid(DIA_MS);
    let rem_ms = ms.rem_euclid(DIA_MS);
    let total_seg = rem_ms / 1_000;
    let ho = (total_seg / 3_600) as u8;
    let mi = ((total_seg % 3_600) / 60) as u8;
    let seg = (total_seg % 60) as u8;
    let ds = (dias + 4).rem_euclid(7) as u8; // 1970-01-01 = quinta-feira (4)

    let z = dias + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let ano = (y + i64::from(m <= 2)) as i32;

    PartesData {
        ano,
        me: m as u8,
        dm: d as u8,
        ho,
        mi,
        seg,
        ds,
    }
}

fn partes_no_fuso(ms: i64, fuso: FusoCron) -> PartesData {
    let ajustado = match fuso {
        FusoCron::Utc => ms,
        FusoCron::AmericaSaoPaulo => ms.saturating_add(BRT_OFFSET_MS),
    };
    partes_utc(ajustado)
}

fn parse_u8_digitos(s: &str) -> Option<u8> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u8>().ok()
}

fn ler_campo(
    parte_bruta: &str,
    min: u8,
    max: u8,
    aceitar_sete_como_zero: bool,
) -> Option<BTreeSet<u8>> {
    let mut saida = BTreeSet::new();
    let topo = if aceitar_sete_como_zero { 7 } else { max };

    for pedaco in parte_bruta.split(',') {
        if pedaco.is_empty() {
            return None;
        }
        let mut iter = pedaco.split('/');
        let faixa = iter.next()?;
        let passo_str = iter.next();
        if iter.next().is_some() {
            return None;
        }

        let passo = match passo_str {
            Some(ps) => {
                let n = parse_u8_digitos(ps)?;
                if n < 1 || n > topo {
                    return None;
                }
                n
            }
            None => 1,
        };

        let (ini, fim) = if faixa == "*" {
            (min, max)
        } else if faixa.contains('-') {
            let mut ab = faixa.split('-');
            let a = parse_u8_digitos(ab.next()?)?;
            let b = parse_u8_digitos(ab.next()?)?;
            if ab.next().is_some() {
                return None;
            }
            (a, b)
        } else {
            let a = parse_u8_digitos(faixa)?;
            let b = if passo_str.is_some() { max } else { a };
            (a, b)
        };

        if ini < min || fim > topo || ini > fim {
            return None;
        }
        let mut v = ini;
        while v <= fim {
            let normalizado = if aceitar_sete_como_zero && v == 7 {
                0
            } else {
                v
            };
            saida.insert(normalizado);
            match v.checked_add(passo) {
                Some(prox) => v = prox,
                None => break,
            }
        }
    }

    if saida.is_empty() { None } else { Some(saida) }
}

pub fn compilar_cron(expr: &str) -> Option<CamposCron> {
    let partes: Vec<&str> = expr.split_whitespace().collect();
    if partes.len() != 5 {
        return None;
    }
    let mi = ler_campo(partes[0], 0, 59, false)?;
    let ho = ler_campo(partes[1], 0, 23, false)?;
    let dm = ler_campo(partes[2], 1, 31, false)?;
    let me = ler_campo(partes[3], 1, 12, false)?;
    let ds = ler_campo(partes[4], 0, 6, true)?;
    Some(CamposCron {
        mi,
        ho,
        dm,
        me,
        ds,
        livre_dm: partes[2] == "*",
        livre_ds: partes[4] == "*",
    })
}

pub fn cron_valido(expr: &str) -> bool {
    compilar_cron(expr).is_some()
}

fn dia_casa(c: &CamposCron, p: PartesData) -> bool {
    let ok_dm = c.dm.contains(&p.dm);
    let ok_ds = c.ds.contains(&p.ds);
    if c.livre_dm && c.livre_ds {
        true
    } else if c.livre_dm {
        ok_ds
    } else if c.livre_ds {
        ok_dm
    } else {
        ok_dm || ok_ds
    }
}

pub fn cron_casa(c: &CamposCron, ms: i64, fuso: FusoCron) -> bool {
    let p = partes_no_fuso(ms, fuso);
    if !c.mi.contains(&p.mi) || !c.ho.contains(&p.ho) || !c.me.contains(&p.me) {
        return false;
    }
    dia_casa(c, p)
}

/// Próximo minuto exato (`> a_partir_de_ms`) em que a expressão casa, olhando até 370 dias adiante.
pub fn proxima_execucao_cron(expr: &str, fuso: FusoCron, a_partir_de_ms: i64) -> Option<i64> {
    let c = compilar_cron(expr)?;
    let mut t = (a_partir_de_ms.div_euclid(MIN_MS) + 1).checked_mul(MIN_MS)?;
    let limite = t.checked_add(370 * 1_440 * MIN_MS)?;

    while t <= limite {
        let p = partes_no_fuso(t, fuso);
        if !c.me.contains(&p.me) {
            t += i64::from(60 - p.mi) * MIN_MS;
            continue;
        }
        if !dia_casa(&c, p) {
            let avanco_min = i64::from(23 - p.ho) * 60 + i64::from(60 - p.mi);
            t += avanco_min * MIN_MS;
            continue;
        }
        if !c.ho.contains(&p.ho) {
            t += i64::from(60 - p.mi) * MIN_MS;
            continue;
        }
        if c.mi.contains(&p.mi) {
            return Some(t);
        }
        t += MIN_MS;
    }
    None
}

/// Distância em minutos entre dois disparos consecutivos a partir de `ref_ms`.
pub fn intervalo_estimado_min(expr: &str, fuso: FusoCron, ref_ms: i64) -> i64 {
    let Some(p1) = proxima_execucao_cron(expr, fuso, ref_ms) else {
        return 10_080;
    };
    let Some(p2) = proxima_execucao_cron(expr, fuso, p1) else {
        return 10_080;
    };
    ((p2 - p1) / MIN_MS).max(1)
}

/// Tolerância de falhas consecutivas conforme a cadência da rotina:
/// 1–5 min toleram 3 falhas; até 60 min toleram 2; acima disso, 1.
pub fn limiar_de_falhas(intervalo_min: i64) -> u8 {
    if intervalo_min <= 5 {
        3
    } else if intervalo_min <= 60 {
        2
    } else {
        1
    }
}

fn capturar_passo_estrela(campo: &str) -> Option<&str> {
    let resto = campo.strip_prefix("*/")?;
    if !resto.is_empty() && resto.bytes().all(|b| b.is_ascii_digit()) {
        Some(resto)
    } else {
        None
    }
}

fn capturar_passo_offset_59(campo: &str) -> Option<&str> {
    let (faixa, passo) = campo.split_once('/')?;
    let (ini, fim) = faixa.split_once('-')?;
    if fim == "59"
        && !ini.is_empty()
        && ini.bytes().all(|b| b.is_ascii_digit())
        && !passo.is_empty()
        && passo.bytes().all(|b| b.is_ascii_digit())
    {
        Some(passo)
    } else {
        None
    }
}

/// Descrição curta em português, convertendo horários UTC para BRT (UTC-3) quando aplicável.
pub fn descrever_cron_pt(expr: &str, fuso: FusoCron) -> String {
    let Some(c) = compilar_cron(expr) else {
        return expr.to_string();
    };
    let partes: Vec<&str> = expr.split_whitespace().collect();
    if partes.len() != 5 {
        return expr.to_string();
    }
    if expr.trim() == "* * * * *" {
        return "a cada minuto".to_string();
    }
    if let Some(passo_min) = capturar_passo_estrela(partes[0])
        && partes[1] == "*"
        && c.livre_dm
        && partes[3] == "*"
        && c.livre_ds
    {
        return format!("a cada {passo_min} min");
    }
    if let Some(passo_off) = capturar_passo_offset_59(partes[0])
        && partes[1] == "*"
        && c.livre_dm
        && partes[3] == "*"
        && c.livre_ds
    {
        return format!("a cada {passo_off} min");
    }
    if c.mi.len() <= 2 && partes[1] == "*" && c.livre_dm && partes[3] == "*" && c.livre_ds {
        let mins: Vec<String> = c.mi.iter().map(|m| format!(":{m:02}")).collect();
        let texto_mins = mins.join(" e ");
        return if c.mi.len() == 1 {
            format!("toda hora ({texto_mins})")
        } else {
            format!("a cada 30 min ({texto_mins})")
        };
    }
    if c.mi.len() == 1
        && let Some(passo_hora) = capturar_passo_estrela(partes[1])
        && c.livre_dm
        && partes[3] == "*"
        && c.livre_ds
        && let Some(&min) = c.mi.first()
    {
        return format!("a cada {passo_hora} h (:{min:02})");
    }
    if c.mi.len() == 1
        && c.ho.len() <= 8
        && partes[3] == "*"
        && let Some(&min) = c.mi.first()
    {
        let mut deslocou_dia = false;
        let mut horas_brt: Vec<String> =
            c.ho.iter()
                .map(|&h| match fuso {
                    FusoCron::AmericaSaoPaulo => format!("{h:02}:{min:02}"),
                    FusoCron::Utc => {
                        let hb = i16::from(h) - 3;
                        if hb < 0 {
                            deslocou_dia = true;
                        }
                        let hora_norm = (hb + 24) % 24;
                        format!("{hora_norm:02}:{min:02}")
                    }
                })
                .collect();
        horas_brt.sort();

        let quem_dia = if !c.livre_dm && c.livre_ds {
            let dias: Vec<String> = c.dm.iter().map(u8::to_string).collect();
            format!("dia {}", dias.join(", "))
        } else if !c.livre_ds && c.livre_dm && !deslocou_dia {
            let ds_str: String = c.ds.iter().map(u8::to_string).collect();
            if ds_str == "12345" {
                "seg a sex".to_string()
            } else if ds_str == "06" {
                "sáb e dom".to_string()
            } else {
                let nomes: Vec<&str> =
                    c.ds.iter()
                        .filter_map(|&d| DIAS_PT.get(usize::from(d)).copied())
                        .collect();
                nomes.join(", ")
            }
        } else {
            "todo dia".to_string()
        };

        return format!("{quem_dia} · {} BRT", horas_brt.join(", "));
    }

    let tag_fuso = match fuso {
        FusoCron::Utc => "UTC",
        FusoCron::AmericaSaoPaulo => "BRT",
    };
    format!("{expr} ({tag_fuso})")
}
