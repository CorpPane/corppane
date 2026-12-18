#![forbid(unsafe_code)]
//! Parser estruturado de `/usage --output-format json` e controle de taxa (`C12-14`, `M12-06`).
//!
//! Converte `command.data.groups[].buckets[]` (`1 - remaining_fraction`) em leituras
//! canônicas por `(grupo_cota, janela)` respeitando o mapeamento declarativo
//! `[agente.grupos_cota]` e taxa máxima de `1` leitura por perfil a cada `30 s`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::grupos::ConfigGruposCota;

/// Intervalo mínimo entre leituras programáticas de `/usage` para o mesmo perfil (`C12-14.2`).
pub const INTERVALO_LEITURA_USO: Duration = Duration::from_secs(30);

/// Leitura de percentual de uso de uma janela específica de um grupo de cota.
#[derive(Debug, Clone, PartialEq)]
pub struct LeituraUso {
    pub grupo_cota: String,
    pub janela: String,
    pub uso_pct: f64,
    pub volta_em: Option<String>,
    pub desconhecido: bool,
}

/// Normaliza o nome de janela do `/usage` JSON para a forma do contrato (`"5h"` | `"semanal"`).
fn normalizar_janela(bruto: &str) -> Option<String> {
    let low = bruto.trim().to_ascii_lowercase();
    match low.as_str() {
        "" => None,
        "5h" | "5-hour" | "5_hour" | "5 hours" => Some("5h".into()),
        "weekly" | "semanal" | "7d" | "7-day" | "week" => Some("semanal".into()),
        outro if outro.len() <= 32 => Some(outro.to_owned()),
        _ => None,
    }
}

/// Converte o payload JSON do comando `/usage --output-format json` (`M12-06`) em leituras
/// estruturadas por `(grupo_cota, janela)`.
pub fn parsear_uso_json(texto: &str, grupos: &ConfigGruposCota) -> Result<Vec<LeituraUso>, String> {
    parsear_uso_json_ou_claude(texto, grupos, time::OffsetDateTime::now_utc())
}

/// Converte o payload JSON do `/usage` (estruturado como no Antigravity ou envelope `result`
/// em texto do `claude -p /usage --output-format json`) em leituras canônicas.
pub fn parsear_uso_resposta(
    texto: &str,
    grupos: &ConfigGruposCota,
    agora: time::OffsetDateTime,
) -> Result<Vec<LeituraUso>, String> {
    parsear_uso_json_ou_claude(texto, grupos, agora)
}

fn parsear_uso_json_ou_claude(
    texto: &str,
    grupos: &ConfigGruposCota,
    agora: time::OffsetDateTime,
) -> Result<Vec<LeituraUso>, String> {
    let v: Value =
        serde_json::from_str(texto.trim()).map_err(|e| format!("JSON de /usage inválido: {e}"))?;
    if let Some(lista) = v
        .pointer("/command/data/groups")
        .or_else(|| v.get("groups"))
        .and_then(Value::as_array)
    {
        return parsear_grupos_json(lista, grupos);
    }
    if v.get("is_error").and_then(Value::as_bool) == Some(true) {
        return Err("Claude /usage retornou is_error=true".to_owned());
    }
    if v.get("subtype").and_then(Value::as_str) == Some("success")
        && let Some(res) = v.get("result").and_then(Value::as_str)
    {
        return parsear_uso_claude_texto(res, agora);
    }
    Err("JSON de /usage sem command.data.groups nem result".to_owned())
}

fn parsear_grupos_json(
    lista: &[Value],
    grupos: &ConfigGruposCota,
) -> Result<Vec<LeituraUso>, String> {
    let mut saida = Vec::new();
    for g in lista {
        let nome_grupo = g.get("name").and_then(Value::as_str).unwrap_or_default();
        let Some(buckets) = g.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        for b in buckets {
            let bucket_id = b.get("id").and_then(Value::as_str).unwrap_or_default();
            let janela_bruta = b.get("window").and_then(Value::as_str).unwrap_or_default();
            let Some(janela) = normalizar_janela(janela_bruta) else {
                continue;
            };
            let uso_pct = if let Some(rem) = b.get("remaining_fraction").and_then(Value::as_f64)
                && rem.is_finite()
            {
                let frac_usada = (1.0 - rem).clamp(0.0, 1.0);
                (frac_usada * 10_000.0).round() / 100.0
            } else if let Some(usada) = b.get("used_fraction").and_then(Value::as_f64)
                && usada.is_finite()
            {
                (usada.clamp(0.0, 1.0) * 10_000.0).round() / 100.0
            } else if let Some(pct) = b.get("uso_pct").and_then(Value::as_f64)
                && pct.is_finite()
            {
                (pct.clamp(0.0, 100.0) * 100.0).round() / 100.0
            } else {
                continue;
            };

            let res_grupo = if let Some(g_id) = grupos.resolver_apelido(bucket_id) {
                crate::grupos::ResultadoGrupoCota {
                    desconhecido: g_id == grupos.padrao_desconhecido,
                    grupo: g_id,
                }
            } else {
                grupos.resolver(bucket_id, (!nome_grupo.is_empty()).then_some(nome_grupo))
            };

            let volta_em = b
                .get("reset_time")
                .or_else(|| b.get("resetsAt"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .map(str::to_owned);

            saida.push(LeituraUso {
                grupo_cota: res_grupo.grupo,
                janela,
                uso_pct,
                volta_em,
                desconhecido: res_grupo.desconhecido,
            });
        }
    }
    Ok(saida)
}

fn parsear_mes_ingles(m: &str) -> Option<time::Month> {
    match m.trim().to_ascii_lowercase().as_str() {
        "jan" | "january" => Some(time::Month::January),
        "feb" | "february" => Some(time::Month::February),
        "mar" | "march" => Some(time::Month::March),
        "apr" | "april" => Some(time::Month::April),
        "may" => Some(time::Month::May),
        "jun" | "june" => Some(time::Month::June),
        "jul" | "july" => Some(time::Month::July),
        "aug" | "august" => Some(time::Month::August),
        "sep" | "sept" | "september" => Some(time::Month::September),
        "oct" | "october" => Some(time::Month::October),
        "nov" | "november" => Some(time::Month::November),
        "dec" | "december" => Some(time::Month::December),
        _ => None,
    }
}

fn parsear_hora_ampm(bruto: &str) -> Option<(u8, u8)> {
    let s = bruto.trim().to_ascii_lowercase();
    let (num, eh_pm) = if let Some(r) = s.strip_suffix("am") {
        (r.trim(), false)
    } else {
        let r = s.strip_suffix("pm")?;
        (r.trim(), true)
    };
    let (h_str, m_str) = match num.split_once(':') {
        Some((h, m)) => (h.trim(), m.trim()),
        None => (num, "0"),
    };
    let h12: u8 = h_str.parse().ok()?;
    let min: u8 = m_str.parse().ok()?;
    if !(1..=12).contains(&h12) || min >= 60 {
        return None;
    }
    let h24 = match (h12, eh_pm) {
        (12, false) => 0,
        (12, true) => 12,
        (h, false) => h,
        (h, true) => h + 12,
    };
    Some((h24, min))
}

pub(crate) fn parsear_reset_claude(trecho: &str, agora: time::OffsetDateTime) -> Option<String> {
    let sem_tz = trecho.trim().strip_suffix("(UTC)").unwrap_or(trecho).trim();
    if sem_tz.is_empty() {
        return None;
    }
    let agora_utc = agora.to_offset(time::UtcOffset::UTC);
    let dt = if let Some((data_p, hora_p)) = sem_tz.split_once(',') {
        let mut partes = data_p.split_whitespace();
        let mes = parsear_mes_ingles(partes.next()?)?;
        let dia: u8 = partes.next()?.trim_end_matches(',').parse().ok()?;
        let (hora, min) = parsear_hora_ampm(hora_p)?;
        let mut ano = agora_utc.year();
        let tentar = |a: i32| -> Option<time::OffsetDateTime> {
            let d = time::Date::from_calendar_date(a, mes, dia).ok()?;
            let t = time::Time::from_hms(hora, min, 0).ok()?;
            Some(time::PrimitiveDateTime::new(d, t).assume_utc())
        };
        let mut cand = tentar(ano)?;
        if (agora_utc - cand).whole_days() > 30 {
            ano += 1;
            if let Some(c) = tentar(ano) {
                cand = c;
            }
        } else if (cand - agora_utc).whole_days() > 300 {
            ano -= 1;
            if let Some(c) = tentar(ano) {
                cand = c;
            }
        }
        cand
    } else {
        let (hora, min) = parsear_hora_ampm(sem_tz)?;
        let t = time::Time::from_hms(hora, min, 0).ok()?;
        let mut cand = time::PrimitiveDateTime::new(agora_utc.date(), t).assume_utc();
        if cand <= agora_utc {
            cand += time::Duration::days(1);
        }
        cand
    };
    dt.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

fn extrair_pct_e_reset(linha: &str, agora: time::OffsetDateTime) -> Option<(f64, Option<String>)> {
    let (_, resto) = linha.split_once(':')?;
    let idx_pct = resto.find("% used")?;
    let antes_pct = resto[..idx_pct].trim();
    let num_str = antes_pct.split_whitespace().last().unwrap_or(antes_pct);
    let pct: f64 = num_str.parse().ok()?;
    if !pct.is_finite() {
        return None;
    }
    let volta_em = resto
        .find("resets ")
        .and_then(|i| parsear_reset_claude(&resto[i + "resets ".len()..], agora));
    Some((pct.clamp(0.0, 100.0), volta_em))
}

/// Converte o texto devolvido por `claude -p /usage --output-format json` (`result`) em leituras
/// canônicas de `"5h"` e `"semanal"` para o grupo `"padrao"`.
pub fn parsear_uso_claude_texto(
    texto: &str,
    agora: time::OffsetDateTime,
) -> Result<Vec<LeituraUso>, String> {
    let mut saida = Vec::new();
    for linha in texto.lines() {
        let l = linha.trim();
        if l.starts_with("Current session:")
            && let Some((uso_pct, volta_em)) = extrair_pct_e_reset(l, agora)
        {
            saida.push(LeituraUso {
                grupo_cota: "padrao".to_owned(),
                janela: "5h".to_owned(),
                uso_pct,
                volta_em,
                desconhecido: false,
            });
        } else if l.starts_with("Current week (all models):")
            && let Some((uso_pct, volta_em)) = extrair_pct_e_reset(l, agora)
        {
            saida.push(LeituraUso {
                grupo_cota: "padrao".to_owned(),
                janela: "semanal".to_owned(),
                uso_pct,
                volta_em,
                desconhecido: false,
            });
        }
    }
    if saida.is_empty() {
        return Err("Texto de /usage do Claude sem janelas reconhecidas".to_owned());
    }
    Ok(saida)
}

/// Controlador de taxa de leitura de `/usage` (`1/30 s` por perfil, `C12-14.2`).
#[derive(Debug, Default)]
pub struct ControladorUso {
    ultima: Mutex<HashMap<String, Instant>>,
}

impl ControladorUso {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Tenta reservar uma leitura para `perfil`. Retorna `false` se houve leitura há `< 30 s`.
    pub fn tentar_reservar(&self, perfil: &str, agora: Instant) -> bool {
        let mut g = self.ultima.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&ant) = g.get(perfil)
            && agora.saturating_duration_since(ant) < INTERVALO_LEITURA_USO
        {
            return false;
        }
        g.insert(perfil.to_owned(), agora);
        true
    }

    pub fn remover_perfil(&self, perfil: &str) {
        let mut g = self.ultima.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(perfil);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;
    use std::collections::BTreeMap;

    fn grupos_padrao() -> ConfigGruposCota {
        let mut prefixos = BTreeMap::new();
        prefixos.insert("gemini".into(), "gemini".into());
        prefixos.insert("claude".into(), "claude_gpt".into());
        prefixos.insert("gpt".into(), "claude_gpt".into());
        let mut apelidos = BTreeMap::new();
        apelidos.insert("Gemini Models".into(), "gemini".into());
        apelidos.insert("Claude / GPT".into(), "claude_gpt".into());
        apelidos.insert("gemini-weekly".into(), "gemini".into());
        apelidos.insert("gemini-5h".into(), "gemini".into());
        apelidos.insert("claude-weekly".into(), "claude_gpt".into());
        apelidos.insert("claude-5h".into(), "claude_gpt".into());
        ConfigGruposCota {
            padrao_desconhecido: "desconhecido".into(),
            exatos: BTreeMap::new(),
            prefixos,
            apelidos,
        }
    }

    #[test]
    fn parseia_payload_medido_b1_e_falha_fechada_em_grupo_desconhecido() {
        let payload = r#"{
          "conversation_id": "",
          "status": "SUCCESS",
          "num_turns": 0,
          "command": {
            "name": "usage",
            "data": {
              "groups": [
                {
                  "name": "Gemini Models",
                  "buckets": [
                    { "id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.9694, "reset_time": "2026-12-08T21:29:58Z" },
                    { "id": "gemini-5h",     "window": "5h",     "remaining_fraction": 0.9676, "reset_time": "2026-12-02T02:29:58Z" }
                  ]
                },
                {
                  "name": "Claude / GPT",
                  "buckets": [
                    { "id": "claude-5h",     "window": "5h",     "remaining_fraction": 0.49 },
                    { "id": "claude-weekly", "window": "weekly", "remaining_fraction": 0.25 }
                  ]
                },
                {
                  "name": "Future Unknown Models",
                  "buckets": [
                    { "id": "future-5h",     "window": "5h",     "remaining_fraction": 0.60 }
                  ]
                }
              ]
            }
          }
        }"#;

        let l = parsear_uso_json(payload, &grupos_padrao()).unwrap();
        assert_eq!(l.len(), 5);
        assert_eq!(l[0].grupo_cota, "gemini");
        assert_eq!(l[0].janela, "semanal");
        assert!((l[0].uso_pct - 3.06).abs() < 0.01);
        assert_eq!(l[0].volta_em.as_deref(), Some("2026-12-08T21:29:58Z"));
        assert!(!l[0].desconhecido);

        assert_eq!(l[1].grupo_cota, "gemini");
        assert_eq!(l[1].janela, "5h");
        assert!((l[1].uso_pct - 3.24).abs() < 0.01);

        assert_eq!(l[2].grupo_cota, "claude_gpt");
        assert_eq!(l[2].janela, "5h");
        assert!((l[2].uso_pct - 51.0).abs() < 0.01);

        assert_eq!(l[3].grupo_cota, "claude_gpt");
        assert_eq!(l[3].janela, "semanal");
        assert!((l[3].uso_pct - 75.0).abs() < 0.01);

        assert_eq!(l[4].grupo_cota, "desconhecido");
        assert!(l[4].desconhecido);
    }

    #[test]
    fn controlador_taxa_30s_por_perfil() {
        let c = ControladorUso::novo();
        let t0 = Instant::now();
        assert!(c.tentar_reservar("p1", t0));
        assert!(!c.tentar_reservar("p1", t0 + Duration::from_secs(29)));
        assert!(c.tentar_reservar("p2", t0 + Duration::from_secs(5)));
        assert!(c.tentar_reservar("p1", t0 + Duration::from_secs(30)));
    }

    #[test]
    fn parseia_claude_usage_texto_real_com_9am_e_5_40pm() {
        let payload = r#"{
          "is_error": false,
          "duration_api_ms": 0,
          "num_turns": 0,
          "subtype": "success",
          "result": "You are currently using your subscription to power your Claude Code usage\n\nCurrent session: 23% used · 3h 19m of 5h · resets Dec 15, 5:40pm (UTC)\nCurrent week (all models): 100% used · day 4 of 7 · resets Dec 19, 9am (UTC)\nCurrent week (Fable): 100% used · resets Dec 19, 9am (UTC)\n"
        }"#;
        let agora = time::OffsetDateTime::parse(
            "2026-12-15T15:59:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let leituras = parsear_uso_resposta(payload, &grupos_padrao(), agora).unwrap();
        assert_eq!(leituras.len(), 2);
        assert_eq!(leituras[0].grupo_cota, "padrao");
        assert_eq!(leituras[0].janela, "5h");
        assert!((leituras[0].uso_pct - 23.0).abs() < 0.01);
        assert_eq!(
            leituras[0].volta_em.as_deref(),
            Some("2026-12-15T17:40:00Z")
        );

        assert_eq!(leituras[1].grupo_cota, "padrao");
        assert_eq!(leituras[1].janela, "semanal");
        assert!((leituras[1].uso_pct - 100.0).abs() < 0.01);
        assert_eq!(
            leituras[1].volta_em.as_deref(),
            Some("2026-12-19T09:00:00Z")
        );
    }

    #[test]
    fn parseia_claude_usage_rejeita_is_error_e_trata_virada_de_ano() {
        let err_payload =
            r#"{"is_error": true, "subtype": "error", "result": "Current session: 10% used"}"#;
        let agora = time::OffsetDateTime::parse(
            "2026-12-30T20:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert!(parsear_uso_resposta(err_payload, &grupos_padrao(), agora).is_err());

        let virada = r#"{
          "is_error": false,
          "subtype": "success",
          "result": "Current session: 0% used\nCurrent week (all models): 45% used · resets Jan 2, 12am (UTC)\n"
        }"#;
        let leituras = parsear_uso_resposta(virada, &grupos_padrao(), agora).unwrap();
        assert_eq!(leituras.len(), 2);
        assert_eq!(leituras[0].volta_em, None);
        assert_eq!(
            leituras[1].volta_em.as_deref(),
            Some("2027-01-02T00:00:00Z")
        );
    }
}
