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
    let v: Value =
        serde_json::from_str(texto.trim()).map_err(|e| format!("JSON de /usage inválido: {e}"))?;
    let lista = v
        .pointer("/command/data/groups")
        .or_else(|| v.get("groups"))
        .and_then(Value::as_array)
        .ok_or_else(|| "JSON de /usage sem command.data.groups".to_owned())?;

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
}
