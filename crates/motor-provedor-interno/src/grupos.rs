#![forbid(unsafe_code)]
//! Resolução determinística de `grupo_cota` a partir de `[agente.grupos_cota]` (`C12-12`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Identificador canônico de grupo quando o modelo não casa nenhuma regra da tabela.
pub const GRUPO_DESCONHECIDO_PADRAO: &str = "desconhecido";

/// Configuração declarativa `[agente.grupos_cota]` da tabela de agentes (`EP12-02`, `C12-12.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGruposCota {
    #[serde(default = "grupo_desconhecido_padrao")]
    pub padrao_desconhecido: String,
    /// Correspondência exata por `modelo_id` (comparada de forma exata e depois em minúsculas).
    #[serde(default)]
    pub exatos: BTreeMap<String, String>,
    /// Regras de prefixo em minúsculas (`prefixo -> grupo_cota`).
    #[serde(default)]
    pub prefixos: BTreeMap<String, String>,
    /// Mapa de apelidos de metadados nativos da CLI (`apelido -> grupo_cota`).
    #[serde(default)]
    pub apelidos: BTreeMap<String, String>,
}

fn grupo_desconhecido_padrao() -> String {
    GRUPO_DESCONHECIDO_PADRAO.to_owned()
}

impl Default for ConfigGruposCota {
    fn default() -> Self {
        Self {
            padrao_desconhecido: grupo_desconhecido_padrao(),
            exatos: BTreeMap::new(),
            prefixos: BTreeMap::new(),
            apelidos: BTreeMap::new(),
        }
    }
}

/// Resultado da resolução determinística de `grupo_cota`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoGrupoCota {
    pub grupo: String,
    pub desconhecido: bool,
}

/// Confere se um nome de grupo cumpre a regra canônica (`1..=48`, `[a-z0-9_-]`, `C12-12.1`).
pub fn grupo_valido(g: &str) -> bool {
    !g.is_empty()
        && g.len() <= 48
        && g.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl ConfigGruposCota {
    /// Valida a configuração da tabela (`EP12-02`).
    pub fn conferir(&self) -> Result<(), String> {
        if !grupo_valido(&self.padrao_desconhecido) {
            return Err(format!(
                "padrao_desconhecido inválido ({})",
                self.padrao_desconhecido
            ));
        }
        for (k, v) in &self.exatos {
            if k.trim().is_empty() || !grupo_valido(v) {
                return Err(format!("regra exata de grupo_cota inválida ({k} -> {v})"));
            }
        }
        for (k, v) in &self.prefixos {
            if k.trim().is_empty() || !grupo_valido(v) {
                return Err(format!("prefixo de grupo_cota inválido ({k} -> {v})"));
            }
        }
        for (k, v) in &self.apelidos {
            if k.trim().is_empty() || !grupo_valido(v) {
                return Err(format!("apelido de grupo_cota inválido ({k} -> {v})"));
            }
        }
        Ok(())
    }

    /// Indica se há ao menos uma regra configurada.
    pub fn configurado(&self) -> bool {
        !self.exatos.is_empty() || !self.prefixos.is_empty() || !self.apelidos.is_empty()
    }

    /// Resolve um apelido nativo (ex.: `"Gemini Models"`, `"gemini-weekly"`) pela tabela.
    pub fn resolver_apelido(&self, bruto: &str) -> Option<String> {
        let limpo = bruto.trim();
        if limpo.is_empty() {
            return None;
        }
        if let Some(g) = self.apelidos.get(limpo) {
            return Some(g.clone());
        }
        let low = limpo.to_ascii_lowercase();
        if let Some((_, g)) = self
            .apelidos
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == low)
        {
            return Some(g.clone());
        }
        // Se o próprio metadado nativo já é um grupo conhecido nas regras, aceita direto.
        let conhecido = self.exatos.values().any(|g| g == &low)
            || self.prefixos.values().any(|g| g == &low)
            || self.apelidos.values().any(|g| g == &low);
        if conhecido && grupo_valido(&low) {
            return Some(low);
        }
        None
    }

    /// Hierarquia determinística de `C12-12.2`:
    /// 1. Metadado nativo do agente normalizado por `apelidos`;
    /// 2. Correspondência exata por `modelo_id` (`exatos`);
    /// 3. Regras ordenadas de prefixo em minúsculas (`prefixos`, maior prefixo primeiro);
    /// 4. Falha fechada: `padrao_desconhecido` com `desconhecido = true`.
    pub fn resolver(&self, modelo_id: &str, metadado_nativo: Option<&str>) -> ResultadoGrupoCota {
        if let Some(meta) = metadado_nativo
            && let Some(g) = self.resolver_apelido(meta)
        {
            return ResultadoGrupoCota {
                desconhecido: g == self.padrao_desconhecido,
                grupo: g,
            };
        }

        let limpo = modelo_id.trim();
        if !limpo.is_empty() {
            if let Some(g) = self.exatos.get(limpo) {
                return ResultadoGrupoCota {
                    desconhecido: g == &self.padrao_desconhecido,
                    grupo: g.clone(),
                };
            }
            let low = limpo.to_ascii_lowercase();
            if let Some((_, g)) = self
                .exatos
                .iter()
                .find(|(k, _)| k.to_ascii_lowercase() == low)
            {
                return ResultadoGrupoCota {
                    desconhecido: g == &self.padrao_desconhecido,
                    grupo: g.clone(),
                };
            }
            // Prefixos ordenados do mais específico (maior comprimento) para o mais curto;
            // empate resolvido lexicograficamente por BTreeMap.
            let mut pares: Vec<(String, &String)> = self
                .prefixos
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v))
                .collect();
            pares.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
            for (pref, g) in pares {
                if low.starts_with(&pref) {
                    return ResultadoGrupoCota {
                        desconhecido: g == &self.padrao_desconhecido,
                        grupo: g.clone(),
                    };
                }
            }
        }

        ResultadoGrupoCota {
            grupo: self.padrao_desconhecido.clone(),
            desconhecido: true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod testes {
    use super::*;

    fn cfg_padrao() -> ConfigGruposCota {
        let mut prefixos = BTreeMap::new();
        prefixos.insert("gemini".into(), "gemini".into());
        prefixos.insert("claude".into(), "claude_gpt".into());
        prefixos.insert("gpt".into(), "claude_gpt".into());
        let mut apelidos = BTreeMap::new();
        apelidos.insert("Gemini Models".into(), "gemini".into());
        apelidos.insert("Claude / GPT".into(), "claude_gpt".into());
        apelidos.insert("gemini-weekly".into(), "gemini".into());
        ConfigGruposCota {
            padrao_desconhecido: "desconhecido".into(),
            exatos: BTreeMap::new(),
            prefixos,
            apelidos,
        }
    }

    #[test]
    fn resolve_hierarquia_e_falha_fechada() {
        let cfg = cfg_padrao();
        assert!(cfg.conferir().is_ok());
        assert_eq!(
            cfg.resolver("gemini-4-hydrogen", None),
            ResultadoGrupoCota {
                grupo: "gemini".into(),
                desconhecido: false
            }
        );
        assert_eq!(
            cfg.resolver("claude-sonnet-4-6", None),
            ResultadoGrupoCota {
                grupo: "claude_gpt".into(),
                desconhecido: false
            }
        );
        assert_eq!(
            cfg.resolver("GPT-5-oss", None),
            ResultadoGrupoCota {
                grupo: "claude_gpt".into(),
                desconhecido: false
            }
        );
        // Metadado nativo vence o nome do modelo quando presente.
        assert_eq!(
            cfg.resolver("modelo-novo-x", Some("Gemini Models")),
            ResultadoGrupoCota {
                grupo: "gemini".into(),
                desconhecido: false
            }
        );
        // Modelo desconhecido cai em falha fechada sem palpite.
        assert_eq!(
            cfg.resolver("mistral-7b", None),
            ResultadoGrupoCota {
                grupo: "desconhecido".into(),
                desconhecido: true
            }
        );
    }
}
