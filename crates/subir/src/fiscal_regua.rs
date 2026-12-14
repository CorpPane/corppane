//! Régua determinística do Fiscal de Subidas (porte de `fiscal-regua.mjs`).
//!
//! Prazos, classificação de travamentos (`subindo`, revisão, falha), oportunidades de lote,
//! formato de chaves acionáveis e máquina pura `decidir_gate` com histerese.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

pub const MIN_MS: i64 = 60_000;
pub const HORA_MS: i64 = 60 * MIN_MS;
pub const DIA_MS: i64 = 24 * HORA_MS;

pub const SUBINDO_DEMORA_MS: i64 = 120 * MIN_MS;
pub const SUBINDO_SILENCIO_MS: i64 = 45 * MIN_MS;
pub const SUBINDO_PAROU_MS: i64 = 5 * MIN_MS;
pub const APROVADA_TRAVADA_MS: i64 = 5 * MIN_MS;
pub const AVALIANDO_DEMORA_MS: i64 = 5 * MIN_MS;
pub const EM_REVISAO_DEMORA_MS: i64 = 25 * MIN_MS;
pub const BLOQUEADO_DEMORA_MS: i64 = 10 * MIN_MS;
pub const FALHOU_DEMORA_MS: i64 = 10 * MIN_MS;
pub const PRONTA_DEMORA_MS: i64 = 20 * MIN_MS;
pub const PRONTA_LOTE_ESPERA_MS: i64 = 5 * MIN_MS;
pub const SEM_DECLARAR_DEMORA_MS: i64 = 15 * MIN_MS;
pub const SEM_DECLARAR_MAX_IDADE_MS: i64 = 7 * DIA_MS;
pub const JANELA_ESTAT_MS: i64 = DIA_MS;

pub const GATE_INTERVALO_MIN_MS: i64 = 30 * MIN_MS;
pub const GATE_LEMBRETE_CRITICO_MS: i64 = 6 * HORA_MS;
pub const GATE_ESQUECER_MS: i64 = 2 * HORA_MS;

pub const REVISAO_PARADA: &[&str] = &["avaliando", "revisar", "em_revisao", "bloqueado"];
pub const REVISAO_QUE_SEGURA: &[&str] =
    &["avaliando", "revisar", "em_revisao", "ajustes", "bloqueado"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaMotivoSubindo<'a> {
    pub idade_ms: i64,
    pub inativa_ms: i64,
    pub limite: bool,
    pub envio_perdido: bool,
    pub tem_conv_exec: bool,
    pub situacao: &'a str,
    pub watchdog_esgotada: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotivoParada {
    pub motivo: String,
    pub gravidade: String,
}

pub fn motivo_subindo_parada(e: &EntradaMotivoSubindo<'_>) -> Option<MotivoParada> {
    if e.limite {
        return Some(MotivoParada {
            motivo: "limite".to_owned(),
            gravidade: "critica".to_owned(),
        });
    }
    if e.envio_perdido {
        return Some(MotivoParada {
            motivo: "envio_perdido".to_owned(),
            gravidade: "critica".to_owned(),
        });
    }
    if e.watchdog_esgotada {
        return Some(MotivoParada {
            motivo: "watchdog_esgotada".to_owned(),
            gravidade: "critica".to_owned(),
        });
    }
    if e.tem_conv_exec
        && e.situacao != "trabalhando"
        && e.inativa_ms >= SUBINDO_PAROU_MS
        && e.idade_ms >= SUBINDO_PAROU_MS
    {
        return Some(MotivoParada {
            motivo: "parou_sem_fechar".to_owned(),
            gravidade: "critica".to_owned(),
        });
    }
    if e.idade_ms >= SUBINDO_DEMORA_MS && e.inativa_ms >= SUBINDO_SILENCIO_MS {
        return Some(MotivoParada {
            motivo: "demora".to_owned(),
            gravidade: "alta".to_owned(),
        });
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GravidadeResultado {
    pub gravidade: String,
}

pub fn revisao_parada(estado: &str, idade_ms: i64, limite: bool) -> Option<GravidadeResultado> {
    if !REVISAO_PARADA.contains(&estado) {
        return None;
    }
    let teto = match estado {
        "avaliando" | "revisar" => AVALIANDO_DEMORA_MS,
        "bloqueado" => BLOQUEADO_DEMORA_MS,
        _ => EM_REVISAO_DEMORA_MS,
    };
    if !limite && idade_ms < teto {
        return None;
    }
    Some(GravidadeResultado {
        gravidade: if limite || estado == "bloqueado" {
            "critica".to_owned()
        } else {
            "alta".to_owned()
        },
    })
}

pub fn falhou_sem_acao(idade_ms: i64, depende_de: Option<i64>, dona_limite: bool) -> bool {
    idade_ms >= FALHOU_DEMORA_MS || depende_de.is_some() || dona_limite
}

/// Extrai a referência `#N` citada num texto de falha (ex.: `"Aguardando a entrega "`).
/// Equivalente ao regex `/(?:entrega|pr|commit|depend[eê]ncia)\s*#(\d{1,9})|#(\d{2,9})/i`.
pub fn referencia_entrega_no_texto(resultado: &str) -> Option<i64> {
    let lower = resultado.to_lowercase();
    let chars: Vec<(usize, char)> = lower.char_indices().collect();

    // 1) Primeiro tenta match com palavra-chave (`entrega`, `pr`, `commit`, `dependencia`, `dependência`)
    //    e também `#NN` (2..=9 dígitos), retornando o que ocorrer primeiro na string (semântica regex left-most).
    let palavras = ["entrega", "pr", "commit", "dependencia", "dependência"];
    let mut melhor: Option<(usize, i64)> = None;

    for (ci, &(byte_pos, ch)) in chars.iter().enumerate() {
        if let Some((melhor_pos, _)) = melhor
            && byte_pos > melhor_pos
        {
            break;
        }
        // Ramo A: palavra-chave + espaços + `#` + 1..=9 dígitos
        for kw in &palavras {
            if lower[byte_pos..].starts_with(kw) {
                let mut pos = byte_pos + kw.len();
                let rest = &lower[pos..];
                let ws_len: usize = rest
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .map(char::len_utf8)
                    .sum();
                pos += ws_len;
                if lower[pos..].starts_with('#') {
                    let dig_start = pos + 1;
                    let dig_str: String = lower[dig_start..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .take(9)
                        .collect();
                    if !dig_str.is_empty()
                        && let Ok(n) = dig_str.parse::<i64>()
                    {
                        melhor = Some(match melhor {
                            Some((p, v)) if p <= byte_pos => (p, v),
                            _ => (byte_pos, n),
                        });
                    }
                }
            }
        }
        // Ramo B: `#` + 2..=9 dígitos
        if ch == '#' {
            let dig_start = byte_pos + 1;
            let dig_str: String = lower[dig_start..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .take(9)
                .collect();
            if dig_str.len() >= 2
                && let Ok(n) = dig_str.parse::<i64>()
            {
                melhor = Some(match melhor {
                    Some((p, v)) if p <= byte_pos => (p, v),
                    _ => (byte_pos, n),
                });
            }
        }
        let _ = ci;
    }

    melhor.map(|(_, n)| n)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoGrupoLote {
    pub qtd_prontas: usize,
    pub qtd_antes: usize,
    pub qtd_dona: usize,
    pub qtd_release: usize,
    pub tem_ocupado: bool,
    pub mais_antiga_ms: i64,
}

pub fn eh_oportunidade_de_lote(g: &ResumoGrupoLote) -> bool {
    if g.qtd_prontas < 2 {
        return false;
    }
    if g.qtd_antes > 0 || g.qtd_dona >= 2 {
        return true;
    }
    g.qtd_release >= 2 && !g.tem_ocupado && g.mais_antiga_ms >= PRONTA_LOTE_ESPERA_MS
}

pub fn chave_subindo(id: i64, motivo: &str) -> String {
    format!("subindo:{id}:{motivo}")
}

pub fn chave_aprovada(id: i64) -> String {
    format!("aprovada:{id}")
}

pub fn chave_revisao(id: i64, estado: &str) -> String {
    format!("revisao:{id}:{estado}")
}

pub fn chave_falhou(id: i64, sha: &str) -> String {
    let curto: String = sha.chars().take(8).collect();
    format!("falhou:{id}:{curto}")
}

pub fn chave_juntar(produto: &str) -> String {
    format!("juntar:{produto}")
}

pub fn chave_sem_declarar(conversa_id: i64) -> String {
    format!("semdeclarar:{conversa_id}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaveFiscal {
    pub chave: String,
    pub critica: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoGateFiscal {
    pub chaves: Vec<String>,
    pub em: i64,
    #[serde(default)]
    pub ausentes: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisaoGateFiscal {
    pub dispara: bool,
    pub motivo: String,
    pub novas: Vec<ChaveFiscal>,
    pub estado_novo: Option<EstadoGateFiscal>,
}

#[derive(Debug, Clone)]
pub struct OpcoesGateFiscal<'a> {
    pub atuais: &'a [ChaveFiscal],
    pub prev: Option<&'a EstadoGateFiscal>,
    pub agora_ms: i64,
    pub forcar: bool,
    pub intervalo_ms: i64,
    pub lembrete_ms: i64,
    pub esquecer_ms: i64,
}

impl<'a> OpcoesGateFiscal<'a> {
    pub fn padrao(
        atuais: &'a [ChaveFiscal],
        prev: Option<&'a EstadoGateFiscal>,
        agora_ms: i64,
        forcar: bool,
    ) -> Self {
        Self {
            atuais,
            prev,
            agora_ms,
            forcar,
            intervalo_ms: GATE_INTERVALO_MIN_MS,
            lembrete_ms: GATE_LEMBRETE_CRITICO_MS,
            esquecer_ms: GATE_ESQUECER_MS,
        }
    }
}

pub fn decidir_gate(op: &OpcoesGateFiscal<'_>) -> DecisaoGateFiscal {
    let vigentes: HashSet<&str> = op
        .prev
        .map(|p| p.chaves.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let ausentes_prev_vazio = BTreeMap::new();
    let ausentes_prev = op.prev.map(|p| &p.ausentes).unwrap_or(&ausentes_prev_vazio);
    let recentes: HashSet<&str> = ausentes_prev
        .iter()
        .filter(|(_, ts)| op.agora_ms - **ts < op.esquecer_ms)
        .map(|(k, _)| k.as_str())
        .collect();

    let ultimo = op.prev.map(|p| p.em).unwrap_or(0);
    let novas: Vec<ChaveFiscal> = op
        .atuais
        .iter()
        .filter(|k| !vigentes.contains(k.chave.as_str()) && !recentes.contains(k.chave.as_str()))
        .cloned()
        .collect();
    let chaves: Vec<String> = op.atuais.iter().map(|k| k.chave.clone()).collect();
    let na_lista: HashSet<&str> = chaves.iter().map(String::as_str).collect();

    let mut ausentes: BTreeMap<String, i64> = BTreeMap::new();
    for &k in &vigentes {
        if !na_lista.contains(k) {
            ausentes.insert(k.to_owned(), op.agora_ms);
        }
    }
    for &k in &recentes {
        if !na_lista.contains(k)
            && !ausentes.contains_key(k)
            && let Some(&ts) = ausentes_prev.get(k)
        {
            ausentes.insert(k.to_owned(), ts);
        }
    }

    let mudou = chaves.len() != vigentes.len()
        || chaves.iter().any(|k| !vigentes.contains(k.as_str()))
        || ausentes.len() != ausentes_prev.len();

    let estado_com = |em: i64| EstadoGateFiscal {
        chaves: chaves.clone(),
        em,
        ausentes: ausentes.clone(),
    };

    if op.atuais.is_empty() {
        return DecisaoGateFiscal {
            dispara: false,
            motivo: "saudavel".to_owned(),
            novas,
            estado_novo: mudou.then(|| estado_com(ultimo)),
        };
    }

    let mut dispara = false;
    let mut motivo = "nada-novo";
    if op.forcar {
        dispara = true;
        motivo = "manual";
    } else if !novas.is_empty() {
        if novas.iter().any(|k| k.critica) || op.agora_ms - ultimo >= op.intervalo_ms {
            dispara = true;
            motivo = "novo";
        } else {
            motivo = "aguardando-intervalo";
        }
    } else if op.atuais.iter().any(|k| k.critica) && op.agora_ms - ultimo >= op.lembrete_ms {
        dispara = true;
        motivo = "lembrete-critico";
    }

    if dispara {
        return DecisaoGateFiscal {
            dispara: true,
            motivo: motivo.to_owned(),
            novas,
            estado_novo: Some(estado_com(op.agora_ms)),
        };
    }

    DecisaoGateFiscal {
        dispara: false,
        motivo: motivo.to_owned(),
        novas: novas.clone(),
        estado_novo: (novas.is_empty() && mudou).then(|| estado_com(ultimo)),
    }
}
