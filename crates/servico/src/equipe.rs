//! Projeção da equipe multi-agente por sessão (`equipe: { mae, delegados, resumo }`).
//!
//! Modelo unificado para conversas delegadas, revisões e sub-sessões:
//! - isolamento estrito por dono da sessão e acesso ao nó (S-22, S-23, default-deny);
//! - 6 estados canônicos (`trabalhando`, `enfileirado`, `esperando`, `concluido`, `erro`, `parou`),
//!   separando `parados` de `erros`;
//! - 4 papéis (`principal`, `delegado`, `revisor`, `subchat`);
//! - cascata até profundidade 3 com guarda anti-ciclo e anti-ancestral;
//! - deduplicação por destino, marcação de tentativa `superada`, ordenação por prioridade visual
//!   e limite de 16 delegados no retrato (mantendo totais reais em `resumo`).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use nucleo_regras::conclusao::{
    ConversaConclusao, auto_concluir_filha_sem_pendencias, rebaixar_pendencia_no_turno_fim,
};
use nucleo_subir::fiscal_subidas::{
    PlanoCobranca, chave_cobrancas_conversa, cobrancas_vigentes, limpar_cobrancas_conversa,
    plano_avancou_desde_cobranca,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;

use nucleo_equipe::empresa::esperas::EsperaResposta;

use crate::api::ErroApi;
use crate::banco::SESSOES;
use crate::sessoes_lote::FonteSessoes;
use crate::{Publico, Srv, util};

pub const MAX_PROFUNDIDADE: u8 = 3;
pub const MAX_ANCESTRAIS: usize = 6;
pub const MAX_DELEGADOS: usize = 16;
pub const LIMITE_COBRANCAS_TRAVADA: u32 = 4;

fn usize_eh_zero(n: &usize) -> bool {
    *n == 0
}

const TIPOS_VALIDOS: &[&str] = &[
    "repasse", "consulta", "subchat", "revisao", "aviso", "mensagem",
];
const TIPOS_ESTRUTURAIS: &[&str] = &["repasse", "consulta", "subchat", "revisao", "aviso"];
const PAPEIS_VALIDOS: &[&str] = &["principal", "delegado", "revisor", "subchat"];
const PARECERES_VALIDOS: &[&str] = &["", "aprovado", "ajustes", "bloqueado"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaeSessao {
    pub sessao: String,
    pub titulo: String,
    pub agente: String,
    pub slug: Option<String>,
    pub nome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegadoSessao {
    pub troca_id: Option<String>,
    pub tipo: String,
    pub papel: String,
    pub sessao: Option<String>,
    pub slug: Option<String>,
    pub nome: String,
    pub estado: String,
    pub superada: bool,
    pub parecer: String,
    pub assunto: String,
    pub modelo: String,
    pub agente: String,
    pub nivel: u8,
    pub criado_em: String,
    pub fim_em: Option<String>,
    pub atualizado_em: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_passo: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_total: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plano_titulo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agora_faz: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cobrancas: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mae_titulo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modo_classe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modo_herdado: Option<bool>,
    ///  P4: de quem este delegado espera resposta, desde quando (vazio: de ninguém).
    #[serde(default)]
    pub esperando_resposta: Vec<EsperaResposta>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumoEquipe {
    pub total: usize,
    pub trabalhando: usize,
    pub enfileirados: usize,
    pub esperando: usize,
    pub concluidos: usize,
    pub parados: usize,
    pub erros: usize,
    #[serde(default, skip_serializing_if = "usize_eh_zero")]
    pub travadas: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EquipeSessao {
    pub mae: Option<MaeSessao>,
    pub delegados: Vec<DelegadoSessao>,
    pub resumo: ResumoEquipe,
    ///  P4: de quem a própria sessão (a raiz da árvore) espera resposta (também da filha
    /// em erro), desde quando.
    pub esperando_resposta: Vec<EsperaResposta>,
}

impl EquipeSessao {
    pub fn vazia() -> Self {
        Self::default()
    }
}

/// Valida e normaliza o objeto opcional `delegacao` enviado na abertura da sessão.
/// Nunca encaminhado ao motor (apenas projeção do serviço).
#[allow(clippy::result_large_err)]
pub fn validar_delegacao(bruto: Option<&Value>, tem_mae: bool) -> Result<Option<Value>, ErroApi> {
    let Some(v) = bruto.filter(|x| !x.is_null()) else {
        if tem_mae {
            return Ok(Some(json!({
                "tipo": "subchat",
                "papel": "subchat",
            })));
        }
        return Ok(None);
    };
    let Some(obj) = v.as_object() else {
        return Err(ErroApi::invalido("delegacao deve ser um objeto."));
    };

    let tipo = match obj.get("tipo").and_then(Value::as_str) {
        Some(t) => {
            let n = t.trim().to_ascii_lowercase();
            if !TIPOS_VALIDOS.contains(&n.as_str()) {
                return Err(ErroApi::invalido(
                    "delegacao.tipo inválido (repasse, consulta, subchat, revisao, aviso ou mensagem).",
                ));
            }
            n
        }
        None => {
            if tem_mae {
                "subchat".to_owned()
            } else {
                "repasse".to_owned()
            }
        }
    };

    let papel = match obj.get("papel").and_then(Value::as_str) {
        Some(p) => {
            let n = p.trim().to_ascii_lowercase();
            if !PAPEIS_VALIDOS.contains(&n.as_str()) {
                return Err(ErroApi::invalido(
                    "delegacao.papel inválido (principal, delegado, revisor ou subchat).",
                ));
            }
            n
        }
        None => papel_padrao_para_tipo(&tipo).to_owned(),
    };

    let mut saida = serde_json::Map::new();
    saida.insert("tipo".into(), json!(tipo));
    saida.insert("papel".into(), json!(papel));

    if let Some(sv) = obj.get("slug").filter(|x| !x.is_null()) {
        let s = sv
            .as_str()
            .ok_or_else(|| ErroApi::invalido("delegacao.slug deve ser texto."))?;
        let limpo = s.trim().trim_start_matches('@').to_ascii_lowercase();
        if limpo.is_empty()
            || limpo.len() > 64
            || !limpo
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        {
            return Err(ErroApi::invalido(
                "delegacao.slug inválido (1 a 64 caracteres em a-z, 0-9, - e _).",
            ));
        }
        saida.insert("slug".into(), json!(limpo));
    }

    if let Some(nv) = obj.get("nome").filter(|x| !x.is_null()) {
        let n = nv
            .as_str()
            .ok_or_else(|| ErroApi::invalido("delegacao.nome deve ser texto."))?;
        let limpo = limpar_espacos(n);
        if limpo.chars().count() > 120 {
            return Err(ErroApi::invalido("delegacao.nome acima de 120 caracteres."));
        }
        if !limpo.is_empty() {
            saida.insert("nome".into(), json!(limpo));
        }
    }

    if let Some(av) = obj.get("assunto").filter(|x| !x.is_null()) {
        let a = av
            .as_str()
            .ok_or_else(|| ErroApi::invalido("delegacao.assunto deve ser texto."))?;
        let limpo = limpar_espacos(a);
        if limpo.chars().count() > 200 {
            return Err(ErroApi::invalido(
                "delegacao.assunto acima de 200 caracteres.",
            ));
        }
        if !limpo.is_empty() {
            saida.insert("assunto".into(), json!(limpo));
        }
    }

    if obj.get("parecer").is_some_and(|x| !x.is_null()) {
        return Err(ErroApi::invalido(
            "delegacao.parecer não pode ser definido na abertura da sessão.",
        ));
    }

    if let Some(tv) = obj.get("troca_id").filter(|x| !x.is_null()) {
        let t = tv
            .as_str()
            .filter(|x| util::id_valido(x))
            .ok_or_else(|| ErroApi::invalido("delegacao.troca_id inválido."))?;
        saida.insert("troca_id".into(), json!(t));
    }

    if obj.get("estado").is_some_and(|x| !x.is_null()) {
        return Err(ErroApi::invalido(
            "delegacao.estado não pode ser definido na abertura da sessão.",
        ));
    }

    if obj.get("superada").is_some_and(|x| !x.is_null()) {
        return Err(ErroApi::invalido(
            "delegacao.superada não pode ser definido na abertura da sessão.",
        ));
    }

    if obj.get("cobrancas").is_some_and(|x| !x.is_null()) {
        return Err(ErroApi::invalido(
            "delegacao.cobrancas não pode ser definido na abertura da sessão.",
        ));
    }

    Ok(Some(Value::Object(saida)))
}

fn papel_padrao_para_tipo(tipo: &str) -> &'static str {
    match tipo {
        "revisao" => "revisor",
        "subchat" => "subchat",
        _ => "delegado",
    }
}

fn eh_tipo_estrutural(tipo: &str) -> bool {
    TIPOS_ESTRUTURAIS.contains(&tipo)
}

fn limpar_espacos(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncar_chars(s: &str, max: usize) -> String {
    let mut it = s.chars();
    let col: String = it.by_ref().take(max).collect();
    if it.next().is_some() {
        let mut prefixo: String = col.chars().take(max.saturating_sub(1)).collect();
        prefixo.push('…');
        prefixo
    } else {
        col
    }
}

fn prioridade_estado(estado: &str) -> u8 {
    match estado {
        "trabalhando" => 0,
        "erro" => 1,
        "travada" => 2,
        "esperando" => 3,
        "enfileirado" => 4,
        "parou" => 5,
        "concluido" => 6,
        _ => 5,
    }
}

fn instante_ns(s: &str) -> i128 {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map(time::OffsetDateTime::unix_timestamp_nanos)
        .unwrap_or(0)
}

fn resumo_pasta(p: &str) -> String {
    p.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(p)
        .to_owned()
}

fn titulo_sessao(s: &Value) -> String {
    if let Some(t) = s["titulo"].as_str().map(limpar_espacos)
        && !t.is_empty()
    {
        return truncar_chars(&t, 96);
    }
    if let Some(p) = s["pasta"].as_str()
        && !p.is_empty()
    {
        return truncar_chars(&resumo_pasta(p), 96);
    }
    s["sessao"].as_str().unwrap_or_default().to_owned()
}

fn slug_sessao(s: &Value) -> Option<String> {
    s.get("delegacao")
        .and_then(|d| d.get("slug"))
        .and_then(Value::as_str)
        .or_else(|| {
            s.get("funcionario")
                .and_then(|f| f.get("slug").or(Some(f)))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            s.get("orq")
                .and_then(|o| o.get("funcionario_slug"))
                .and_then(Value::as_str)
        })
        .map(|x| x.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|x| !x.is_empty())
}

fn nome_sessao(s: &Value, slug: Option<&str>) -> String {
    for candidato in [
        s.get("delegacao").and_then(|d| d.get("nome")),
        s.get("funcionario").and_then(|f| f.get("nome")),
        s.get("orq").and_then(|o| o.get("funcionario_nome")),
    ] {
        if let Some(n) = candidato
            .and_then(Value::as_str)
            .map(limpar_espacos)
            .filter(|x| !x.is_empty())
        {
            return n;
        }
    }
    if let Some(sl) = slug {
        return format!("@{sl}");
    }
    if let Some(ag) = s["agente"].as_str().filter(|x| !x.is_empty()) {
        return ag.to_owned();
    }
    s["sessao"].as_str().unwrap_or("agente").to_owned()
}

fn itens_na_fila(s: &Value) -> usize {
    s["fila"]["itens"]
        .as_array()
        .or_else(|| s["fila"]["fila"]["itens"].as_array())
        .map_or(0, Vec::len)
}

fn cobrancas_da_sessao(s: &Value) -> Option<u32> {
    let raw = s.get("cobrancas").and_then(Value::as_u64).or_else(|| {
        s.get("delegacao")
            .and_then(|d| d.get("cobrancas"))
            .and_then(Value::as_u64)
    })?;
    u32::try_from(raw).ok().filter(|&n| n > 0)
}

fn orq_situacao_sessao(s: &Value) -> Option<&str> {
    s.get("orq")
        .and_then(|o| o.get("situacao"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|x| !x.is_empty())
}

fn orq_esperando_ok_sessao(s: &Value) -> bool {
    s.get("orq")
        .and_then(|o| o.get("esperando_ok"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn extrair_plano_da_sessao(s: &Value) -> (Option<u32>, Option<u32>, Option<String>) {
    let passos = s
        .get("plano")
        .and_then(|p| p.get("passos"))
        .and_then(Value::as_array)
        .or_else(|| {
            s.get("delegacao")
                .and_then(|d| d.get("plano"))
                .and_then(|p| p.get("passos"))
                .and_then(Value::as_array)
        });
    if let Some(lista) = passos
        && !lista.is_empty()
    {
        let total = u32::try_from(lista.len()).unwrap_or(u32::MAX);
        let i_atual = lista.iter().position(|p| {
            matches!(
                p.get("estado").and_then(Value::as_str),
                Some("em_andamento" | "ativo" | "rodando")
            )
        });
        let feitos = lista
            .iter()
            .filter(|p| {
                matches!(
                    p.get("estado").and_then(Value::as_str),
                    Some("concluido" | "concluida" | "ok" | "feito")
                )
            })
            .count();
        let idx = i_atual.unwrap_or_else(|| feitos.min(lista.len().saturating_sub(1)));
        let passo_1b = u32::try_from(idx + 1).unwrap_or(total).min(total);
        let titulo = lista
            .get(idx)
            .and_then(|p| {
                p.get("conteudo")
                    .or_else(|| p.get("titulo"))
                    .or_else(|| p.get("rotulo"))
                    .and_then(Value::as_str)
            })
            .map(limpar_espacos)
            .filter(|x| !x.is_empty())
            .map(|x| truncar_chars(&x, 120));
        return (Some(passo_1b), Some(total), titulo);
    }

    let ler_u32 = |campo: &str| -> Option<u32> {
        s.get(campo)
            .and_then(Value::as_u64)
            .or_else(|| {
                s.get("delegacao")
                    .and_then(|d| d.get(campo))
                    .and_then(Value::as_u64)
            })
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
    };
    let passo = ler_u32("plano_passo");
    let total = ler_u32("plano_total");
    let titulo = s
        .get("plano_titulo")
        .and_then(Value::as_str)
        .or_else(|| {
            s.get("delegacao")
                .and_then(|d| d.get("plano_titulo"))
                .and_then(Value::as_str)
        })
        .map(limpar_espacos)
        .filter(|x| !x.is_empty())
        .map(|x| truncar_chars(&x, 120));
    (passo, total, titulo)
}

fn extrair_agora_faz(s: &Value, estado: &str, plano_titulo: Option<&str>) -> Option<String> {
    let direto = s
        .get("agora_faz")
        .and_then(Value::as_str)
        .or_else(|| {
            s.get("delegacao")
                .and_then(|d| d.get("agora_faz"))
                .and_then(Value::as_str)
        })
        .map(limpar_espacos)
        .filter(|x| !x.is_empty());
    if let Some(v) = direto {
        return Some(truncar_chars(&v, 160));
    }

    if matches!(estado, "esperando" | "travada")
        && let Some(esp) = s
            .get("orq")
            .and_then(|o| o.get("espera"))
            .and_then(Value::as_str)
            .map(limpar_espacos)
            .filter(|x| !x.is_empty())
    {
        return Some(truncar_chars(&esp, 160));
    }

    if let Some(fer) = s
        .get("ultima_ferramenta")
        .and_then(|f| f.get("titulo").or_else(|| f.get("resumo")))
        .and_then(Value::as_str)
        .map(limpar_espacos)
        .filter(|x| !x.is_empty())
    {
        return Some(truncar_chars(&fer, 160));
    }

    if let Some(res) = s
        .get("orq")
        .and_then(|o| o.get("resumo"))
        .and_then(Value::as_str)
        .map(limpar_espacos)
        .filter(|x| !x.is_empty())
    {
        return Some(truncar_chars(&res, 160));
    }

    if let Some(av) = s
        .get("ultimo_aviso")
        .and_then(|a| a.get("texto"))
        .and_then(Value::as_str)
        .map(limpar_espacos)
        .filter(|x| !x.is_empty())
    {
        return Some(truncar_chars(&av, 160));
    }

    if estado == "trabalhando"
        && let Some(pt) = plano_titulo.filter(|x| !x.is_empty())
    {
        return Some(truncar_chars(pt, 160));
    }

    None
}

/// P1: decide se uma sessão filha está pronta/auto-concluível sem pendências
/// (turno encerrado limpo, sem permissões, fila, dúvidas, entregas nem subfilhas abertas).
pub fn filha_auto_concluivel(
    s: &Value,
    pendentes_permissao: usize,
    tem_subfilha_aberta: bool,
    tem_duvida_aberta: bool,
    tem_entrega_pendente: bool,
) -> bool {
    if pendentes_permissao > 0 || tem_subfilha_aberta || tem_duvida_aberta || tem_entrega_pendente {
        return false;
    }
    if s["interrompida"].as_bool().unwrap_or(false) || itens_na_fila(s) > 0 {
        return false;
    }
    if cobrancas_da_sessao(s).is_some_and(|n| n >= LIMITE_COBRANCAS_TRAVADA) {
        return false;
    }
    if matches!(
        orq_situacao_sessao(s),
        Some("esperando" | "parada" | "parou" | "travada")
    ) || orq_esperando_ok_sessao(s)
    {
        return false;
    }
    match s["estado"].as_str().unwrap_or("livre") {
        "fechada" | "dormindo" => true,
        "livre" => s
            .get("ultimo_turno_fim")
            .and_then(|f| f.get("motivo"))
            .and_then(Value::as_str)
            .is_some_and(|m| m == "fim"),
        _ => false,
    }
}

/// P1: retorna as filhas prontas (`concluido`, não superadas) de uma equipe de forma
/// totalmente independente de irmãs em `esperando` ou `travada`.
pub fn filhas_prontas_independentes(equipe: &EquipeSessao) -> Vec<&DelegadoSessao> {
    equipe
        .delegados
        .iter()
        .filter(|d| !d.superada && d.estado == "concluido")
        .collect()
}

/// Estado unificado de um delegado combinando o estado vivo da sessão,
/// permissões pendentes, interrupção, cobranças sem avanço (`>= 4` -> `travada`)
/// e eventual estado explícito da delegação.
pub fn estado_delegado_da_sessao(s: &Value, pendentes: usize) -> &'static str {
    let est = s["estado"].as_str().unwrap_or("livre");
    let interrompida = s["interrompida"].as_bool().unwrap_or(false);
    let del_estado = s
        .get("delegacao")
        .and_then(|d| d.get("estado"))
        .and_then(Value::as_str);
    let orq_sit = orq_situacao_sessao(s);
    let cob = cobrancas_da_sessao(s).unwrap_or(0);

    if est == "fechada" {
        return if interrompida { "parou" } else { "concluido" };
    }
    if est == "travada"
        || orq_sit == Some("travada")
        || del_estado.and_then(normalizar_estado) == Some("travada")
        || cob >= LIMITE_COBRANCAS_TRAVADA
    {
        return "travada";
    }

    match est {
        "rodando" => "trabalhando",
        "erro" => "erro",
        "parada_no_limite" => "parou",
        "esperando_permissao" => "esperando",
        _ if pendentes > 0 => "esperando",
        "livre" | "dormindo" => {
            // Evidência viva (interrupção, fila, esperando do domínio, dormindo, turno encerrado)
            // sempre precede qualquer `delegacao.estado` salvo anteriormente.
            if interrompida {
                "parou"
            } else if itens_na_fila(s) > 0 {
                "enfileirado"
            } else if orq_sit == Some("esperando") || orq_esperando_ok_sessao(s) {
                "esperando"
            } else if let Some(fim) = s.get("ultimo_turno_fim").filter(|v| v.is_object()) {
                // Contrato `turno.fim.motivo`: fim | cancelado | limite_de_tokens | limite_de_passos | recusa.
                match fim.get("motivo").and_then(Value::as_str) {
                    Some("cancelado" | "limite_de_tokens" | "limite_de_passos" | "recusa") => {
                        "parou"
                    }
                    _ => "concluido",
                }
            } else if orq_sit == Some("concluida") || est == "dormindo" {
                "concluido"
            } else if let Some(expl) = del_estado.and_then(normalizar_estado) {
                expl
            } else {
                "esperando"
            }
        }
        _ => "parou",
    }
}

fn normalizar_estado(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "trabalhando" | "rodando" => Some("trabalhando"),
        "enfileirado" | "enfileirada" => Some("enfileirado"),
        "esperando" => Some("esperando"),
        "concluido" | "concluida" => Some("concluido"),
        "erro" => Some("erro"),
        "travada" | "travado" => Some("travada"),
        "parou" | "parada" | "parado" => Some("parou"),
        _ => None,
    }
}

fn delegacao_tipo(s: &Value) -> &str {
    s.get("delegacao")
        .and_then(|d| d.get("tipo"))
        .and_then(Value::as_str)
        .filter(|t| TIPOS_VALIDOS.contains(t))
        .unwrap_or("subchat")
}

fn delegacao_papel(s: &Value, tipo: &str) -> String {
    s.get("delegacao")
        .and_then(|d| d.get("papel"))
        .and_then(Value::as_str)
        .filter(|p| PAPEIS_VALIDOS.contains(p))
        .map(str::to_owned)
        .unwrap_or_else(|| papel_padrao_para_tipo(tipo).to_owned())
}

fn construir_delegado(
    s: &Value,
    nivel: u8,
    pendentes: usize,
    mae_titulo_padrao: Option<String>,
) -> DelegadoSessao {
    let tipo = delegacao_tipo(s).to_owned();
    let papel = delegacao_papel(s, &tipo);
    let slug = slug_sessao(s);
    let nome = nome_sessao(s, slug.as_deref());
    let estado = estado_delegado_da_sessao(s, pendentes).to_owned();
    let superada = s
        .get("delegacao")
        .and_then(|d| d.get("superada"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let parecer = s
        .get("delegacao")
        .and_then(|d| d.get("parecer"))
        .and_then(Value::as_str)
        .filter(|p| PARECERES_VALIDOS.contains(p))
        .unwrap_or("")
        .to_owned();
    let assunto = s
        .get("delegacao")
        .and_then(|d| d.get("assunto"))
        .and_then(Value::as_str)
        .map(limpar_espacos)
        .filter(|x| !x.is_empty())
        .unwrap_or_else(|| titulo_sessao(s));
    let troca_id = s
        .get("delegacao")
        .and_then(|d| d.get("troca_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let modelo = s["modelo"].as_str().unwrap_or_default().to_owned();
    let agente = s["agente"].as_str().unwrap_or_default().to_owned();
    let criado_em = s["criada_em"].as_str().unwrap_or_default().to_owned();
    let atualizado_em = s["ultima_atividade"]
        .as_str()
        .filter(|x| !x.is_empty())
        .unwrap_or(&criado_em)
        .to_owned();
    let fim_em =
        matches!(estado.as_str(), "concluido" | "erro" | "parou").then(|| atualizado_em.clone());
    let (plano_passo, plano_total, plano_titulo) = extrair_plano_da_sessao(s);
    let agora_faz = extrair_agora_faz(s, &estado, plano_titulo.as_deref());
    let cobrancas = cobrancas_da_sessao(s);
    let mae_titulo = s
        .get("delegacao")
        .and_then(|d| d.get("mae_titulo"))
        .and_then(Value::as_str)
        .map(limpar_espacos)
        .filter(|x| !x.is_empty())
        .map(|x| truncar_chars(&x, 120))
        .or(mae_titulo_padrao);
    let modo_classe =
        crate::nucleo::despachante::classe_modo_da_sessao(s).map(|c| c.as_str().to_owned());
    let modo_herdado = s.get("modo_herdado").and_then(Value::as_bool).or_else(|| {
        s.get("modo_herdado_de")
            .is_some_and(Value::is_object)
            .then_some(true)
    });

    DelegadoSessao {
        troca_id,
        tipo,
        papel,
        sessao: s["sessao"].as_str().map(str::to_owned),
        slug,
        nome,
        estado,
        superada,
        parecer,
        assunto: truncar_chars(&assunto, 140),
        modelo,
        agente,
        nivel,
        criado_em,
        fim_em,
        atualizado_em,
        plano_passo,
        plano_total,
        plano_titulo,
        agora_faz,
        cobrancas,
        mae_titulo,
        modo_classe,
        modo_herdado,
        esperando_resposta: Vec::new(),
    }
}

fn assunto_explicito_sessao(s: &Value) -> Option<String> {
    s.get("delegacao")
        .and_then(|d| d.get("assunto"))
        .and_then(Value::as_str)
        .map(normalizar_assunto)
        .filter(|x| !x.is_empty())
}

fn normalizar_assunto(s: &str) -> String {
    limpar_espacos(s).to_ascii_lowercase()
}

/// Paridade com a regra de tentativa superada: só marca `erro` quando existe
/// tentativa posterior (`criado_em` estritamente maior) não-erro para a mesma
/// sessão destino ou para o mesmo `(slug, papel)` com o mesmo `delegacao.assunto`
/// explícito normalizado (nunca usando título/pasta nem caindo em `agente`).
fn erro_foi_superado(
    a: &DelegadoSessao,
    assunto_a: Option<&str>,
    todos: &[(DelegadoSessao, Option<String>)],
) -> bool {
    if a.superada || a.estado != "erro" {
        return false;
    }
    let t_a = instante_ns(&a.criado_em);
    let slug_a = a
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    todos.iter().any(|(b, assunto_b)| {
        if b.superada || b.estado == "erro" {
            return false;
        }
        if instante_ns(&b.criado_em) <= t_a {
            return false;
        }
        if a.sessao.is_some() && a.sessao == b.sessao {
            return true;
        }
        let (Some(sa), Some(aa)) = (slug_a.as_deref(), assunto_a) else {
            return false;
        };
        let slug_b = b
            .slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        if slug_b.as_deref() != Some(sa) || a.papel != b.papel {
            return false;
        }
        assunto_b.as_deref() == Some(aa)
    })
}

fn comparar_delegados(a: &DelegadoSessao, b: &DelegadoSessao) -> Ordering {
    prioridade_estado(&a.estado)
        .cmp(&prioridade_estado(&b.estado))
        .then_with(|| instante_ns(&b.atualizado_em).cmp(&instante_ns(&a.atualizado_em)))
        .then_with(|| a.nivel.cmp(&b.nivel))
        .then_with(|| a.slug.cmp(&b.slug))
        .then_with(|| a.sessao.cmp(&b.sessao))
}

/// Projeta `EquipeSessao` para todas as sessões visíveis passadas.
/// Assume que `sessoes_visiveis` já foi filtrado por dono/autorização (default-deny).
pub fn projetar_todas(
    sessoes_visiveis: &[Value],
    pendentes: &HashMap<String, usize>,
) -> HashMap<String, EquipeSessao> {
    let mut tem_vinculo = false;
    let mut por_id: HashMap<&str, &Value> = HashMap::with_capacity(sessoes_visiveis.len());
    for s in sessoes_visiveis {
        if let Some(id) = s["sessao"].as_str() {
            por_id.insert(id, s);
            if s.get("sessao_mae").and_then(Value::as_str).is_some() {
                tem_vinculo = true;
            }
        }
    }
    if !tem_vinculo {
        return HashMap::new();
    }

    let mut filhas_por_mae: HashMap<&str, Vec<&Value>> = HashMap::new();
    for s in sessoes_visiveis {
        let Some(id) = s["sessao"].as_str() else {
            continue;
        };
        let Some(mae) = s.get("sessao_mae").and_then(Value::as_str) else {
            continue;
        };
        if mae == id || !por_id.contains_key(mae) {
            continue;
        }
        filhas_por_mae.entry(mae).or_default().push(s);
    }

    let mut mapa = HashMap::with_capacity(por_id.len());
    for (&raiz, &sess) in &por_id {
        let mae = resolver_mae(sess, &por_id);
        let delegados_brutos = coletar_descendentes(raiz, &por_id, &filhas_por_mae, pendentes);
        if mae.is_none() && delegados_brutos.is_empty() {
            continue;
        }
        let (delegados, resumo) = consolidar_delegados(delegados_brutos);
        mapa.insert(
            raiz.to_owned(),
            EquipeSessao {
                mae,
                delegados,
                resumo,
                esperando_resposta: Vec::new(),
            },
        );
    }
    mapa
}

fn resolver_mae(sess: &Value, por_id: &HashMap<&str, &Value>) -> Option<MaeSessao> {
    let id = sess["sessao"].as_str()?;
    let tipo = delegacao_tipo(sess);
    if !eh_tipo_estrutural(tipo) {
        return None;
    }
    let mae_id = sess.get("sessao_mae").and_then(Value::as_str)?;
    if mae_id == id {
        return None;
    }
    let m = por_id.get(mae_id)?;
    let slug = slug_sessao(m);
    let nome = nome_sessao(m, slug.as_deref());
    Some(MaeSessao {
        sessao: mae_id.to_owned(),
        titulo: titulo_sessao(m),
        agente: m["agente"].as_str().unwrap_or_default().to_owned(),
        slug,
        nome,
    })
}

fn ancestrais_de<'a>(raiz: &'a str, por_id: &HashMap<&'a str, &'a Value>) -> HashSet<&'a str> {
    let mut anc = HashSet::new();
    anc.insert(raiz);
    let mut atual = raiz;
    for _ in 0..MAX_ANCESTRAIS {
        let Some(s) = por_id.get(atual) else {
            break;
        };
        if !eh_tipo_estrutural(delegacao_tipo(s)) {
            break;
        }
        let Some(mae) = s.get("sessao_mae").and_then(Value::as_str) else {
            break;
        };
        if !por_id.contains_key(mae) || !anc.insert(mae) {
            break;
        }
        atual = mae;
    }
    anc
}

fn coletar_descendentes<'a>(
    raiz: &'a str,
    por_id: &HashMap<&'a str, &'a Value>,
    filhas_por_mae: &HashMap<&'a str, Vec<&'a Value>>,
    pendentes: &HashMap<String, usize>,
) -> Vec<(DelegadoSessao, Option<String>)> {
    let mut visitados = ancestrais_de(raiz, por_id);
    let mut fila: VecDeque<(&'a str, u8)> = VecDeque::new();
    fila.push_back((raiz, 0));
    let mut saida = Vec::new();

    while let Some((atual, prof)) = fila.pop_front() {
        if prof >= MAX_PROFUNDIDADE {
            continue;
        }
        let Some(filhas) = filhas_por_mae.get(atual) else {
            continue;
        };
        let prox_nivel = prof + 1;
        for &f in filhas {
            let Some(fid) = f["sessao"].as_str() else {
                continue;
            };
            let tipo = delegacao_tipo(f);
            // `aviso`/`mensagem` só entram no nível 1 e não expandem cascata.
            if prof > 0 && !eh_tipo_estrutural(tipo) {
                continue;
            }
            if !visitados.insert(fid) {
                continue;
            }
            let np = pendentes.get(fid).copied().unwrap_or(0);
            let mae_tit = por_id
                .get(atual)
                .map(|m| titulo_sessao(m))
                .filter(|t| !t.is_empty())
                .map(|t| truncar_chars(&t, 120));
            saida.push((
                construir_delegado(f, prox_nivel, np, mae_tit),
                assunto_explicito_sessao(f),
            ));
            if eh_tipo_estrutural(tipo) && prox_nivel < MAX_PROFUNDIDADE {
                fila.push_back((fid, prox_nivel));
            }
        }
    }
    saida
}

fn consolidar_delegados(
    mut brutos: Vec<(DelegadoSessao, Option<String>)>,
) -> (Vec<DelegadoSessao>, ResumoEquipe) {
    // Marca como `superada` apenas `erro` anterior com tentativa mais nova (`criado_em`)
    // não-erro para a mesma sessão destino ou mesmo `(slug, papel, delegacao.assunto explícito)`.
    let marcadas: Vec<bool> = brutos
        .iter()
        .map(|(d, ass)| d.superada || erro_foi_superado(d, ass.as_deref(), &brutos))
        .collect();
    for ((d, _), sup) in brutos.iter_mut().zip(marcadas) {
        if sup {
            d.superada = true;
        }
    }

    // Deduplicação por sessão (ou troca_id / slug+papel) mantendo prioridade visual.
    let mut ativos_map: HashMap<String, DelegadoSessao> = HashMap::new();
    let mut superadas: Vec<DelegadoSessao> = Vec::new();
    for (d, _) in brutos {
        if d.superada {
            superadas.push(d);
            continue;
        }
        let ch = if let Some(sid) = &d.sessao {
            format!("s:{sid}")
        } else if let Some(tid) = &d.troca_id {
            format!("t:{tid}")
        } else {
            format!(
                "p:{}:{}",
                d.slug.as_deref().unwrap_or(&d.agente).to_ascii_lowercase(),
                d.papel
            )
        };
        match ativos_map.get(&ch) {
            Some(atual) if comparar_delegados(&d, atual) != Ordering::Less => {}
            _ => {
                ativos_map.insert(ch, d);
            }
        }
    }

    let mut ativos: Vec<DelegadoSessao> = ativos_map.into_values().collect();
    ativos.sort_by(comparar_delegados);
    superadas.sort_by(|a, b| {
        instante_ns(&b.atualizado_em)
            .cmp(&instante_ns(&a.atualizado_em))
            .then_with(|| a.sessao.cmp(&b.sessao))
    });

    let mut resumo = ResumoEquipe::default();
    for d in &ativos {
        resumo.total += 1;
        match d.estado.as_str() {
            "trabalhando" => resumo.trabalhando += 1,
            "enfileirado" => resumo.enfileirados += 1,
            "esperando" => resumo.esperando += 1,
            "concluido" => resumo.concluidos += 1,
            "parou" => resumo.parados += 1,
            "erro" => resumo.erros += 1,
            "travada" => resumo.travadas += 1,
            _ => resumo.parados += 1,
        }
    }

    let mut final_lista = Vec::with_capacity(MAX_DELEGADOS.min(ativos.len() + superadas.len()));
    for d in ativos.into_iter().take(MAX_DELEGADOS) {
        final_lista.push(d);
    }
    let restante = MAX_DELEGADOS.saturating_sub(final_lista.len());
    for d in superadas.into_iter().take(restante) {
        final_lista.push(d);
    }
    (final_lista, resumo)
}

/// S-22: verifica se `pessoa` é dona ou autorizada no nó (com cache local na árvore).
fn pode_usar_no_pessoa<F: FonteSessoes + ?Sized>(
    fonte: &F,
    pessoa: &str,
    no: &str,
    cache: &mut HashMap<String, bool>,
) -> bool {
    if let Some(&ok) = cache.get(no) {
        return ok;
    }
    let ok = fonte.pode_usar_no(pessoa, no);
    cache.insert(no.to_owned(), ok);
    ok
}

fn sessao_visivel_para<F: FonteSessoes + ?Sized>(
    fonte: &F,
    pessoa: &str,
    s: &Value,
    nos_cache: &mut HashMap<String, bool>,
) -> bool {
    s["dono_sessao"].as_str() == Some(pessoa)
        && s["no"]
            .as_str()
            .is_some_and(|n| pode_usar_no_pessoa(fonte, pessoa, n, nos_cache))
}

#[derive(Debug, Clone)]
struct MetaVinculoNucleo {
    tipo: String,
    troca_id: Option<String>,
    assunto: Option<String>,
    parecer: Option<String>,
}

#[derive(Debug, Clone)]
struct TrocaNaFilaNucleo {
    troca_id: String,
    tipo: String,
    slug: Option<String>,
    nome: String,
    assunto: String,
    criado_em: String,
    atualizado_em: String,
}

/// Vínculos de conversas lidos do `nucleo.db` (`conversas.mae_id` e `trocas` de
/// `subchat`/`repasse`/`consulta`/`revisao`/`aviso`), unificando na projeção `equipe`
/// conversas iniciadas por `orq_falar`, `revisao`, bastão ou trocas ainda na fila.
#[derive(Debug, Clone, Default)]
struct VinculosNucleo {
    /// `filha_sessao` -> `(mae_sessao, veio_de_mae_id, meta vinda de trocas)`.
    mae_de: HashMap<String, (String, bool, Option<MetaVinculoNucleo>)>,
    /// `mae_sessao` -> lista ordenada e deduplicada de `filha_sessao`.
    filhas_de: HashMap<String, Vec<String>>,
    /// `orig_sessao` -> trocas enfileiradas/abrindo ainda sem conversa de destino.
    enfileiradas_de: HashMap<String, Vec<TrocaNaFilaNucleo>>,
}

impl VinculosNucleo {
    fn filhas_de(&self, mae: &str) -> &[String] {
        self.filhas_de.get(mae).map_or(&[], Vec::as_slice)
    }

    fn enfileiradas_de(&self, mae: &str) -> &[TrocaNaFilaNucleo] {
        self.enfileiradas_de.get(mae).map_or(&[], Vec::as_slice)
    }
}

fn eh_ancestral_vinculo(
    mae_de: &HashMap<String, (String, bool, Option<MetaVinculoNucleo>)>,
    candidato_filha: &str,
    possivel_ancestral: &str,
) -> bool {
    let mut cur = candidato_filha;
    for _ in 0..=MAX_ANCESTRAIS {
        if cur == possivel_ancestral {
            return true;
        }
        let Some((m, _, _)) = mae_de.get(cur) else {
            return false;
        };
        cur = m.as_str();
    }
    false
}

fn ms_para_rfc3339(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

/// Conferência pontual O(log N) para o fast-path de sessões isoladas: diz se `sessao_id`
/// participa de algum vínculo em `conversas.mae_id` ou `trocas`.
async fn sessao_tem_vinculo_nucleo(pool_n: &sqlx::SqlitePool, email: &str, sessao_id: &str) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM conversas c \
          WHERE c.email = ?1 AND c.sessao = ?2 \
            AND ( \
              c.mae_id IS NOT NULL \
              OR EXISTS (SELECT 1 FROM conversas f WHERE f.mae_id = c.id AND f.email = c.email LIMIT 1) \
              OR EXISTS (SELECT 1 FROM trocas t WHERE t.origem_conversa_id = c.id AND t.email = c.email \
                          AND t.tipo IN ('subchat', 'repasse', 'consulta', 'revisao', 'aviso') LIMIT 1) \
              OR EXISTS (SELECT 1 FROM trocas t WHERE t.destino_conversa_id = c.id AND t.email = c.email \
                          AND t.tipo IN ('subchat', 'repasse', 'consulta', 'revisao', 'aviso') LIMIT 1) \
            ) \
          LIMIT 1",
    )
    .bind(email)
    .bind(sessao_id)
    .fetch_optional(pool_n)
    .await
    .ok()
    .flatten()
    .is_some()
}

/// Carrega em lote todos os vínculos mãe→filha e trocas na fila do dono no `nucleo.db`.
/// Três consultas indexadas por pedido, independentemente do número de sessões.
async fn carregar_vinculos_nucleo(pool_n: &sqlx::SqlitePool, email: &str) -> VinculosNucleo {
    let mut mae_de: HashMap<String, (String, bool, Option<MetaVinculoNucleo>)> = HashMap::new();

    if let Ok(rows) = sqlx::query(
        "SELECT m.sessao AS mae_sessao, c.sessao AS filha_sessao \
           FROM conversas c \
           JOIN conversas m ON m.id = c.mae_id AND m.email = c.email \
          WHERE c.email = ?1 \
            AND c.mae_id IS NOT NULL \
            AND c.sessao IS NOT NULL AND c.sessao != '' \
            AND m.sessao IS NOT NULL AND m.sessao != '' \
            AND m.sessao != c.sessao \
          ORDER BY c.id ASC",
    )
    .bind(email)
    .fetch_all(pool_n)
    .await
    {
        for r in rows {
            let mae: String = r.try_get("mae_sessao").unwrap_or_default();
            let filha: String = r.try_get("filha_sessao").unwrap_or_default();
            if mae.is_empty() || filha.is_empty() || mae == filha {
                continue;
            }
            if !mae_de.contains_key(&filha) && !eh_ancestral_vinculo(&mae_de, &mae, &filha) {
                mae_de.insert(filha, (mae, true, None));
            }
        }
    }

    if let Ok(rows) = sqlx::query(
        "SELECT t.id, t.tipo, t.assunto, t.parecer, \
                o.sessao AS orig_sessao, d.sessao AS dest_sessao \
           FROM trocas t \
           JOIN conversas o ON o.id = t.origem_conversa_id AND o.email = t.email \
           JOIN conversas d ON d.id = t.destino_conversa_id AND d.email = t.email \
          WHERE t.email = ?1 \
            AND t.tipo IN ('subchat', 'repasse', 'consulta', 'revisao', 'aviso') \
            AND t.origem_conversa_id IS NOT NULL \
            AND t.destino_conversa_id IS NOT NULL \
            AND t.origem_conversa_id != t.destino_conversa_id \
            AND o.sessao IS NOT NULL AND o.sessao != '' \
            AND d.sessao IS NOT NULL AND d.sessao != '' \
            AND o.sessao != d.sessao \
          ORDER BY t.id ASC",
    )
    .bind(email)
    .fetch_all(pool_n)
    .await
    {
        for r in rows {
            let tid: i64 = r.try_get("id").unwrap_or(0);
            let tipo_raw: String = r.try_get("tipo").unwrap_or_default();
            let tipo = tipo_raw.trim().to_ascii_lowercase();
            if !TIPOS_ESTRUTURAIS.contains(&tipo.as_str()) {
                continue;
            }
            let orig: String = r.try_get("orig_sessao").unwrap_or_default();
            let dest: String = r.try_get("dest_sessao").unwrap_or_default();
            if orig.is_empty() || dest.is_empty() || orig == dest {
                continue;
            }
            let assunto_raw: String = r.try_get("assunto").unwrap_or_default();
            let assunto_limpo = limpar_espacos(&assunto_raw);
            let assunto = (!assunto_limpo.is_empty()).then(|| truncar_chars(&assunto_limpo, 200));
            let parecer_raw: String = r.try_get("parecer").unwrap_or_default();
            let parecer_limpo = parecer_raw.trim().to_ascii_lowercase();
            let parecer = (!parecer_limpo.is_empty()
                && PARECERES_VALIDOS.contains(&parecer_limpo.as_str()))
            .then_some(parecer_limpo);
            let troca_id = (tid > 0).then(|| tid.to_string());
            let nova_meta = MetaVinculoNucleo {
                tipo,
                troca_id,
                assunto,
                parecer,
            };

            match mae_de.get_mut(&dest) {
                None => {
                    if !eh_ancestral_vinculo(&mae_de, &orig, &dest) {
                        mae_de.insert(dest, (orig, false, Some(nova_meta)));
                    }
                }
                Some((mae_atual, _, meta_atual)) if mae_atual == &orig => {
                    // Mesma aresta mãe→filha: atualiza com a troca mais recente preservando assunto.
                    let assunto_final = nova_meta
                        .assunto
                        .or_else(|| meta_atual.as_ref().and_then(|m| m.assunto.clone()));
                    let parecer_final = nova_meta
                        .parecer
                        .or_else(|| meta_atual.as_ref().and_then(|m| m.parecer.clone()));
                    *meta_atual = Some(MetaVinculoNucleo {
                        tipo: nova_meta.tipo,
                        troca_id: nova_meta.troca_id,
                        assunto: assunto_final,
                        parecer: parecer_final,
                    });
                }
                Some(_) => {}
            }
        }
    }

    let mut filhas_de: HashMap<String, Vec<String>> = HashMap::new();
    for (filha, (mae, _, _)) in &mae_de {
        filhas_de
            .entry(mae.clone())
            .or_default()
            .push(filha.clone());
    }
    for lista in filhas_de.values_mut() {
        lista.sort();
        lista.dedup();
    }

    let mut enfileiradas_de: HashMap<String, Vec<TrocaNaFilaNucleo>> = HashMap::new();
    if let Ok(rows) = sqlx::query(
        "SELECT t.id, t.tipo, t.assunto, t.criado_em, t.atualizado_em, \
                o.sessao AS orig_sessao, f.slug AS dest_slug, f.nome AS dest_nome \
           FROM trocas t \
           JOIN conversas o ON o.id = t.origem_conversa_id AND o.email = t.email \
           LEFT JOIN funcionarios f ON f.id = t.destino_funcionario_id \
          WHERE t.email = ?1 \
            AND t.tipo IN ('subchat', 'repasse', 'consulta', 'revisao', 'aviso') \
            AND t.destino_conversa_id IS NULL \
            AND t.estado IN ('aberta', 'enfileirada', 'abrindo') \
            AND o.sessao IS NOT NULL AND o.sessao != '' \
          ORDER BY t.id ASC",
    )
    .bind(email)
    .fetch_all(pool_n)
    .await
    {
        for r in rows {
            let tid: i64 = r.try_get("id").unwrap_or(0);
            if tid <= 0 {
                continue;
            }
            let tipo_raw: String = r.try_get("tipo").unwrap_or_default();
            let tipo = tipo_raw.trim().to_ascii_lowercase();
            if !TIPOS_ESTRUTURAIS.contains(&tipo.as_str()) {
                continue;
            }
            let orig: String = r.try_get("orig_sessao").unwrap_or_default();
            if orig.is_empty() {
                continue;
            }
            let slug = r
                .try_get::<Option<String>, _>("dest_slug")
                .ok()
                .flatten()
                .map(|x| x.trim().trim_start_matches('@').to_ascii_lowercase())
                .filter(|x| !x.is_empty());
            let nome_bruto = r
                .try_get::<Option<String>, _>("dest_nome")
                .ok()
                .flatten()
                .map(|x| limpar_espacos(&x))
                .filter(|x| !x.is_empty());
            let nome = nome_bruto
                .or_else(|| slug.as_ref().map(|s| format!("@{s}")))
                .unwrap_or_else(|| "Colega".to_owned());
            let assunto_bruto: String = r.try_get("assunto").unwrap_or_default();
            let assunto_limpo = limpar_espacos(&assunto_bruto);
            let assunto = if assunto_limpo.is_empty() {
                nome.clone()
            } else {
                truncar_chars(&assunto_limpo, 140)
            };
            let criado_ms: i64 = r.try_get("criado_em").unwrap_or(0);
            let atualizado_ms: i64 = r.try_get("atualizado_em").unwrap_or(criado_ms);
            enfileiradas_de
                .entry(orig)
                .or_default()
                .push(TrocaNaFilaNucleo {
                    troca_id: tid.to_string(),
                    tipo,
                    slug,
                    nome,
                    assunto,
                    criado_em: ms_para_rfc3339(criado_ms),
                    atualizado_em: ms_para_rfc3339(atualizado_ms),
                });
        }
    }

    VinculosNucleo {
        mae_de,
        filhas_de,
        enfileiradas_de,
    }
}

fn mae_efetiva_da_sessao(s: &Value, vinculos: &VinculosNucleo) -> Option<String> {
    let sid = s["sessao"].as_str()?;
    let mae_sess = s
        .get("sessao_mae")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty() && *m != sid);
    if let Some((mae_nuc, veio_mae_id, _)) = vinculos.mae_de.get(sid)
        && mae_nuc != sid
    {
        if mae_sess.is_none() || (*veio_mae_id && mae_sess != Some(mae_nuc.as_str())) {
            return Some(mae_nuc.clone());
        }
    }
    mae_sess.map(str::to_owned)
}

fn filhas_efetivas<F: FonteSessoes + ?Sized>(
    fonte: &F,
    vinculos: &VinculosNucleo,
    mae: &str,
) -> Vec<String> {
    let mut out = fonte.filhas_de(mae);
    let extras = vinculos.filhas_de(mae);
    if !extras.is_empty() {
        out.extend(extras.iter().cloned());
        out.sort();
        out.dedup();
    }
    out
}

/// Se `sid` foi substituída em troca cross-motor (`estado == "fechada"` e `substituida_por`
/// preenchido), segue a cadeia até a sessão viva (até 4 saltos, guarda anti-ciclo), preservando
/// `sessao_mae`/`delegacao` caso a substituta ainda não os carregue.
fn resolver_sessao_viva<F: FonteSessoes + ?Sized>(
    fonte: &F,
    pessoa: &str,
    sid: &str,
    nos_cache: &mut HashMap<String, bool>,
) -> Option<(String, Value)> {
    let mut cur_id = sid.to_owned();
    let mut herd_mae: Option<String> = None;
    let mut herd_del: Option<Value> = None;
    let mut vistos = HashSet::new();
    for _ in 0..4 {
        if !vistos.insert(cur_id.clone()) {
            return None;
        }
        let mut s = fonte.sessao(&cur_id)?;
        if !sessao_visivel_para(fonte, pessoa, &s, nos_cache) {
            return None;
        }
        if herd_mae.is_none() {
            herd_mae = s
                .get("sessao_mae")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_owned);
        }
        if herd_del.is_none() {
            herd_del = s.get("delegacao").filter(|v| v.is_object()).cloned();
        }
        let sub = (s["estado"].as_str() == Some("fechada"))
            .then(|| {
                s.get("substituida_por")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|x| !x.is_empty() && *x != cur_id)
                    .map(str::to_owned)
            })
            .flatten();
        if let Some(prox) = sub
            && fonte
                .sessao(&prox)
                .is_some_and(|p| sessao_visivel_para(fonte, pessoa, &p, nos_cache))
        {
            cur_id = prox;
            continue;
        }
        if s.get("sessao_mae").and_then(Value::as_str).is_none()
            && let Some(m) = herd_mae
            && m != cur_id
        {
            s["sessao_mae"] = json!(m);
        }
        if s.get("delegacao").is_none_or(Value::is_null)
            && let Some(d) = herd_del
        {
            s["delegacao"] = d;
        }
        return Some((cur_id, s));
    }
    None
}

fn aplicar_vinculo_nucleo_na_sessao(
    s: &mut Value,
    vinculos: &VinculosNucleo,
    substituicoes: &HashMap<String, String>,
) {
    let Some(sid) = s["sessao"].as_str().map(str::to_owned) else {
        return;
    };
    if let Some(mae_ef) = mae_efetiva_da_sessao(s, vinculos) {
        let mae_final = substituicoes
            .get(&mae_ef)
            .cloned()
            .unwrap_or(mae_ef);
        if mae_final != sid {
            s["sessao_mae"] = json!(mae_final);
        }
    }
    if let Some((_, _, Some(meta))) = vinculos.mae_de.get(&sid) {
        let mut del = s
            .get("delegacao")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let tipo_atual = del.get("tipo").and_then(Value::as_str).map(str::to_owned);
        let sobrescreve_sub = tipo_atual.as_deref() == Some("subchat") && meta.tipo != "subchat";
        if tipo_atual.is_none() || sobrescreve_sub {
            del.insert("tipo".into(), json!(meta.tipo));
            if del.get("papel").and_then(Value::as_str).is_none() || sobrescreve_sub {
                del.insert("papel".into(), json!(papel_padrao_para_tipo(&meta.tipo)));
            }
        }
        if del.get("troca_id").and_then(Value::as_str).is_none()
            && let Some(ref tid) = meta.troca_id
        {
            del.insert("troca_id".into(), json!(tid));
        }
        if del
            .get("assunto")
            .and_then(Value::as_str)
            .is_none_or(|x| x.trim().is_empty())
            && let Some(ref ass) = meta.assunto
        {
            del.insert("assunto".into(), json!(ass));
        }
        if del
            .get("parecer")
            .and_then(Value::as_str)
            .is_none_or(|x| x.trim().is_empty())
            && let Some(ref par) = meta.parecer
        {
            del.insert("parecer".into(), json!(par));
        }
        s["delegacao"] = Value::Object(del);
    }
}

/// As sessões da árvore de `sessao_id` que `pessoa` vê (ela, os ancestrais e os descendentes),
/// ou `None` quando não há equipe a projetar: sessão que a pessoa não vê, ou sem mãe, filhas
/// nem trocas na fila.
/// Aplica isolamento estrito `S-22`/`S-23` (dono + `pode_usar_no`) em todos os nós da árvore.
fn coletar_arvore<F: FonteSessoes + ?Sized>(
    fonte: &F,
    vinculos: &VinculosNucleo,
    pessoa: &str,
    sessao_id: &str,
) -> Option<HashMap<String, Value>> {
    let raiz = fonte.sessao(sessao_id)?;
    let mut nos_cache: HashMap<String, bool> = HashMap::new();
    if !sessao_visivel_para(fonte, pessoa, &raiz, &mut nos_cache) {
        return None;
    }
    let mae_raiz = mae_efetiva_da_sessao(&raiz, vinculos);
    let filhas_diretas = filhas_efetivas(fonte, vinculos, sessao_id);
    let tem_enfileiradas = !vinculos.enfileiradas_de(sessao_id).is_empty();
    if mae_raiz.is_none() && filhas_diretas.is_empty() && !tem_enfileiradas {
        return None;
    }

    let mut coletadas: HashMap<String, Value> = HashMap::new();
    let mut substituicoes: HashMap<String, String> = HashMap::new();
    coletadas.insert(sessao_id.to_owned(), raiz);

    // Ancestrais (até MAX_ANCESTRAIS) por leitura pontual (seguindo `substituida_por`).
    let mut cur_mae = mae_raiz;
    for _ in 0..MAX_ANCESTRAIS {
        let Some(mid) = cur_mae.take() else {
            break;
        };
        if coletadas.contains_key(&mid) {
            break;
        }
        let Some((id_vivo, m)) = resolver_sessao_viva(fonte, pessoa, &mid, &mut nos_cache) else {
            break;
        };
        if id_vivo != mid {
            substituicoes.insert(mid, id_vivo.clone());
        }
        if coletadas.contains_key(&id_vivo) {
            break;
        }
        cur_mae = mae_efetiva_da_sessao(&m, vinculos);
        coletadas.insert(id_vivo, m);
    }

    // Descendentes (BFS até MAX_PROFUNDIDADE) pelo índice `servico_sessoes_filhas` + `nucleo.db`.
    let mut fila: VecDeque<(String, u8)> = VecDeque::new();
    for fid in filhas_diretas {
        fila.push_back((fid, 1));
    }
    let mut visitados_desc: HashSet<String> = HashSet::new();
    visitados_desc.insert(sessao_id.to_owned());
    while let Some((fid, prof)) = fila.pop_front() {
        if prof > MAX_PROFUNDIDADE || !visitados_desc.insert(fid.clone()) {
            continue;
        }
        let Some((id_vivo, mut f)) = resolver_sessao_viva(fonte, pessoa, &fid, &mut nos_cache)
        else {
            continue;
        };
        if id_vivo != fid {
            substituicoes.insert(fid.clone(), id_vivo.clone());
            if !visitados_desc.insert(id_vivo.clone()) {
                continue;
            }
        }
        aplicar_vinculo_nucleo_na_sessao(&mut f, vinculos, &substituicoes);
        let estrutural = eh_tipo_estrutural(delegacao_tipo(&f));
        coletadas.insert(id_vivo.clone(), f);
        if estrutural && prof < MAX_PROFUNDIDADE {
            for neta in filhas_efetivas(fonte, vinculos, &id_vivo) {
                fila.push_back((neta, prof + 1));
            }
            if id_vivo != fid {
                for neta in filhas_efetivas(fonte, vinculos, &fid) {
                    fila.push_back((neta, prof + 1));
                }
            }
        }
    }

    for s in coletadas.values_mut() {
        aplicar_vinculo_nucleo_na_sessao(s, vinculos, &substituicoes);
    }
    Some(coletadas)
}

/// A equipe de `sessao_id` a partir das sessões coletadas da árvore dela (já enriquecidas),
/// somando eventuais trocas na fila (`destino_conversa_id IS NULL`) como `enfileirado`.
fn montar_equipe(
    sessao_id: &str,
    coletadas: HashMap<String, Value>,
    pendentes: &HashMap<String, usize>,
    vinculos: &VinculosNucleo,
) -> EquipeSessao {
    let lista: Vec<Value> = coletadas.values().cloned().collect();
    let mut por_id: HashMap<&str, &Value> = HashMap::with_capacity(lista.len());
    for s in &lista {
        if let Some(id) = s["sessao"].as_str() {
            por_id.insert(id, s);
        }
    }
    let Some(&sess_raiz) = por_id.get(sessao_id) else {
        return EquipeSessao::vazia();
    };
    let mut filhas_por_mae: HashMap<&str, Vec<&Value>> = HashMap::new();
    for s in &lista {
        let Some(id) = s["sessao"].as_str() else {
            continue;
        };
        let Some(mae) = s.get("sessao_mae").and_then(Value::as_str) else {
            continue;
        };
        if mae == id || !por_id.contains_key(mae) {
            continue;
        }
        filhas_por_mae.entry(mae).or_default().push(s);
    }

    let mae = resolver_mae(sess_raiz, &por_id);
    let mut delegados_brutos = coletar_descendentes(sessao_id, &por_id, &filhas_por_mae, pendentes);

    // Acrescenta trocas ainda na fila (sem conversa de destino) da raiz e de seus descendentes
    // estruturais dentro de MAX_PROFUNDIDADE.
    let mut origens_fila: Vec<(String, u8)> = vec![(sessao_id.to_owned(), 0)];
    for (d, _) in &delegados_brutos {
        if d.nivel < MAX_PROFUNDIDADE
            && eh_tipo_estrutural(&d.tipo)
            && let Some(ref dsid) = d.sessao
        {
            origens_fila.push((dsid.clone(), d.nivel));
        }
    }
    let mut trocas_vistas: HashSet<String> = delegados_brutos
        .iter()
        .filter_map(|(d, _)| d.troca_id.clone())
        .collect();
    for (orig_sid, prof) in origens_fila {
        let prox_nivel = prof + 1;
        if prox_nivel > MAX_PROFUNDIDADE {
            continue;
        }
        let mae_tit = por_id
            .get(orig_sid.as_str())
            .map(|m| titulo_sessao(m))
            .filter(|t| !t.is_empty())
            .map(|t| truncar_chars(&t, 120));
        for tf in vinculos.enfileiradas_de(&orig_sid) {
            if !trocas_vistas.insert(tf.troca_id.clone()) {
                continue;
            }
            let assunto_norm = normalizar_assunto(&tf.assunto);
            let ass_opt = (!assunto_norm.is_empty()).then_some(assunto_norm);
            delegados_brutos.push((
                DelegadoSessao {
                    troca_id: Some(tf.troca_id.clone()),
                    tipo: tf.tipo.clone(),
                    papel: papel_padrao_para_tipo(&tf.tipo).to_owned(),
                    sessao: None,
                    slug: tf.slug.clone(),
                    nome: tf.nome.clone(),
                    estado: "enfileirado".to_owned(),
                    superada: false,
                    parecer: String::new(),
                    assunto: tf.assunto.clone(),
                    modelo: String::new(),
                    agente: String::new(),
                    nivel: prox_nivel,
                    criado_em: tf.criado_em.clone(),
                    fim_em: None,
                    atualizado_em: tf.atualizado_em.clone(),
                    plano_passo: None,
                    plano_total: None,
                    plano_titulo: None,
                    agora_faz: Some("Na fila para abrir".to_owned()),
                    cobrancas: None,
                    mae_titulo: mae_tit.clone(),
                    modo_classe: None,
                    modo_herdado: None,
                    esperando_resposta: Vec::new(),
                },
                ass_opt,
            ));
        }
    }

    if mae.is_none() && delegados_brutos.is_empty() {
        return EquipeSessao::vazia();
    }
    let (delegados, resumo) = consolidar_delegados(delegados_brutos);
    EquipeSessao {
        mae,
        delegados,
        resumo,
        esperando_resposta: Vec::new(),
    }
}

fn carregar_vinculos_para_sessao_sync(
    srv: &Srv,
    pessoa: &str,
    sessao_id: &str,
    tem_vinculo_local: bool,
) -> VinculosNucleo {
    let Some((pool_n, email)) = info_nucleo_da_pessoa(srv, pessoa) else {
        return VinculosNucleo::default();
    };
    let sid = sessao_id.to_owned();
    srv.banco
        .executar_async(move || async move {
            if !tem_vinculo_local && !sessao_tem_vinculo_nucleo(&pool_n, &email, &sid).await {
                return Ok(VinculosNucleo::default());
            }
            Ok(carregar_vinculos_nucleo(&pool_n, &email).await)
        })
        .unwrap_or_default()
}

fn projetar_sessao_do_banco_com_vinculos(
    srv: &Srv,
    pessoa: &str,
    sessao_id: &str,
    vinculos: &VinculosNucleo,
) -> EquipeSessao {
    let Some(mut coletadas) = coletar_arvore(srv, vinculos, pessoa, sessao_id) else {
        return EquipeSessao::vazia();
    };
    let mut pendentes: HashMap<String, usize> = HashMap::new();
    for sid in coletadas.keys() {
        let n = srv.banco.pendentes_da_sessao(sid).unwrap_or(0);
        if n > 0 {
            pendentes.insert(sid.clone(), n);
        }
    }
    enriquecer_sessoes_com_progresso(srv, pessoa, &mut coletadas);
    let mut eq = montar_equipe(sessao_id, coletadas, &pendentes, vinculos);
    anotar_esperas(srv, sessao_id, &mut eq);
    eq
}

/// Projeta `EquipeSessao` de uma única sessão em O(árvore) usando o índice `servico_sessoes_filhas`,
/// os vínculos de `nucleo.db` (`conversas.mae_id` e `trocas`) e leituras pontuais em
/// `SESSOES`/`PERMISSOES` (sem varrer tabelas inteiras).
/// Aplica isolamento estrito `S-22`/`S-23` (dono + `pode_usar_no`) em todos os nós da árvore.
///
/// Para muitas sessões de uma vez (a lista), [`projetar_sessoes_em_lote`] dá o mesmo resultado
/// sem uma ida ao banco por sessão.
pub fn projetar_sessao_do_banco(srv: &Srv, pessoa: &str, sessao_id: &str) -> EquipeSessao {
    let Some(raiz) = srv.sessao(sessao_id) else {
        return EquipeSessao::vazia();
    };
    let tem_local = raiz.get("sessao_mae").and_then(Value::as_str).is_some()
        || srv.banco.tem_filhas(sessao_id).unwrap_or(false);
    let vinculos = carregar_vinculos_para_sessao_sync(srv, pessoa, sessao_id, tem_local);
    projetar_sessao_do_banco_com_vinculos(srv, pessoa, sessao_id, &vinculos)
}

/// A equipe de várias sessões de uma vez, para a lista (`GET /api/v1/sessoes`): a projeção de
/// [`projetar_sessao_do_banco`] sem atravessar a ponte síncrona do banco. As sessões, as filhas
/// e o acesso ao nó vêm de `fonte` (o retrato em lote); os vínculos de `nucleo.db`, as
/// permissões pendentes e o progresso de todas as árvores saem em lote, direto no `SqlitePool`.
/// Sessão sem equipe fica fora do mapa.
pub(crate) async fn projetar_sessoes_em_lote<F: FonteSessoes + Sync + ?Sized>(
    srv: &Srv,
    fonte: &F,
    pessoa: &str,
    sessoes: &[String],
) -> HashMap<String, EquipeSessao> {
    let nucleo_info = info_nucleo_da_pessoa(srv, pessoa);
    let vinculos = match &nucleo_info {
        Some((pool_n, email)) => carregar_vinculos_nucleo(pool_n, email).await,
        None => VinculosNucleo::default(),
    };

    let mut arvores: Vec<(String, HashMap<String, Value>)> = Vec::new();
    let mut pares_no: Vec<(String, String)> = Vec::new();
    let mut vistos: HashSet<String> = HashSet::new();
    for sid in sessoes {
        let Some(coletadas) = coletar_arvore(fonte, &vinculos, pessoa, sid) else {
            continue;
        };
        for (id, s) in &coletadas {
            if vistos.insert(id.clone()) {
                pares_no.push((id.clone(), s["no"].as_str().unwrap_or_default().to_owned()));
            }
        }
        arvores.push((sid.clone(), coletadas));
    }
    let mut saida: HashMap<String, EquipeSessao> = HashMap::with_capacity(arvores.len());
    if arvores.is_empty() {
        return saida;
    }

    let membros: Vec<String> = pares_no.iter().map(|(id, _)| id.clone()).collect();
    let pendentes =
        crate::sessoes_lote::pendentes_das_sessoes(srv.banco.pool_nucleo(), &membros).await;
    let extras =
        carregar_progresso(srv.banco.pool_eventos().clone(), nucleo_info, pares_no).await;
    for (sid, mut coletadas) in arvores {
        aplicar_progresso(&mut coletadas, &extras);
        let mut eq = montar_equipe(&sid, coletadas, &pendentes, &vinculos);
        // As esperas ficam por árvore, com o teto por consulta de `esperas_por_sessao`.
        let ids = ids_das_esperas(&sid, &eq);
        match nucleo_equipe::empresa::esperas::esperas_por_sessao(srv.banco.pool_nucleo(), &ids)
            .await
        {
            Ok(esperas) => aplicar_esperas(&sid, &mut eq, esperas),
            Err(e) => {
                crate::util::registrar(&format!("equipe: esperas ilegíveis ({})", e.mensagem));
            }
        }
        saida.insert(sid, eq);
    }
    saida
}

/// As sessões cujas esperas entram na equipe de `sessao_id`: cada delegado e a própria raiz.
fn ids_das_esperas(sessao_id: &str, eq: &EquipeSessao) -> Vec<String> {
    let mut ids: Vec<String> = eq
        .delegados
        .iter()
        .filter_map(|d| d.sessao.clone())
        .collect();
    ids.push(sessao_id.to_owned());
    ids
}

fn aplicar_esperas(
    sessao_id: &str,
    eq: &mut EquipeSessao,
    mut esperas: HashMap<String, Vec<EsperaResposta>>,
) {
    for d in &mut eq.delegados {
        if let Some(l) = d.sessao.as_deref().and_then(|s| esperas.get(s)) {
            d.esperando_resposta = l.clone();
        }
    }
    eq.esperando_resposta = esperas.remove(sessao_id).unwrap_or_default();
}

///  P4: quem espera resposta de quem, na raiz e em cada delegado (uma consulta só).
fn anotar_esperas(srv: &Srv, sessao_id: &str, eq: &mut EquipeSessao) {
    let ids = ids_das_esperas(sessao_id, eq);
    let esperas = match srv.banco.esperas_das_sessoes(&ids) {
        Ok(m) => m,
        Err(e) => {
            crate::util::registrar(&format!("equipe: esperas ilegíveis ({e})"));
            return;
        }
    };
    aplicar_esperas(sessao_id, eq, esperas);
}

/// P1: enriquece o retrato em memória das sessões coletadas com o último evento `plano`,
/// o último evento `ferramenta` (em `eventos_consumo`, só do nó da sessão) e o estado real da
/// conversa + contador de cobranças sem avanço em `nucleo.db`.
fn enriquecer_sessoes_com_progresso(
    srv: &Srv,
    pessoa: &str,
    coletadas: &mut HashMap<String, Value>,
) {
    if coletadas.is_empty() {
        return;
    }
    let pares_no: Vec<(String, String)> = coletadas
        .iter()
        .map(|(sid, s)| (sid.clone(), s["no"].as_str().unwrap_or_default().to_owned()))
        .collect();
    let pool_ev = srv.banco.pool_eventos().clone();
    let nucleo_info = info_nucleo_da_pessoa(srv, pessoa);
    let extras: ExtrasPorSessao = srv
        .banco
        .executar_async(move || async move {
            Ok(carregar_progresso(pool_ev, nucleo_info, pares_no).await)
        })
        .unwrap_or_default();
    aplicar_progresso(coletadas, &extras);
}

/// O que [`carregar_progresso`] acha de cada sessão: plano, última ferramenta,
/// dados do Orquestrador (`orq`), cobranças, especialista (`funcionario`) e título.
#[derive(Default)]
struct ExtrasSessao {
    plano: Option<Value>,
    ultima_ferramenta: Option<Value>,
    orq: Option<Value>,
    cobrancas: Option<u32>,
    funcionario: Option<Value>,
    titulo: Option<String>,
}

type ExtrasPorSessao = HashMap<String, ExtrasSessao>;

/// O banco do domínio e o e-mail de `pessoa` nele, para o estado da conversa e as cobranças.
fn info_nucleo_da_pessoa(srv: &Srv, pessoa: &str) -> Option<(sqlx::SqlitePool, String)> {
    srv.nucleo().and_then(|n| {
        n.areas_srv
            .resolver_identidade_sync(pessoa)
            .ok()
            .map(|ident| (n.pool_nucleo().clone(), ident.email))
    })
}

/// As leituras de [`enriquecer_sessoes_com_progresso`] para os pares `(sessão, nó)` dados, direto
/// nos `SqlitePool` (quem está fora de tarefa assíncrona passa por `Banco::executar_async`).
async fn carregar_progresso(
    pool_ev: sqlx::SqlitePool,
    nucleo_info: Option<(sqlx::SqlitePool, String)>,
    pares_no: Vec<(String, String)>,
) -> ExtrasPorSessao {
    let mut out: ExtrasPorSessao = HashMap::with_capacity(pares_no.len());
    for (sid, no_sess) in &pares_no {
        let mut plano_opt: Option<Value> = None;
        let mut fer_opt: Option<Value> = None;

        if let Ok(Some(raw)) = sqlx::query_scalar::<_, String>(
            "SELECT envelope_json FROM eventos_consumo \
             WHERE sessao_id = ?1 AND nome = 'plano' AND evento_id IS NOT NULL \
             ORDER BY evento_id DESC LIMIT 1",
        )
        .bind(sid)
        .fetch_optional(&pool_ev)
        .await
            && let Ok(env) = serde_json::from_str::<Value>(&raw)
            && (no_sess.is_empty() || env["no"].as_str() == Some(no_sess.as_str()))
        {
            plano_opt = Some(env["dados"].clone());
        }

        if let Ok(Some(raw)) = sqlx::query_scalar::<_, String>(
            "SELECT envelope_json FROM eventos_consumo \
             WHERE sessao_id = ?1 AND nome = 'ferramenta' AND evento_id IS NOT NULL \
             ORDER BY evento_id DESC LIMIT 1",
        )
        .bind(sid)
        .fetch_optional(&pool_ev)
        .await
            && let Ok(env) = serde_json::from_str::<Value>(&raw)
            && (no_sess.is_empty() || env["no"].as_str() == Some(no_sess.as_str()))
        {
            fer_opt = Some(env["dados"].clone());
        }

        if plano_opt.is_some() || fer_opt.is_some() {
            out.insert(
                sid.clone(),
                ExtrasSessao {
                    plano: plano_opt,
                    ultima_ferramenta: fer_opt,
                    ..ExtrasSessao::default()
                },
            );
        }
    }

    if let Some((pool_n, email)) = nucleo_info {
        let sids: Vec<&str> = pares_no.iter().map(|(s, _)| s.as_str()).collect();
        let slugs = crate::nucleo::situacao::carregar_slugs_funcionarios(&pool_n).await;
        if let Ok(rows) = sqlx::query(
            "SELECT c.id, c.sessao, c.titulo, c.area, c.situacao, c.estado, c.resumo, c.espera, c.pede_subir, \
                    f.slug AS f_slug, f.nome AS f_nome, \
                    EXISTS (SELECT 1 FROM duvidas d WHERE d.email = c.email AND d.conversa_id = c.id AND d.estado = 'aberta') AS tem_duvida_aberta, \
                    EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado = 'pronta') AS tem_entrega_pronta, \
                    EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('aprovada', 'subindo')) AS tem_entrega_em_andamento, \
                    (EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('no_ar', 'retirada')) \
                     AND NOT EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = c.id AND e.estado IN ('pronta', 'aprovada', 'subindo', 'falhou')) \
                     AND COALESCE((SELECT MAX(COALESCE(e.fim_em, e.atualizado_em)) FROM entregas e WHERE e.conversa_id = c.id), 0) > COALESCE(c.situacao_em, 0) \
                     AND COALESCE(c.parou_em, 0) <= COALESCE((SELECT MAX(COALESCE(e.fim_em, e.atualizado_em)) FROM entregas e WHERE e.conversa_id = c.id), 0)) AS entrega_encerrada_pos_situacao, \
                    (c.pessoa_em IS NOT NULL AND c.situacao_em IS NOT NULL AND c.pessoa_em > c.situacao_em + 2000) AS pessoa_respondeu_pos_situacao \
             FROM conversas c \
             LEFT JOIN funcionarios f ON f.id = c.funcionario_id \
             WHERE c.email = ?1 AND c.sessao IN (SELECT value FROM json_each(?2))",
        )
        .bind(&email)
        .bind(json!(sids).to_string())
        .fetch_all(&pool_n)
        .await
        {
            for r in rows {
                let cid: i64 = r.try_get("id").unwrap_or(0);
                let sid: String = r
                    .try_get::<Option<String>, _>("sessao")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                if sid.is_empty() {
                    continue;
                }
                let titulo_c: String = r
                    .try_get::<Option<String>, _>("titulo")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let area_c: String = r
                    .try_get::<Option<String>, _>("area")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let f_slug: String = r
                    .try_get::<Option<String>, _>("f_slug")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let f_nome: String = r
                    .try_get::<Option<String>, _>("f_nome")
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let mut situacao: String = r.try_get("situacao").unwrap_or_default();
                let estado_c: String = r.try_get("estado").unwrap_or_default();
                let resumo: String = r.try_get("resumo").unwrap_or_default();
                let mut espera: String = r.try_get("espera").unwrap_or_default();
                let pede_subir: String = r.try_get("pede_subir").unwrap_or_default();
                let tem_duv = r.try_get::<i64, _>("tem_duvida_aberta").unwrap_or(0) > 0;
                let tem_ent = r.try_get::<i64, _>("tem_entrega_pronta").unwrap_or(0) > 0;
                let ctx_ok = crate::nucleo::situacao::ContextoEsperaOk {
                    tem_entrega_em_andamento: r
                        .try_get::<i64, _>("tem_entrega_em_andamento")
                        .unwrap_or(0)
                        > 0,
                    entrega_encerrada_pos_situacao: r
                        .try_get::<i64, _>("entrega_encerrada_pos_situacao")
                        .unwrap_or(0)
                        > 0,
                    pessoa_respondeu_pos_situacao: r
                        .try_get::<i64, _>("pessoa_respondeu_pos_situacao")
                        .unwrap_or(0)
                        > 0,
                };
                let (esperando_ok, motivo_espera, sit_virtual) =
                    crate::nucleo::situacao::classificar_esperando_ok_com_estado(
                        &estado_c,
                        &situacao,
                        &espera,
                        &pede_subir,
                        tem_duv,
                        tem_ent,
                        ctx_ok,
                        &slugs,
                    );
                if let Some(sv) = sit_virtual {
                    situacao = sv.to_owned();
                    espera.clear();
                }

                // A contagem vigente: só o retorno entregue à principal, a mensagem da
                // pessoa e o avanço do plano zeram (turno novo não).
                let plano_agora = ponto_do_plano(out.get(&sid).and_then(|e| e.plano.as_ref()));
                let cob_opt: Option<u32> =
                    match cobrancas_vigentes(&pool_n, &email, cid).await.ok().flatten() {
                        Some(est) if plano_avancou_desde_cobranca(&est, &plano_agora) => {
                            if situacao == "travada" {
                                situacao = "trabalhando".to_owned();
                            }
                            None
                        }
                        Some(est) => {
                            if est.travada || est.cobrancas >= LIMITE_COBRANCAS_TRAVADA {
                                situacao = "travada".to_owned();
                            }
                            (est.cobrancas > 0).then_some(est.cobrancas)
                        }
                        None => None,
                    };

                let mut orq_val = json!({
                    "conversa_id": cid,
                    "situacao": situacao,
                    "resumo": resumo,
                    "espera": espera,
                    "esperando_ok": esperando_ok,
                    "motivo_espera": motivo_espera,
                });
                let area_limpa = area_c.trim();
                if !area_limpa.is_empty() {
                    orq_val["area"] = json!(area_limpa);
                }
                let slug_limpo = f_slug.trim();
                let nome_limpo = f_nome.trim();
                if !slug_limpo.is_empty() {
                    orq_val["funcionario_slug"] = json!(slug_limpo);
                }
                if !nome_limpo.is_empty() {
                    orq_val["funcionario_nome"] = json!(nome_limpo);
                }
                let func_opt = (!slug_limpo.is_empty() || !nome_limpo.is_empty()).then(|| {
                    json!({
                        "slug": slug_limpo,
                        "nome": nome_limpo,
                    })
                });
                let titulo_limpo = titulo_c.trim();
                let titulo_opt = (!titulo_limpo.is_empty()).then(|| titulo_limpo.to_owned());

                let ent = out.entry(sid).or_default();
                ent.orq = Some(orq_val);
                ent.cobrancas = cob_opt;
                ent.funcionario = func_opt;
                ent.titulo = titulo_opt;
            }
        }
    }

    out
}

/// Grava em cada sessão coletada o que [`carregar_progresso`] achou dela, sem pisar no que a
/// sessão já traz.
fn aplicar_progresso(coletadas: &mut HashMap<String, Value>, extras: &ExtrasPorSessao) {
    for (sid, s) in coletadas.iter_mut() {
        let Some(ex) = extras.get(sid) else {
            continue;
        };
        if let Some(p) = &ex.plano
            && s.get("plano").is_none_or(Value::is_null)
        {
            s["plano"] = p.clone();
        }
        if let Some(f) = &ex.ultima_ferramenta
            && s.get("ultima_ferramenta").is_none_or(Value::is_null)
        {
            s["ultima_ferramenta"] = f.clone();
        }
        if let Some(o) = &ex.orq
            && s.get("orq").is_none_or(Value::is_null)
        {
            s["orq"] = o.clone();
        }
        if let Some(c) = ex.cobrancas
            && s.get("cobrancas").is_none_or(Value::is_null)
        {
            s["cobrancas"] = json!(c);
        }
        if let Some(func) = &ex.funcionario
            && s.get("funcionario").is_none_or(Value::is_null)
        {
            s["funcionario"] = func.clone();
        }
        if let Some(t) = &ex.titulo
            && s.get("titulo")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            s["titulo"] = json!(t);
        }
    }
}

/// O ponto do plano (`plano_passo`, `plano_titulo`) nos dados de um evento `plano`, pela mesma
/// leitura da projeção da equipe. Sem evento: nenhum ponto.
fn ponto_do_plano(dados_plano: Option<&Value>) -> PlanoCobranca {
    let Some(p) = dados_plano else {
        return PlanoCobranca::default();
    };
    let (passo, _, titulo) = extrair_plano_da_sessao(&json!({ "plano": p }));
    PlanoCobranca { passo, titulo }
}

/// O ponto do plano de uma sessão agora: o último evento `plano` gravado dela, só do nó dela
/// (a mesma leitura de [`enriquecer_sessoes_com_progresso`]). É a referência das cobranças da
/// principal (achado 7): a contagem zera quando ele muda.
pub(crate) async fn ponto_do_plano_da_sessao(srv: &Srv, sessao: &str) -> PlanoCobranca {
    let no_sess = srv
        .banco
        .ler::<Value>(SESSOES, sessao)
        .ok()
        .flatten()
        .and_then(|s| s["no"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let raw = sqlx::query_scalar::<_, String>(
        "SELECT envelope_json FROM eventos_consumo \
         WHERE sessao_id = ?1 AND nome = 'plano' AND evento_id IS NOT NULL \
         ORDER BY evento_id DESC LIMIT 1",
    )
    .bind(sessao)
    .fetch_optional(srv.banco.pool_eventos())
    .await
    .ok()
    .flatten();
    let dados = raw
        .and_then(|r| serde_json::from_str::<Value>(&r).ok())
        .filter(|env| no_sess.is_empty() || env["no"].as_str() == Some(no_sess.as_str()))
        .map(|env| env["dados"].clone());
    ponto_do_plano(dados.as_ref())
}

/// A conversa do Orquestrador ligada à sessão, do dono dela e só do nó do lote:
/// `(e-mail, id, sessão, dono)`.
async fn conversa_da_sessao_do_no(
    srv: &Srv,
    no: &str,
    sessao: &str,
) -> Option<(String, i64, Value, String)> {
    let n = srv.nucleo()?;
    let sess = srv.banco.ler::<Value>(SESSOES, sessao).ok().flatten()?;
    if sess["no"].as_str() != Some(no) {
        return None;
    }
    let dono = sess["dono_sessao"].as_str()?.to_owned();
    let ident = n.areas_srv.resolver_identidade_sync(&dono).ok()?;
    let id: i64 =
        sqlx::query_scalar("SELECT id FROM conversas WHERE email = ?1 AND sessao = ?2 LIMIT 1")
            .bind(&ident.email)
            .bind(sessao)
            .fetch_optional(n.pool_nucleo())
            .await
            .ok()
            .flatten()?;
    Some((ident.email, id, sess, dono))
}

/// P1 (achado 7): início de turno de uma conversa cobrada pela principal. Só a mensagem
/// da PESSOA zera a contagem de cobranças (`turno.inicio` de `origem: pessoa`, que inclui as
/// palavras dela repassadas pela principal). Turno aberto por colega, rotina ou app não zera:
/// a filha que responde "ainda trabalhando" a cada cobrança soma até travar.
pub(crate) async fn ao_avanco_turno_filha(srv: &Arc<Srv>, no: &str, ev: &Value) {
    if ev["dados"]["origem"].as_str() != Some("pessoa") {
        return;
    }
    let Some(sessao) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Some((_, id, _, dono)) = conversa_da_sessao_do_no(srv, no, sessao).await else {
        return;
    };
    let pool = n.pool_nucleo();
    let havia =
        sqlx::query_scalar::<_, i64>("SELECT 1 FROM empresa_config WHERE chave = ?1 LIMIT 1")
            .bind(chave_cobrancas_conversa(id))
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
            .is_some();
    if havia && limpar_cobrancas_conversa(pool, id).await.is_ok() {
        notificar_atualizacao(srv, &dono, sessao);
    }
}

/// P1: após `turno.fim` com `motivo = "fim"` em uma conversa filha sem pendências (sem dúvidas,
/// entregas pendentes, subfilhas abertas, permissões nem fila), auto-conclui a filha, entrega
/// imediatamente seu retorno à principal sem aguardar irmãs em `esperando` e notifica a equipe.
///
/// A volta pra principal também sai quando a conversa já chegou aqui `concluida` (
/// achado 8): o `ao_turno_fim` roda antes e conclui pelo caminho do pedido da pessoa (ela
/// escreveu direto na filha), e o próprio agente pode ter declarado a conclusão. Sem isto a
/// troca da principal ficava `entregue` e ela seguia esperando.
///
/// O fim de turno NÃO zera a contagem de cobranças da principal (achado 7): só o retorno
/// entregue, o avanço do plano (conferido aqui, para o estado gravado acompanhar o que a
/// equipe mostra) e a mensagem da pessoa.
pub(crate) async fn pos_turno_fim_filha(srv: &Arc<Srv>, no: &str, ev: &Value) {
    let Some(sessao) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    if ev["dados"]["motivo"].as_str() != Some("fim") {
        return;
    }
    let Some(n) = srv.nucleo() else {
        return;
    };
    let Some((email, conv_id, sess, dono)) = conversa_da_sessao_do_no(srv, no, sessao).await else {
        return;
    };
    let pool = n.pool_nucleo();

    // O plano andou desde a última cobrança: a contagem gravada zera e `travada` volta a trabalhar.
    let t_agora = crate::nucleo::estado::agora_ms();
    if let Ok(Some(est)) = cobrancas_vigentes(pool, &email, conv_id).await
        && plano_avancou_desde_cobranca(&est, &ponto_do_plano_da_sessao(srv, sessao).await)
        && limpar_cobrancas_conversa(pool, conv_id).await.is_ok()
    {
        let destravou = sqlx::query(
            "UPDATE conversas SET situacao = 'trabalhando', situacao_em = ?1, \
             situacao_de = 'app', espera = '', atualizado_em = ?1 \
             WHERE id = ?2 AND situacao = 'travada'",
        )
        .bind(t_agora)
        .bind(conv_id)
        .execute(pool)
        .await
        .is_ok_and(|r| r.rows_affected() > 0);
        if destravou {
            n.situacao.emitir_da_conversa(conv_id).await;
        }
        notificar_atualizacao(srv, &dono, sessao);
    }

    if itens_na_fila(&sess) > 0 || srv.banco.pendentes_da_sessao(sessao).unwrap_or(0) > 0 {
        return;
    }

    let Ok(Some(conv)) = n.regras.uma_conversa(&email, conv_id).await else {
        return;
    };
    let conv_c = ConversaConclusao {
        id: conv.id,
        email: conv.email.clone(),
        agente: conv.agente.clone(),
        titulo: conv.titulo.clone(),
        area: conv.area.clone(),
        resumo: conv.resumo.clone(),
        situacao: conv.situacao.clone(),
        situacao_em: conv.situacao_em,
        situacao_de: conv.situacao_de.clone(),
        estado: conv.estado.clone(),
        orquestrada: conv.orquestrada,
        inicio: conv.inicio.clone(),
        espera: conv.espera.clone(),
        pessoa_em: conv.pessoa_em,
        parou_em: conv.parou_em,
        visto_em: conv.visto_em,
        pede_subir: conv.pede_subir.clone(),
        limite: conv.limite.clone(),
        rodando: conv.rodando,
        funcionario_id: conv.funcionario_id,
        mae_id: conv.mae_id,
        resumo_em: conv.resumo_em,
        sem_resumo_em: conv.sem_resumo_em,
    };

    let texto = crate::nucleo::despachante::ultima_resposta_no(srv, sessao, no)
        .await
        .unwrap_or_default();
    let t = crate::nucleo::estado::agora_ms();

    // Frente B (P0): filha com pendência de ok humano (aprovação explícita, `pede_subir`, entrega
    // `pronta` ou dúvida aberta) vira `esperando` (`situacao_de = 'app'`) e notifica a equipe,
    // nunca fica presa em `trabalhando` nem auto-conclui.
    if conv_c.mae_id.is_some() {
        match rebaixar_pendencia_no_turno_fim(pool, n.pool_eventos(), &conv_c, &texto, t).await {
            Ok(true) => {
                n.situacao.emitir_da_conversa(conv_id).await;
                notificar_atualizacao(srv, &dono, sessao);
                return;
            }
            Ok(false) => {
                if conv_c.situacao == "esperando" {
                    notificar_atualizacao(srv, &dono, sessao);
                    return;
                }
            }
            Err(e) => {
                util::registrar(&format!(
                    "rebaixamento de pendência da filha #{conv_id} falhou: {}",
                    e.mensagem
                ));
            }
        }
    }

    let concluiu_agora = match auto_concluir_filha_sem_pendencias(pool, &conv_c, &texto, t).await {
        Ok(c) => c,
        Err(e) => {
            util::registrar(&format!(
                "auto-conclusão de filha #{conv_id} falhou: {}",
                e.mensagem
            ));
            false
        }
    };
    if concluiu_agora {
        n.situacao.emitir_da_conversa(conv_id).await;
    }
    // Achado 8: filha (com mãe) que já chegou `concluida` neste fim de turno também devolve.
    let ja_concluida = conv.mae_id.is_some()
        && conv.estado == "ativa"
        && conv.situacao == "concluida"
        && conv.limite.is_empty();
    if !(concluiu_agora || ja_concluida) {
        return;
    }
    match crate::nucleo::despachante::entregar_retorno_apos_auto_conclusao(
        srv, &email, conv_id, &texto, t,
    )
    .await
    {
        Ok(entregues) if ja_concluida && !concluiu_agora && entregues.is_empty() => {}
        Ok(_) => notificar_atualizacao(srv, &dono, sessao),
        Err(e) => util::registrar(&format!(
            "retorno da filha #{conv_id} à principal não saiu agora (o dreno tenta de novo): {}",
            e.mensagem
        )),
    }
}

/// Notifica o dono da sessão (e ancestrais até profundidade 3) quando a árvore de equipe muda.
/// Fast-path O(log N): sessões isoladas sem mãe nem filhas (nem em `nucleo.db`) não varrem
/// `SESSOES` nem emitem aviso.
/// Sempre projeta com checagem `S-22`/`S-23` (`pode_usar_no`) igual ao GET.
pub fn notificar_atualizacao(srv: &Srv, pessoa: &str, sessao_alterada: &str) {
    let Ok(Some(raiz)) = srv.banco.ler::<Value>(SESSOES, sessao_alterada) else {
        return;
    };
    if raiz["dono_sessao"].as_str() != Some(pessoa) {
        return;
    }
    let tem_local = raiz.get("sessao_mae").and_then(Value::as_str).is_some()
        || srv.banco.tem_filhas(sessao_alterada).unwrap_or(false);
    let vinculos = carregar_vinculos_para_sessao_sync(srv, pessoa, sessao_alterada, tem_local);
    let tem_mae = mae_efetiva_da_sessao(&raiz, &vinculos).is_some();
    let tem_filhas = srv.banco.tem_filhas(sessao_alterada).unwrap_or(false)
        || !vinculos.filhas_de(sessao_alterada).is_empty()
        || !vinculos.enfileiradas_de(sessao_alterada).is_empty();
    if !tem_mae && !tem_filhas {
        return;
    }

    // Serializa leitura+envio de `equipe.atualizada` entre nós sem segurar `srv.gravacao` (B1).
    let _ord = crate::travar(&srv.notificacao_equipe);

    let mut alvos = Vec::new();
    let mut vistos = HashSet::new();
    let mut nos_cache = HashMap::new();
    let mut cur = Some((sessao_alterada.to_owned(), raiz));
    for _ in 0..=MAX_PROFUNDIDADE {
        let Some((id, s)) = cur.take() else {
            break;
        };
        if !vistos.insert(id.clone()) {
            break;
        }
        let prox_mae = mae_efetiva_da_sessao(&s, &vinculos);
        alvos.push(id);
        cur = prox_mae.and_then(|mid| resolver_sessao_viva(srv, pessoa, &mid, &mut nos_cache));
    }

    for id in alvos {
        let eq = projetar_sessao_do_banco_com_vinculos(srv, pessoa, &id, &vinculos);
        srv.avisar(
            "equipe.atualizada",
            json!({"sessao": id, "equipe": eq}),
            Publico::Pessoa(pessoa.to_owned()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sessao(id: &str, estado: &str, mae: Option<&str>, del: Option<Value>, ts: &str) -> Value {
        let mut v = json!({
            "sessao": id,
            "no": "no-1",
            "dono_sessao": "ana",
            "titulo": format!("Título {id}"),
            "agente": "claude",
            "perfil": "pessoal",
            "pasta": "/proj",
            "estado": estado,
            "interrompida": false,
            "modelo": "modelo-a",
            "criada_em": ts,
            "ultima_atividade": ts,
        });
        if let Some(m) = mae {
            v["sessao_mae"] = json!(m);
        }
        if let Some(d) = del {
            v["delegacao"] = d;
        }
        v
    }

    #[test]
    fn projeta_6_estados_prioridade_parados_vs_erros_superada_e_profundidade_3() {
        let mut s_concl = sessao(
            "s-concl",
            "livre",
            Some("s-mae"),
            Some(
                json!({"tipo": "revisao", "papel": "revisor", "slug": "revisor", "parecer": "aprovado"}),
            ),
            "2026-11-28T10:05:00.000Z",
        );
        s_concl["ultimo_turno_fim"] = json!({"motivo": "fim"});

        let lista = vec![
            sessao(
                "s-mae",
                "rodando",
                None,
                Some(json!({"slug": "coordenador", "nome": "Coordenador"})),
                "2026-11-28T10:00:00.000Z",
            ),
            sessao(
                "s-trab",
                "rodando",
                Some("s-mae"),
                Some(json!({"tipo": "repasse", "slug": "frontend"})),
                "2026-11-28T10:01:00.000Z",
            ),
            sessao(
                "s-esp",
                "esperando_permissao",
                Some("s-mae"),
                Some(json!({"tipo": "consulta", "slug": "infra"})),
                "2026-11-28T10:02:00.000Z",
            ),
            sessao(
                "s-fila",
                "livre",
                Some("s-mae"),
                Some(json!({"tipo": "repasse", "slug": "dev", "estado": "enfileirado"})),
                "2026-11-28T10:03:00.000Z",
            ),
            sessao(
                "s-parou",
                "parada_no_limite",
                Some("s-mae"),
                Some(json!({"tipo": "repasse", "slug": "midia"})),
                "2026-11-28T10:04:00.000Z",
            ),
            sessao(
                "s-erro-antigo",
                "erro",
                Some("s-mae"),
                Some(
                    json!({"tipo": "consulta", "slug": "pesquisa", "assunto": "Levantamento de referências"}),
                ),
                "2026-11-28T10:01:30.000Z",
            ),
            sessao(
                "s-erro-ok",
                "fechada",
                Some("s-mae"),
                Some(
                    json!({"tipo": "consulta", "slug": "pesquisa", "assunto": "  levantamento   de referências "}),
                ),
                "2026-11-28T10:06:00.000Z",
            ),
            sessao(
                "s-erro-vivo",
                "erro",
                Some("s-mae"),
                Some(json!({"tipo": "repasse", "slug": "operador"})),
                "2026-11-28T10:02:30.000Z",
            ),
            s_concl,
            // Níveis 2, 3 e 4 (nível 4 fica fora da raiz)
            sessao(
                "s-n2",
                "rodando",
                Some("s-trab"),
                Some(json!({"tipo": "subchat", "slug": "curador"})),
                "2026-11-28T10:07:00.000Z",
            ),
            sessao(
                "s-n3",
                "fechada",
                Some("s-n2"),
                Some(json!({"tipo": "subchat", "slug": "suporte"})),
                "2026-11-28T10:08:00.000Z",
            ),
            sessao(
                "s-n4",
                "rodando",
                Some("s-n3"),
                Some(json!({"tipo": "subchat", "slug": "fora"})),
                "2026-11-28T10:09:00.000Z",
            ),
        ];

        let mapa = projetar_todas(&lista, &HashMap::new());
        let eq = mapa.get("s-mae").expect("equipe da mãe");
        assert!(eq.mae.is_none());
        assert_eq!(eq.resumo.trabalhando, 2, "s-trab + s-n2");
        assert_eq!(
            eq.resumo.erros, 1,
            "só s-erro-vivo; s-erro-antigo foi superada"
        );
        assert_eq!(eq.resumo.parados, 1, "s-parou separado de erros");
        assert_eq!(eq.resumo.esperando, 1, "s-esp");
        assert_eq!(eq.resumo.enfileirados, 1, "s-fila");
        assert_eq!(eq.resumo.concluidos, 3, "s-concl + s-erro-ok + s-n3");
        assert_eq!(eq.resumo.total, 9);

        // s-n4 (nível 4) nunca entra na raiz
        assert!(
            !eq.delegados
                .iter()
                .any(|d| d.sessao.as_deref() == Some("s-n4")),
            "nível 4 não entra"
        );
        // s-erro-antigo marcada como superada
        let sup = eq
            .delegados
            .iter()
            .find(|d| d.sessao.as_deref() == Some("s-erro-antigo"))
            .expect("tentativa superada preservada no fim");
        assert!(sup.superada);

        // Prioridade: trabalhando(0) -> erro(1) -> esperando(2) -> enfileirado(3) -> parou(4) -> concluido(5)
        let estados_ativos: Vec<&str> = eq
            .delegados
            .iter()
            .filter(|d| !d.superada)
            .map(|d| d.estado.as_str())
            .collect();
        assert_eq!(
            estados_ativos,
            vec![
                "trabalhando",
                "trabalhando",
                "erro",
                "esperando",
                "enfileirado",
                "parou",
                "concluido",
                "concluido",
                "concluido",
            ]
        );

        // Filha resolve mãe
        let eq_trab = mapa.get("s-trab").expect("equipe da filha");
        let mae = eq_trab.mae.as_ref().expect("mae");
        assert_eq!(mae.sessao, "s-mae");
        assert_eq!(mae.slug.as_deref(), Some("coordenador"));
    }

    #[test]
    fn ciclo_corrompido_nao_entra_em_loop_e_teto_16_preserva_totais() {
        let mut lista = vec![
            sessao(
                "s-a",
                "rodando",
                Some("s-b"),
                Some(json!({"tipo": "subchat"})),
                "2026-11-28T10:00:00.000Z",
            ),
            sessao(
                "s-b",
                "rodando",
                Some("s-a"),
                Some(json!({"tipo": "subchat"})),
                "2026-11-28T10:01:00.000Z",
            ),
            sessao("s-raiz", "rodando", None, None, "2026-11-28T10:00:00.000Z"),
        ];
        for i in 0..20 {
            lista.push(sessao(
                &format!("s-f-{i:02}"),
                if i < 2 { "rodando" } else { "fechada" },
                Some("s-raiz"),
                Some(json!({"tipo": "subchat", "slug": format!("ag{i}")})),
                &format!("2026-11-28T10:{:02}:00.000Z", 10 + i),
            ));
        }
        let mapa = projetar_todas(&lista, &HashMap::new());
        // Ciclo entre s-a e s-b: nenhuma entra como delegada de si mesma nem da própria ancestral
        assert!(mapa.get("s-a").unwrap().delegados.is_empty());
        assert!(mapa.get("s-b").unwrap().delegados.is_empty());
        let eq = mapa.get("s-raiz").unwrap();
        assert_eq!(eq.resumo.total, 20);
        assert_eq!(eq.resumo.trabalhando, 2);
        assert_eq!(eq.delegados.len(), MAX_DELEGADOS);
        assert_eq!(eq.delegados[0].estado, "trabalhando");
        assert_eq!(eq.delegados[1].estado, "trabalhando");
    }

    #[test]
    fn validar_delegacao_recusa_slug_tipo_e_campos_mutaveis_na_abertura() {
        assert!(validar_delegacao(Some(&json!({"slug": "../etc"})), true).is_err());
        assert!(validar_delegacao(Some(&json!({"tipo": "desconhecido"})), true).is_err());
        assert!(validar_delegacao(Some(&json!({"parecer": "aprovado"})), true).is_err());
        assert!(validar_delegacao(Some(&json!({"estado": "trabalhando"})), true).is_err());
        assert!(validar_delegacao(Some(&json!({"superada": true})), true).is_err());
        let ok = validar_delegacao(
            Some(&json!({"tipo": "revisao", "slug": "@Revisor", "assunto": "  Checar   API  "})),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok["papel"], "revisor");
        assert_eq!(ok["slug"], "revisor");
        assert_eq!(ok["assunto"], "Checar API");
    }

    #[test]
    fn evidencia_viva_sempre_vence_delegacao_estado_antigo() {
        let mut s = sessao(
            "s-viva",
            "livre",
            Some("s-mae"),
            Some(json!({"tipo": "repasse", "slug": "dev", "estado": "trabalhando"})),
            "2026-11-28T10:00:00.000Z",
        );
        // Com turno encerrado (fim), nunca fica preso em "trabalhando"
        s["ultimo_turno_fim"] = json!({"motivo": "fim"});
        assert_eq!(estado_delegado_da_sessao(&s, 0), "concluido");

        // Motivos de interrupção/limite/recusa do contrato mapeiam para "parou" (nunca ✓ verde)
        for motivo in [
            "cancelado",
            "limite_de_tokens",
            "limite_de_passos",
            "recusa",
        ] {
            s["ultimo_turno_fim"] = json!({"motivo": motivo});
            assert_eq!(
                estado_delegado_da_sessao(&s, 0),
                "parou",
                "motivo {motivo} deve ser parou"
            );
        }

        // Com item na fila, vence estado explícito antigo
        s["ultimo_turno_fim"] = Value::Null;
        s["fila"] = json!({"itens": [{"id": "q1"}]});
        assert_eq!(estado_delegado_da_sessao(&s, 0), "enfileirado");

        // Em dormindo sem turno_fim, vence estado explícito antigo
        s["fila"] = Value::Null;
        s["estado"] = json!("dormindo");
        assert_eq!(estado_delegado_da_sessao(&s, 0), "concluido");
    }

    #[test]
    fn superada_exige_erro_criado_em_mais_novo_slug_e_mesmo_assunto() {
        // 1) Dois subchats sem slug com tarefas diferentes: erro NÃO pode ser superado!
        let s_mae = sessao("s-m", "rodando", None, None, "2026-11-28T10:00:00.000Z");
        let s_sub_err = sessao(
            "s-sub-err",
            "erro",
            Some("s-m"),
            Some(json!({"tipo": "subchat", "assunto": "migrar banco"})),
            "2026-11-28T10:01:00.000Z",
        );
        let s_sub_ok = sessao(
            "s-sub-ok",
            "rodando",
            Some("s-m"),
            Some(json!({"tipo": "subchat", "assunto": "ajustar CSS"})),
            "2026-11-28T10:02:00.000Z",
        );
        // 2) Mesmo slug, tentativa MAIS NOVA falha, mas tentativa MAIS VELHA tem ultima_atividade posterior:
        //    a mais velha NÃO pode superar a falha mais nova!
        let mut s_antiga = sessao(
            "s-ant",
            "fechada",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "infra", "assunto": "deploy"})),
            "2026-11-28T10:01:00.000Z",
        );
        s_antiga["ultima_atividade"] = json!("2026-11-28T10:09:00.000Z");
        let s_nova_falha = sessao(
            "s-nova-err",
            "erro",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "infra", "assunto": "deploy"})),
            "2026-11-28T10:05:00.000Z",
        );
        // 3) Mesmo slug, assuntos diferentes: erro NÃO é superado!
        let s_diff_err = sessao(
            "s-diff-err",
            "erro",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "ui", "assunto": "corrigir menu"})),
            "2026-11-28T10:01:00.000Z",
        );
        let s_diff_ok = sessao(
            "s-diff-ok",
            "fechada",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "ui", "assunto": "ajustar rodapé"})),
            "2026-11-28T10:04:00.000Z",
        );
        // 4) "parou" nunca vira superada automaticamente mesmo com mesmo slug/assunto
        let s_parou = sessao(
            "s-par",
            "parada_no_limite",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "midia", "assunto": "capturas"})),
            "2026-11-28T10:01:00.000Z",
        );
        let s_parou_ok = sessao(
            "s-par-ok",
            "fechada",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "midia", "assunto": "capturas"})),
            "2026-11-28T10:04:00.000Z",
        );

        // 5) Mesmo slug, sem delegacao.assunto e sem título na mesma pasta (B3):
        //    o fallback para o nome da pasta NÃO pode fazer erro de outra tarefa sumir!
        let mut s_pasta_err = sessao(
            "s-pasta-err",
            "erro",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "dev"})),
            "2026-11-28T10:01:00.000Z",
        );
        s_pasta_err["titulo"] = json!("");
        let mut s_pasta_ok = sessao(
            "s-pasta-ok",
            "fechada",
            Some("s-m"),
            Some(json!({"tipo": "repasse", "slug": "dev"})),
            "2026-11-28T10:05:00.000Z",
        );
        s_pasta_ok["titulo"] = json!("");

        let mapa = projetar_todas(
            &[
                s_mae,
                s_sub_err,
                s_sub_ok,
                s_antiga,
                s_nova_falha,
                s_diff_err,
                s_diff_ok,
                s_parou,
                s_parou_ok,
                s_pasta_err,
                s_pasta_ok,
            ],
            &HashMap::new(),
        );
        let eq = mapa.get("s-m").unwrap();
        assert_eq!(
            eq.resumo.erros, 4,
            "nenhum dos 4 erros deveria ser superado"
        );
        assert_eq!(eq.resumo.parados, 1, "parou nunca vira superada");
        assert!(
            eq.delegados.iter().all(|d| !d.superada),
            "nenhuma superada falsa: {:?}",
            eq.delegados
        );
    }

    #[test]
    fn subchat_sem_delegacao_slug_herda_especialista_e_titulo_do_orquestrador() {
        let mut s_mae = sessao("s-mae", "rodando", None, None, "2026-12-30T01:00:00.000Z");
        s_mae["agente"] = json!("antigravity");
        s_mae["titulo"] = json!("");

        let mut s_dev = sessao(
            "s-dev-nota",
            "fechada",
            Some("s-mae"),
            Some(json!({"tipo": "subchat", "papel": "subchat"})),
            "2026-12-30T01:01:00.000Z",
        );
        s_dev["agente"] = json!("antigravity");
        s_dev["titulo"] = json!("");

        let mut s_sub_sem_func = sessao(
            "s-blood-01",
            "fechada",
            Some("s-mae"),
            Some(json!({"tipo": "subchat", "papel": "subchat"})),
            "2026-12-30T01:02:00.000Z",
        );
        s_sub_sem_func["agente"] = json!("antigravity");
        s_sub_sem_func["titulo"] = json!("");

        let mut coletadas = HashMap::from([
            ("s-mae".to_owned(), s_mae),
            ("s-dev-nota".to_owned(), s_dev),
            ("s-blood-01".to_owned(), s_sub_sem_func),
        ]);
        let extras = HashMap::from([
            (
                "s-mae".to_owned(),
                ExtrasSessao {
                    funcionario: Some(json!({"slug": "pesquisador", "nome": "Pesquisador & Radar"})),
                    titulo: Some("@pesquisador · estudar Blood".to_owned()),
                    ..ExtrasSessao::default()
                },
            ),
            (
                "s-dev-nota".to_owned(),
                ExtrasSessao {
                    funcionario: Some(json!({"slug": "dev-nota", "nome": "Dev Nota & notas.dev"})),
                    titulo: Some("@dev-nota · Corrigir emissão".to_owned()),
                    ..ExtrasSessao::default()
                },
            ),
            (
                "s-blood-01".to_owned(),
                ExtrasSessao {
                    titulo: Some("Blood #01 · minijinja (Jinja2)".to_owned()),
                    ..ExtrasSessao::default()
                },
            ),
        ]);
        aplicar_progresso(&mut coletadas, &extras);

        let eq_mae = montar_equipe(
            "s-mae",
            coletadas.clone(),
            &HashMap::new(),
            &VinculosNucleo::default(),
        );
        let dev = eq_mae
            .delegados
            .iter()
            .find(|d| d.sessao.as_deref() == Some("s-dev-nota"))
            .expect("delegado dev-nota");
        assert_eq!(dev.slug.as_deref(), Some("dev-nota"));
        assert_eq!(dev.nome, "Dev Nota & notas.dev");
        assert_eq!(dev.agente, "antigravity");
        assert_eq!(dev.assunto, "@dev-nota · Corrigir emissão");

        let blood = eq_mae
            .delegados
            .iter()
            .find(|d| d.sessao.as_deref() == Some("s-blood-01"))
            .expect("subchat blood");
        assert!(blood.slug.is_none());
        assert_eq!(blood.assunto, "Blood #01 · minijinja (Jinja2)");
        assert_eq!(blood.agente, "antigravity");

        let eq_filha = montar_equipe(
            "s-dev-nota",
            coletadas,
            &HashMap::new(),
            &VinculosNucleo::default(),
        );
        let mae = eq_filha.mae.expect("mae hidratada");
        assert_eq!(mae.slug.as_deref(), Some("pesquisador"));
        assert_eq!(mae.nome, "Pesquisador & Radar");
    }

    struct FonteMemoria {
        sessoes: HashMap<String, Value>,
        filhas: HashMap<String, Vec<String>>,
    }

    impl FonteSessoes for FonteMemoria {
        fn sessao(&self, id: &str) -> Option<Value> {
            self.sessoes.get(id).cloned()
        }
        fn filhas_de(&self, mae: &str) -> Vec<String> {
            self.filhas.get(mae).cloned().unwrap_or_default()
        }
        fn pode_usar_no(&self, pessoa: &str, _no: &str) -> bool {
            pessoa == "ana"
        }
    }

    #[test]
    fn vinculos_nucleo_unificam_falar_revisao_failover_e_fila_na_mesma_equipe() {
        let s_raiz = sessao("s-raiz", "livre", None, None, "2026-12-30T01:00:00Z");
        let s_repasse = sessao("s-repasse", "rodando", None, None, "2026-12-30T01:01:00Z");
        let s_revisao = sessao("s-revisao", "rodando", None, None, "2026-12-30T01:02:00Z");
        let mut s_old = sessao(
            "s-old",
            "fechada",
            Some("s-raiz"),
            Some(json!({"tipo": "subchat", "slug": "dev", "assunto": "Migrar API"})),
            "2026-12-30T01:03:00Z",
        );
        s_old["substituida_por"] = json!("s-new");
        let s_new = sessao("s-new", "rodando", None, None, "2026-12-30T01:04:00Z");

        let fonte = FonteMemoria {
            sessoes: HashMap::from([
                ("s-raiz".into(), s_raiz),
                ("s-repasse".into(), s_repasse),
                ("s-revisao".into(), s_revisao),
                ("s-old".into(), s_old),
                ("s-new".into(), s_new),
            ]),
            filhas: HashMap::from([("s-raiz".into(), vec!["s-old".into()])]),
        };

        let vinculos = VinculosNucleo {
            mae_de: HashMap::from([
                (
                    "s-repasse".into(),
                    (
                        "s-raiz".into(),
                        false,
                        Some(MetaVinculoNucleo {
                            tipo: "repasse".into(),
                            troca_id: Some("101".into()),
                            assunto: Some("Ajustar botão".into()),
                            parecer: None,
                        }),
                    ),
                ),
                (
                    "s-revisao".into(),
                    (
                        "s-repasse".into(),
                        false,
                        Some(MetaVinculoNucleo {
                            tipo: "revisao".into(),
                            troca_id: Some("102".into()),
                            assunto: Some("Revisar PR".into()),
                            parecer: Some("aprovado".into()),
                        }),
                    ),
                ),
            ]),
            filhas_de: HashMap::from([
                ("s-raiz".into(), vec!["s-repasse".into()]),
                ("s-repasse".into(), vec!["s-revisao".into()]),
            ]),
            enfileiradas_de: HashMap::from([(
                "s-raiz".into(),
                vec![TrocaNaFilaNucleo {
                    troca_id: "103".into(),
                    tipo: "consulta".into(),
                    slug: Some("infra".into()),
                    nome: "Infra".into(),
                    assunto: "Conferir limite".into(),
                    criado_em: "2026-12-30T01:05:00Z".into(),
                    atualizado_em: "2026-12-30T01:05:00Z".into(),
                }],
            )]),
        };

        let col_raiz = coletar_arvore(&fonte, &vinculos, "ana", "s-raiz").expect("arvore raiz");
        let eq_raiz = montar_equipe("s-raiz", col_raiz, &HashMap::new(), &vinculos);
        assert_eq!(eq_raiz.resumo.trabalhando, 3, "repasse + revisao + s-new");
        assert_eq!(eq_raiz.resumo.enfileirados, 1, "troca 103 na fila");
        assert!(
            !eq_raiz
                .delegados
                .iter()
                .any(|d| d.sessao.as_deref() == Some("s-old")),
            "sessao fechada substituida por failover não duplica"
        );
        let d_new = eq_raiz
            .delegados
            .iter()
            .find(|d| d.sessao.as_deref() == Some("s-new"))
            .expect("substituta viva s-new");
        assert_eq!(d_new.slug.as_deref(), Some("dev"));
        assert_eq!(d_new.assunto, "Migrar API");

        let d_rev = eq_raiz
            .delegados
            .iter()
            .find(|d| d.sessao.as_deref() == Some("s-revisao"))
            .expect("revisao nivel 2");
        assert_eq!(d_rev.nivel, 2);
        assert_eq!(d_rev.papel, "revisor");
        assert_eq!(d_rev.parecer, "aprovado");

        let d_fila = eq_raiz
            .delegados
            .iter()
            .find(|d| d.troca_id.as_deref() == Some("103"))
            .expect("delegado enfileirado");
        assert!(d_fila.sessao.is_none());
        assert_eq!(d_fila.estado, "enfileirado");

        // A filha de `orq_falar` resolve `equipe.mae` para a raiz!
        let col_rep = coletar_arvore(&fonte, &vinculos, "ana", "s-repasse").expect("arvore repasse");
        let eq_rep = montar_equipe("s-repasse", col_rep, &HashMap::new(), &vinculos);
        assert_eq!(eq_rep.mae.as_ref().map(|m| m.sessao.as_str()), Some("s-raiz"));
    }
}
