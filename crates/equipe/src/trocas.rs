//! Colaboração entre funcionários/conversas (`trocas`), escopo de escrita, colisões com redação
//! entre pessoas, ancestrais BFS, fios por assunto e fila FIFO com expiração de 2 h.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;

use nucleo_arquivos_eventos::escopo::{
    Colisao, ConversaEscopo, Escopo, EscopoGuardado, ModoColisao, OndeEscopo, OrigemEscopo,
    colisao_entre, escopo_que_vale, escopo_vazio, ler_escopo, ler_escopo_de_entrada, ler_padroes,
    texto_da_colisao, texto_do_escopo,
};
use nucleo_arquivos_eventos::texto::{cortar_chars, sem_acento_minusculo};
use nucleo_fundacao::banco::adquirir_conexao_tx_limpa;
use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::bastao::{
    OpcoesMigracao, erro_de_conta_chat, erro_permanente_de_chat, ler_checkpoint_bastao,
    ler_limite_bruto, limite_eh_definitivo, migrar_vinculos_mae_em_tx,
};
use crate::benchmarks::{HARNESSES, normalizar_id_modelo};

pub const JANELA_TROCAS_MS: i64 = 15 * 60_000;
pub const FILA_TROCAS_TIMEOUT_MS: i64 = 2 * 3_600_000;
pub const TETO_TOKENS_CABE: i64 = 380_000;
pub const MAX_RODADAS_REVISAO: i64 = 2;
pub const SLUG_RELEASE: &str = "release";

pub const MSG_NA_FILA: &str = "Na fila automática: limite de conversas simultâneas atingido; será despachada assim que abrir vaga.";
pub const INICIO_ESPERA_ESCOPO: &str = "Na fila: o escopo declarado bate";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Autonomia {
    pub profundidade: usize,
    pub abertas_por_hora: usize,
    pub rodando: usize,
    pub trocas_por_par: usize,
}

pub const AUTONOMIA_PADRAO: Autonomia = Autonomia {
    profundidade: 4,
    abertas_por_hora: 20,
    rodando: 10,
    trocas_por_par: 12,
};

pub const AUTONOMIA_TETO: Autonomia = Autonomia {
    profundidade: 8,
    abertas_por_hora: 120,
    rodando: 32,
    trocas_por_par: 60,
};

impl Autonomia {
    pub fn limitar(self) -> Self {
        Self {
            profundidade: self.profundidade.clamp(1, AUTONOMIA_TETO.profundidade),
            abertas_por_hora: self
                .abertas_por_hora
                .clamp(1, AUTONOMIA_TETO.abertas_por_hora),
            rodando: self.rodando.clamp(1, AUTONOMIA_TETO.rodando),
            trocas_por_par: self.trocas_por_par.clamp(1, AUTONOMIA_TETO.trocas_por_par),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemetenteConversa {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agente: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessao: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub titulo: Option<String>,
    /// : a origem estrutural que o servidor grava no `turno.inicio` (e no item da fila)
    /// como `de_conversa`, para a tela não tirar nada do texto. `tipo`: `mensagem`, `subchat`,
    /// `consulta`, `repasse`, `aviso`, `retorno`, `bastao`, `pergunta`, `resposta_pergunta`,
    /// `lembrete` ou `sem_resposta`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversa_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub troca: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tipo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub espera_resposta: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funcionario_slug: Option<String>,
    /// : o assunto da mensagem (ou o título do sub chat aberto), como ficou gravado na
    /// troca; o servidor limpa e corta de novo ao montar `de_conversa`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assunto: Option<String>,
    /// Só no bastão: um por retorno levado à sucessora.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retornos: Vec<RetornoDeConversa>,
    ///  P1: no `sem_resposta`, o estado real da conversa que não respondeu
    /// (`esperando`, `ociosa`, `parado`, `limite`, `erro`, `arquivada`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estado: Option<String>,
}

/// : um retorno do bastão, com a conversa de onde veio.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetornoDeConversa {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversa_id: Option<i64>,
    pub troca: i64,
    pub tipo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funcionario_slug: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum FilaTrocaDados {
    #[serde(rename_all = "camelCase")]
    Falar {
        cab: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        escopo: Option<Escopo>,
        tipo: String,
        #[serde(default)]
        nova_conversa: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autor_harness: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autor_modelo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        de: Option<RemetenteConversa>,
    },
    #[serde(rename_all = "camelCase")]
    Subchat {
        cab: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        escopo: Option<Escopo>,
        titulo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pasta: Option<String>,
        #[serde(default)]
        nova: bool,
        retorno: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agente: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modelo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        esforco: Option<String>,
        #[serde(default)]
        fio_fora: Vec<i64>,
        quem: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autor_harness: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autor_modelo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        de: Option<RemetenteConversa>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        area: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        area_trabalho: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd_mae: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        startup_id: Option<i64>,
    },
    #[serde(rename_all = "camelCase")]
    Revisao {
        pedido: String,
        entrega_id: i64,
        rodada: i64,
        titulo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autor_harness: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        autor_modelo: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        de: Option<RemetenteConversa>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColisaoCom {
    pub arquivos: Vec<(String, String)>,
    pub recursos: Vec<String>,
    pub conversa: i64,
    pub titulo: String,
    pub funcionario: Option<String>,
    pub pessoa: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DonoEscopo {
    pub slug: String,
    pub padroes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EscopoPreparado {
    pub escopo: Escopo,
    pub recusados: Vec<String>,
    pub colisoes: Vec<ColisaoCom>,
    pub donos: Vec<DonoEscopo>,
    pub modo: ModoColisao,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversaResumo {
    pub id: i64,
    pub email: String,
    pub agente: String,
    pub sessao: Option<String>,
    pub titulo: String,
    pub area: String,
    pub area_trabalho: String,
    pub cwd: String,
    pub estado: String,
    pub situacao: String,
    pub contexto_tokens: Option<i64>,
    pub funcionario_id: Option<i64>,
    pub startup_id: Option<i64>,
    pub mae_id: Option<i64>,
    pub modelo_atual: String,
    pub escopo: String,
    pub ultima_atividade: Option<i64>,
    pub criado_em: i64,
}

impl ConversaResumo {
    pub fn cabe(&self) -> bool {
        self.estado == "ativa"
            && self.sessao.as_deref().is_some_and(|s| !s.is_empty())
            && self.contexto_tokens.unwrap_or(0) < TETO_TOKENS_CABE
    }

    pub fn alcancavel(&self) -> bool {
        self.estado == "ativa" && self.sessao.as_deref().is_some_and(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Troca {
    pub id: i64,
    pub email: String,
    pub tipo: String,
    pub origem_conversa_id: Option<i64>,
    pub origem_funcionario_id: Option<i64>,
    pub destino_funcionario_id: i64,
    pub destino_conversa_id: Option<i64>,
    pub entrega_id: Option<i64>,
    pub rodada: i64,
    pub cadeia: Vec<String>,
    pub assunto: String,
    pub mensagem: String,
    pub estado: String,
    pub parecer: String,
    pub resposta: String,
    pub fila_dados: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub fim_em: Option<i64>,
}

/// Detecta erro de limite de conversas simultâneas (compatível com código tipado ou texto legado).
pub fn eh_erro_limite_filhas(msg: &str) -> bool {
    let low = sem_acento_minusculo(msg);
    low.contains("limite_filhas")
        || low.contains("conversas abertas por agente trabalhando agora")
        || (low.contains("maximo ao mesmo tempo") && low.contains("antes de abrir outra"))
}

/// Extrai o número da entrega citada (`entrega) em varredura linear $O(N)$ sem regex.
pub fn extrair_entrega_citada(texto: &str) -> Option<i64> {
    let bytes = texto.as_bytes();
    let low = texto.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = low[pos..].find("entrega") {
        let ini = pos + rel;
        let antes_ok = ini == 0
            || !bytes
                .get(ini - 1)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        let mut i = ini + "entrega".len();
        pos = i;
        if !antes_ok {
            continue;
        }
        while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
            i += 1;
        }
        if bytes.get(i) != Some(&b'#') {
            continue;
        }
        i += 1;
        while bytes.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
            i += 1;
        }
        let dig_ini = i;
        while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            i += 1;
        }
        let dig_len = i - dig_ini;
        let fim_ok = !bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if (1..=9).contains(&dig_len)
            && fim_ok
            && let Ok(n) = texto[dig_ini..i].parse::<i64>()
            && n > 0
        {
            return Some(n);
        }
    }
    None
}

pub fn nome_da_colisao(c: &ColisaoCom) -> String {
    let dono = match &c.pessoa {
        Some(p) => format!(" de {p}"),
        None => format!(" \"{}\"", cortar_chars(&c.titulo, 60, true)),
    };
    let func = match &c.funcionario {
        Some(slug) => format!(" (@{slug})"),
        None => String::new(),
    };
    format!("conversa #{}{dono}{func}", c.conversa)
}

pub fn texto_das_colisoes(cs: &[ColisaoCom]) -> String {
    cs.iter()
        .map(|c| {
            let col = Colisao {
                arquivos: c.arquivos.clone(),
                recursos: c.recursos.clone(),
            };
            format!("{} em {}", nome_da_colisao(c), texto_da_colisao(&col))
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

pub fn como_combinar(cs: &[ColisaoCom]) -> &'static str {
    if cs.iter().all(|c| c.pessoa.is_some()) {
        "peça à pessoa que combine com quem é a dona dela"
    } else if cs.iter().any(|c| c.pessoa.is_some()) {
        "combine com ela (ferramenta mandar, com o número da conversa; a de outra pessoa do time, quem combina é a pessoa)"
    } else {
        "combine com ela (ferramenta mandar, com o número da conversa)"
    }
}

pub fn texto_dos_donos(ds: &[DonoEscopo]) -> String {
    ds.iter()
        .map(|d| format!("@{} é o dono de {}", d.slug, d.padroes.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn linha_do_escopo(
    escopo: Option<&Escopo>,
    colisoes: &[ColisaoCom],
    donos: &[DonoEscopo],
) -> String {
    let Some(esc) = escopo else {
        return String::new();
    };
    let mut s = format!(
        "[Escopo de escrita desta tarefa, declarado por quem pediu: {}. Fora disso, só leitura.",
        texto_do_escopo(esc)
    );
    if !colisoes.is_empty() {
        s.push_str(&format!(
            " ATENÇÃO, colide com {}: {} antes de escrever aí.",
            texto_das_colisoes(colisoes),
            como_combinar(colisoes)
        ));
    }
    if !donos.is_empty() {
        s.push_str(&format!(" {}.", texto_dos_donos(donos)));
    }
    s.push_str("]\n\n");
    s
}

pub fn msg_espera_escopo(cs: &[ColisaoCom]) -> String {
    cortar_chars(
        &format!(
            "{INICIO_ESPERA_ESCOPO} no de {}. Sai quando ela soltar (concluir, ser arquivada ou soltar escopo), ou expira em 2 h.",
            texto_das_colisoes(cs)
        ),
        380,
        true,
    )
}

pub(crate) fn linha_conversa_resumo(r: &sqlx::sqlite::SqliteRow) -> Result<ConversaResumo, Recusa> {
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    Ok(ConversaResumo {
        id: r.try_get("id").map_err(e)?,
        email: r.try_get("email").map_err(e)?,
        agente: r.try_get("agente").map_err(e)?,
        sessao: r.try_get("sessao").map_err(e)?,
        titulo: r.try_get("titulo").map_err(e)?,
        area: r.try_get("area").map_err(e)?,
        area_trabalho: r.try_get("area_trabalho").map_err(e)?,
        cwd: r.try_get("cwd").map_err(e)?,
        estado: r.try_get("estado").map_err(e)?,
        situacao: r.try_get("situacao").map_err(e)?,
        contexto_tokens: r.try_get("contexto_tokens").map_err(e)?,
        funcionario_id: r.try_get("funcionario_id").map_err(e)?,
        startup_id: r.try_get("startup_id").map_err(e)?,
        mae_id: r.try_get("mae_id").map_err(e)?,
        modelo_atual: r.try_get("modelo_atual").map_err(e)?,
        escopo: r.try_get("escopo").map_err(e)?,
        ultima_atividade: r.try_get("ultima_atividade").map_err(e)?,
        criado_em: r.try_get("criado_em").map_err(e)?,
    })
}

pub(crate) fn linha_troca(r: &sqlx::sqlite::SqliteRow) -> Result<Troca, Recusa> {
    let e = |err: sqlx::Error| Recusa::erro_interno(err.to_string());
    let cadeia_raw: String = r.try_get("cadeia").map_err(e)?;
    Ok(Troca {
        id: r.try_get("id").map_err(e)?,
        email: r.try_get("email").map_err(e)?,
        tipo: r.try_get("tipo").map_err(e)?,
        origem_conversa_id: r.try_get("origem_conversa_id").map_err(e)?,
        origem_funcionario_id: r.try_get("origem_funcionario_id").map_err(e)?,
        destino_funcionario_id: r.try_get("destino_funcionario_id").map_err(e)?,
        destino_conversa_id: r.try_get("destino_conversa_id").map_err(e)?,
        entrega_id: r.try_get("entrega_id").map_err(e)?,
        rodada: r.try_get("rodada").map_err(e)?,
        cadeia: serde_json::from_str(&cadeia_raw).unwrap_or_default(),
        assunto: r.try_get("assunto").map_err(e)?,
        mensagem: r.try_get("mensagem").map_err(e)?,
        estado: r.try_get("estado").map_err(e)?,
        parecer: r.try_get("parecer").map_err(e)?,
        resposta: r.try_get("resposta").map_err(e)?,
        fila_dados: r.try_get("fila_dados").map_err(e)?,
        criado_em: r.try_get("criado_em").map_err(e)?,
        atualizado_em: r.try_get("atualizado_em").map_err(e)?,
        fim_em: r.try_get("fim_em").map_err(e)?,
    })
}

// ── Escopo, colisões, ancestrais e fios em nucleo.db ────────────────────────────────────────

/// Fatia R: o escopo de uma conversa parada pela pessoa ou em erro definitivo não vale (ela
/// não vai mexer nos arquivos, e segurar a fila por 24 h travaria os outros).
pub fn escopo_preso_por_conversa_morta(
    situacao: &str,
    limite: &str,
    parou_em: Option<i64>,
    pessoa_em: Option<i64>,
) -> bool {
    escopo_solto_pela_conversa(situacao, limite, parou_em, pessoa_em, true)
}

///  (legado, achado 5) + #102844: como [`escopo_preso_por_conversa_morta`], mas o erro só de
/// conta (401, login vencido: outra conta da reserva pode seguir na mesma sessão) segura o
/// escopo até a retomada do pedido esgotar. Crédito, contexto, sessão sumida, conversa concluída
/// e parada/turno cancelado (`parada`, `parou` sem `limite` pendente) soltam na hora.
pub fn escopo_solto_pela_conversa(
    situacao: &str,
    limite: &str,
    parou_em: Option<i64>,
    pessoa_em: Option<i64>,
    retomada_esgotada: bool,
) -> bool {
    if matches!(situacao, "parada" | "concluida") {
        return true;
    }
    if situacao == "parou" && limite.trim().is_empty() {
        return true;
    }
    if !limite_eh_definitivo(limite, parou_em, pessoa_em) {
        return false;
    }
    // R-res-2: o limite `{"tipo":"conta"}` definitivo também segura: a reserva da queda pode
    // seguir na mesma sessão (R-res-3); com o bastão a antiga é arquivada e solta sozinha.
    let so_de_conta = ler_limite_bruto(limite).is_some_and(|l| {
        l.tipo == "conta"
            || (l.tipo == "erro"
                && erro_de_conta_chat(&l.texto)
                && !erro_permanente_de_chat(&l.texto))
    });
    !so_de_conta || retomada_esgotada
}

pub async fn colisoes_de(
    pool: &SqlitePool,
    escopo: &Escopo,
    area_efetiva_origem: &str,
    email_origem: &str,
    exceto: &[i64],
    agora_ms: i64,
) -> Result<Vec<ColisaoCom>, Recusa> {
    if escopo_vazio(escopo) {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, email, titulo, area, area_trabalho, situacao, estado, escopo, \
         funcionario_id, ultima_atividade, criado_em, atualizado_em, limite, parou_em, pessoa_em, \
         EXISTS (SELECT 1 FROM retomadas r WHERE r.conversa_id = conversas.id \
                 AND r.email = conversas.email AND r.estado = 'esgotada') AS retomada_esgotada \
         FROM conversas WHERE estado = 'ativa' AND escopo != ''",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

    let exceto_set: HashSet<i64> = exceto.iter().copied().collect();
    let mut slugs: HashMap<i64, String> = HashMap::new();
    let mut nomes: HashMap<String, String> = HashMap::new();
    let mut saida = Vec::new();

    for r in rows {
        let cid: i64 = r
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if exceto_set.contains(&cid) {
            continue;
        }
        let area_trab: String = r
            .try_get("area_trabalho")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if area_trab != area_efetiva_origem {
            continue;
        }
        let estado: String = r
            .try_get("estado")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let situacao: String = r
            .try_get("situacao")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let escopo_raw: String = r
            .try_get("escopo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let ultima_ativ: Option<i64> = r
            .try_get("ultima_atividade")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let criado_em: i64 = r
            .try_get("criado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let atualizado_em: i64 = r
            .try_get("atualizado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        // Fatia R: conversa parada pela pessoa ou em erro definitivo (crédito, contexto
        // estourado, sessão sumida, conta) não segura escopo por 24 h nem trava a fila.
        let limite: String = r
            .try_get("limite")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let parou_em: Option<i64> = r
            .try_get("parou_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let pessoa_em: Option<i64> = r
            .try_get("pessoa_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let retomada_esgotada: bool = r
            .try_get("retomada_esgotada")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if escopo_solto_pela_conversa(&situacao, &limite, parou_em, pessoa_em, retomada_esgotada) {
            continue;
        }

        let Some(dela) = escopo_que_vale(
            &ConversaEscopo {
                estado: &estado,
                situacao: &situacao,
                escopo: &escopo_raw,
                ultima_atividade: ultima_ativ,
                atualizado_em: atualizado_em.max(criado_em),
            },
            agora_ms,
        ) else {
            continue;
        };
        let Some(col) = colisao_entre(
            escopo,
            &Escopo {
                arquivos: dela.arquivos,
                recursos: dela.recursos,
            },
        ) else {
            continue;
        };

        let fid: Option<i64> = r
            .try_get("funcionario_id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let func_slug = if let Some(f_id) = fid {
            if let Some(s) = slugs.get(&f_id) {
                Some(s.clone())
            } else if let Some(s) =
                sqlx::query_scalar::<_, String>("SELECT slug FROM funcionarios WHERE id = ?")
                    .bind(f_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
            {
                slugs.insert(f_id, s.clone());
                Some(s)
            } else {
                None
            }
        } else {
            None
        };

        let c_email: String = r
            .try_get("email")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let alheia = c_email != email_origem;
        let pessoa = if alheia {
            if let Some(n) = nomes.get(&c_email) {
                Some(n.clone())
            } else {
                let nome_cru =
                    sqlx::query_scalar::<_, String>("SELECT nome FROM pessoas WHERE email = ?")
                        .bind(&c_email)
                        .fetch_optional(pool)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?
                        .unwrap_or_default();
                let primeiro = nome_cru
                    .split_whitespace()
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("outra pessoa do time")
                    .to_owned();
                nomes.insert(c_email, primeiro.clone());
                Some(primeiro)
            }
        } else {
            None
        };

        let c_titulo: String = r
            .try_get("titulo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let c_area: String = r
            .try_get("area")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let titulo = if alheia {
            String::new()
        } else if !c_titulo.is_empty() {
            c_titulo
        } else if !c_area.is_empty() {
            c_area
        } else {
            format!("conversa #{cid}")
        };

        saida.push(ColisaoCom {
            arquivos: col.arquivos,
            recursos: col.recursos,
            conversa: cid,
            titulo,
            funcionario: func_slug,
            pessoa,
        });
        if saida.len() >= 8 {
            break;
        }
    }
    Ok(saida)
}

pub async fn donos_de(
    pool: &SqlitePool,
    escopo: &Escopo,
    exceto_funcionario_id: Option<i64>,
) -> Result<Vec<DonoEscopo>, Recusa> {
    if escopo.arquivos.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, slug, escopo_escrita FROM funcionarios \
         WHERE ativo = 1 AND escopo_escrita != '[]' AND escopo_escrita != ''",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

    let mut saida = Vec::new();
    let esc_so_arq = Escopo {
        arquivos: escopo.arquivos.clone(),
        recursos: Vec::new(),
    };
    for r in rows {
        let fid: i64 = r
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if exceto_funcionario_id == Some(fid) {
            continue;
        }
        let slug: String = r
            .try_get("slug")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let dele_raw: String = r
            .try_get("escopo_escrita")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let dele = ler_padroes(Some(&dele_raw));
        if let Some(col) = colisao_entre(
            &esc_so_arq,
            &Escopo {
                arquivos: dele,
                recursos: Vec::new(),
            },
        ) {
            let mut padroes = Vec::new();
            let mut vistos = HashSet::new();
            for (_meu, d) in col.arquivos {
                if vistos.insert(d.clone()) {
                    padroes.push(d);
                }
            }
            saida.push(DonoEscopo { slug, padroes });
            if saida.len() >= 6 {
                break;
            }
        }
    }
    Ok(saida)
}

/// BFS de ancestrais de escopo (`mae_id` + trocas ativas `subchat`/`repasse` + elos do bastão),
/// até `profundidade + 8` nós.
pub async fn ancestrais_de_escopo(
    pool: &SqlitePool,
    conv_id: i64,
    mae_id: Option<i64>,
) -> Result<Vec<i64>, Recusa> {
    let max_nos = AUTONOMIA_TETO.profundidade + 8;
    // Fatia R: os elos do bastão só valem dentro do mesmo dono.
    let dono: Option<String> = sqlx::query_scalar("SELECT email FROM conversas WHERE id = ?")
        .bind(conv_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut fora_vec = vec![conv_id];
    let mut fora_set: HashSet<i64> = HashSet::from([conv_id]);
    let mut fila: VecDeque<(i64, Option<i64>)> = VecDeque::from([(conv_id, mae_id)]);

    while let Some((atual_id, atual_mae)) = fila.pop_front() {
        if fora_set.len() > max_nos {
            break;
        }
        let mut pais: Vec<i64> = Vec::new();
        if let Some(m) = atual_mae
            && !fora_set.contains(&m)
        {
            pais.push(m);
        }
        let origs: Vec<Option<i64>> = sqlx::query_scalar(
            "SELECT origem_conversa_id FROM trocas \
             WHERE destino_conversa_id = ? AND tipo IN ('subchat', 'repasse') \
               AND estado IN ('aberta', 'enfileirada', 'entregue', 'abrindo')",
        )
        .bind(atual_id)
        .fetch_all(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        for orig in origs.into_iter().flatten() {
            if !fora_set.contains(&orig) && !pais.contains(&orig) {
                pais.push(orig);
            }
        }
        // Fatia R: elos da passagem de bastão (a sucessora herda o escopo delegado pela mãe
        // antiga, e vice-versa) não colidem entre si.
        let cp_raw: Option<String> = match dono.as_deref() {
            Some(email) => sqlx::query_scalar(
                "SELECT ultimo_checkpoint FROM conversas WHERE id = ? AND email = ?",
            )
            .bind(atual_id)
            .bind(email)
            .fetch_optional(pool)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
            None => None,
        };
        if let (Some(email), Some(cp)) = (
            dono.as_deref(),
            cp_raw.as_deref().and_then(ler_checkpoint_bastao),
        ) {
            for elo in [cp.recuperada_de_id, cp.substituida_por_id]
                .into_iter()
                .flatten()
            {
                if fora_set.contains(&elo) || pais.contains(&elo) {
                    continue;
                }
                let do_dono: Option<i64> =
                    sqlx::query_scalar("SELECT id FROM conversas WHERE id = ? AND email = ?")
                        .bind(elo)
                        .bind(email)
                        .fetch_optional(pool)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if do_dono.is_some() {
                    pais.push(elo);
                }
            }
        }
        for pai_id in pais {
            if fora_set.len() > max_nos {
                break;
            }
            if let Some(row) = sqlx::query("SELECT id, mae_id FROM conversas WHERE id = ?")
                .bind(pai_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?
            {
                let pid: i64 = row
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let pmae: Option<i64> = row
                    .try_get("mae_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if fora_set.insert(pid) {
                    fora_vec.push(pid);
                    fila.push_back((pid, pmae));
                }
            }
        }
    }
    Ok(fora_vec)
}

pub async fn guardar_escopo(
    pool: &SqlitePool,
    conv_id: i64,
    escopo: &Escopo,
    por: &str,
    agora_ms: i64,
) -> Result<(), Recusa> {
    let origem = match por {
        "abrir" => OrigemEscopo::Abrir,
        "repasse" => OrigemEscopo::Repasse,
        _ => OrigemEscopo::Conversa,
    };
    let decl = EscopoGuardado {
        arquivos: escopo.arquivos.clone(),
        recursos: escopo.recursos.clone(),
        em: agora_ms,
        por: origem,
    };
    let json = serde_json::to_string(&decl).map_err(|e| Recusa::erro_interno(e.to_string()))?;
    sqlx::query("UPDATE conversas SET escopo = ?, atualizado_em = ? WHERE id = ?")
        .bind(&json)
        .bind(agora_ms)
        .bind(conv_id)
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    Ok(())
}

/// Solta o escopo de `conv_id` somente se ele foi declarado em ou após `desde` (`e.em >= desde`).
pub async fn soltar_escopo_da_tarefa(
    pool: &SqlitePool,
    conv_id: i64,
    desde: i64,
    agora_ms: i64,
) -> Result<bool, Recusa> {
    let escopo_raw: Option<String> =
        sqlx::query_scalar("SELECT escopo FROM conversas WHERE id = ?")
            .bind(conv_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let Some(raw) = escopo_raw else {
        return Ok(false);
    };
    let Some(e) = ler_escopo(Some(&raw)) else {
        return Ok(false);
    };
    if e.em < desde {
        return Ok(false);
    }
    sqlx::query("UPDATE conversas SET escopo = '', atualizado_em = ? WHERE id = ?")
        .bind(agora_ms)
        .bind(conv_id)
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
pub async fn preparar_escopo(
    pool: &SqlitePool,
    arquivos: &[String],
    recursos: &[String],
    origem: &ConversaResumo,
    raiz_area: &str,
    func_dest_id: Option<i64>,
    modo: ModoColisao,
    agora_ms: i64,
) -> Result<Option<EscopoPreparado>, Recusa> {
    if arquivos.is_empty() && recursos.is_empty() {
        return Ok(None);
    }
    let lido = ler_escopo_de_entrada(
        arquivos,
        recursos,
        OndeEscopo {
            raiz: (!raiz_area.is_empty()).then_some(raiz_area),
            cwd: (!origem.cwd.is_empty()).then_some(origem.cwd.as_str()),
        },
    );
    let escopo = Escopo {
        arquivos: lido.arquivos,
        recursos: lido.recursos,
    };
    if escopo_vazio(&escopo) {
        return Err(Recusa::entrada_invalida(format!(
            "Não deu pra entender nenhum padrão de \"arquivos\" ({}): use caminhos relativos à pasta desta conversa, ou absolutos, sem \"..\".",
            lido.recusados.join(", ")
        )));
    }

    let mut exceto = ancestrais_de_escopo(pool, origem.id, origem.mae_id).await?;
    if let Some(fd) = func_dest_id {
        let fio: Vec<Option<i64>> = sqlx::query_scalar(
            "SELECT destino_conversa_id FROM trocas \
             WHERE origem_conversa_id = ? AND destino_funcionario_id = ?",
        )
        .bind(origem.id)
        .bind(fd)
        .fetch_all(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        for id in fio.into_iter().flatten() {
            if id > 0 && !exceto.contains(&id) {
                exceto.push(id);
            }
        }
    }

    let colisoes = colisoes_de(
        pool,
        &escopo,
        &origem.area_trabalho,
        &origem.email,
        &exceto,
        agora_ms,
    )
    .await?;
    let donos = donos_de(pool, &escopo, func_dest_id).await?;
    Ok(Some(EscopoPreparado {
        escopo,
        recusados: lido.recusados,
        colisoes,
        donos,
        modo,
    }))
}

/// Fio mais recente entre `conv_id` e `func_id` (olha até as 12 últimas trocas e usa estritamente a
/// mais recente com conversa não nula do outro lado, preservando `nova: true`).
#[allow(clippy::too_many_arguments)]
pub async fn conversa_do_fio(
    pool: &SqlitePool,
    email: &str,
    conv_id: i64,
    func_id: i64,
    volta: bool,
    apenas_abertura: bool,
    exige_cabe: bool,
    fora: &[i64],
) -> Result<Option<ConversaResumo>, Recusa> {
    let rows = if volta {
        if apenas_abertura {
            sqlx::query(
                "SELECT origem_conversa_id, destino_conversa_id FROM trocas \
                 WHERE email = ? \
                   AND ((origem_conversa_id = ? AND destino_funcionario_id = ?) \
                     OR (destino_conversa_id = ? AND origem_funcionario_id = ?)) \
                   AND tipo IN ('subchat', 'consulta', 'repasse', 'aviso') \
                 ORDER BY id DESC LIMIT 12",
            )
            .bind(email)
            .bind(conv_id)
            .bind(func_id)
            .bind(conv_id)
            .bind(func_id)
            .fetch_all(pool)
            .await
        } else {
            sqlx::query(
                "SELECT origem_conversa_id, destino_conversa_id FROM trocas \
                 WHERE email = ? \
                   AND ((origem_conversa_id = ? AND destino_funcionario_id = ?) \
                     OR (destino_conversa_id = ? AND origem_funcionario_id = ?)) \
                 ORDER BY id DESC LIMIT 12",
            )
            .bind(email)
            .bind(conv_id)
            .bind(func_id)
            .bind(conv_id)
            .bind(func_id)
            .fetch_all(pool)
            .await
        }
    } else if apenas_abertura {
        sqlx::query(
            "SELECT origem_conversa_id, destino_conversa_id FROM trocas \
             WHERE email = ? AND origem_conversa_id = ? AND destino_funcionario_id = ? \
               AND tipo IN ('subchat', 'consulta', 'repasse', 'aviso') \
             ORDER BY id DESC LIMIT 12",
        )
        .bind(email)
        .bind(conv_id)
        .bind(func_id)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query(
            "SELECT origem_conversa_id, destino_conversa_id FROM trocas \
             WHERE email = ? AND origem_conversa_id = ? AND destino_funcionario_id = ? \
             ORDER BY id DESC LIMIT 12",
        )
        .bind(email)
        .bind(conv_id)
        .bind(func_id)
        .fetch_all(pool)
        .await
    }
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

    let mut outra_id: Option<i64> = None;
    for r in rows {
        let orig: Option<i64> = r
            .try_get("origem_conversa_id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let dest: Option<i64> = r
            .try_get("destino_conversa_id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let cand = if orig == Some(conv_id) { dest } else { orig };
        if let Some(id) = cand
            && id > 0
            && id != conv_id
        {
            outra_id = Some(id);
            break;
        }
    }
    let Some(id_alvo) = outra_id else {
        return Ok(None);
    };
    if fora.contains(&id_alvo) {
        return Ok(None);
    }
    let Some(row) = sqlx::query(
        "SELECT id, email, agente, sessao, titulo, area, area_trabalho, cwd, estado, situacao, \
         contexto_tokens, funcionario_id, startup_id, mae_id, modelo_atual, escopo, \
         ultima_atividade, criado_em FROM conversas WHERE id = ? AND email = ?",
    )
    .bind(id_alvo)
    .bind(email)
    .fetch_optional(pool)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?
    else {
        return Ok(None);
    };
    let conv = linha_conversa_resumo(&row)?;
    let serve = if exige_cabe {
        conv.cabe()
    } else {
        conv.alcancavel()
    };
    if conv.funcionario_id == Some(func_id) && serve {
        Ok(Some(conv))
    } else {
        Ok(None)
    }
}

// ── Despachante plugável para abrir/enviar conversas (sem acoplamento ao servidor legado) ───

#[derive(Debug, Clone)]
pub struct PedidoAbrirConversa {
    pub email: String,
    pub pedido: String,
    pub agente: String,
    pub modelo: String,
    pub esforco: String,
    pub cwd: String,
    pub titulo: String,
    pub funcionario_id: Option<i64>,
    pub startup_id: Option<i64>,
    pub mae_id: Option<i64>,
    pub area: String,
    pub area_trabalho: String,
    /// Conversa de referência para nó e herança de modo: na delegação é a mãe; em
    /// `repasse`/`consulta`/`aviso` e `revisao` é a conversa de origem (`no_de`, sem criar
    /// vínculo `mae_id`); na passagem de bastão é a conversa que quebrou (a `mae_id` da
    /// sucessora é a da antiga, não a antiga).
    pub no_de: Option<i64>,
    /// : quem pede, com a origem estrutural (o primeiro pedido chega como colega).
    pub de: Option<RemetenteConversa>,
}

impl PedidoAbrirConversa {
    /// Origem estruturada de abertura no motor para despachos da equipe.
    pub fn origem_abertura(&self) -> &'static str {
        "colega"
    }

    /// Conversa de referência para nó e herança de modo: na delegação/subchat é a mãe; em
    /// `repasse`/`consulta`/`aviso`, `revisao` e passagem de bastão é a conversa de origem
    /// (`no_de`).
    pub fn conversa_origem_heranca(&self) -> Option<i64> {
        self.no_de.or(self.mae_id)
    }

    /// Verdadeiro quando o pedido abre uma conversa filha diretamente vinculada à mãe (não
    /// passagem de bastão onde `no_de` aponta para outra conversa).
    pub fn eh_abertura_filha_da_mae(&self) -> bool {
        self.mae_id.is_some() && self.no_de.is_none_or(|n| Some(n) == self.mae_id)
    }
}

#[derive(Debug, Clone)]
pub struct ConversaAberta {
    pub agente: String,
    pub sessao: String,
    pub titulo: String,
    pub cwd: String,
    pub modelo: String,
}

#[derive(Debug, Clone)]
pub struct PedidoEnviarConversa {
    pub email: String,
    pub conversa_id: i64,
    pub agente: String,
    pub sessao: String,
    pub texto: String,
    pub cwd: String,
    pub de: Option<RemetenteConversa>,
}

pub type FutAbrir<'a> = Pin<Box<dyn Future<Output = Result<ConversaAberta, Recusa>> + Send + 'a>>;
pub type FutEnviar<'a> = Pin<Box<dyn Future<Output = Result<String, Recusa>> + Send + 'a>>;

pub trait DespachanteConversas: Send + Sync {
    fn disponivel(&self) -> bool;
    fn abrir_conversa<'a>(&'a self, pedido: PedidoAbrirConversa) -> FutAbrir<'a>;
    fn enviar_conversa<'a>(&'a self, pedido: PedidoEnviarConversa) -> FutEnviar<'a>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaFalar {
    pub para: String,
    pub tipo: String,
    pub assunto: String,
    pub mensagem: String,
    #[serde(default)]
    pub nova: bool,
    #[serde(default)]
    pub arquivos: Vec<String>,
    #[serde(default)]
    pub recursos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoFalar {
    pub troca: i64,
    pub para: String,
    pub conversa: Option<i64>,
    pub sessao: Option<String>,
    pub agente: Option<String>,
    pub modo: String,
    pub entregue: String,
    pub por_escopo: String,
    pub colisoes: Vec<ColisaoCom>,
    pub donos: Vec<DonoEscopo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaAbrirSubchat {
    pub pedido: String,
    pub titulo: String,
    pub para: Option<String>,
    pub agente: Option<String>,
    pub modelo: Option<String>,
    pub esforco: Option<String>,
    pub pasta: Option<String>,
    pub retorno: bool,
    #[serde(default)]
    pub nova: bool,
    #[serde(default)]
    pub arquivos: Vec<String>,
    #[serde(default)]
    pub recursos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoAbrirSubchat {
    pub subchat: i64,
    pub conversa: Option<i64>,
    pub agente: Option<String>,
    pub sessao: Option<String>,
    pub titulo: String,
    pub para: Option<String>,
    pub modo: String,
    pub entregue: String,
    pub retorno: bool,
    pub nivel: usize,
    pub por_escopo: String,
}

///  P3: o que o fim de turno de uma conversa responde (ver
/// `ServicoEquipe::reter_voltas_do_turno`).
#[derive(Debug, Clone, Copy, Default)]
pub struct VoltasDoTurno<'a> {
    /// A resposta final do turno (vazia: nada fecha).
    pub texto_final: &'a str,
    /// `rodando_desde` do turno: o que chegou até ali é deste turno.
    pub inicio_turno: Option<i64>,
    /// Trocas que chegaram no meio do turno e o nó absorveu nele (fecham também).
    pub absorvidas: &'a [i64],
    /// Trocas cujo texto segue na fila da sessão (nunca fecham aqui).
    pub na_fila: &'a [i64],
    /// Só as `absorvidas`: há item de outra conversa na fila sem registro de origem, e o corte
    /// por `inicio_turno` poderia fechar a troca dele.
    pub so_absorvidas: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntradaMandar {
    pub conversa: Option<i64>,
    pub para: Option<String>,
    pub mensagem: String,
    pub assunto: String,
    #[serde(default)]
    pub espera_resposta: bool,
    #[serde(default)]
    pub final_resposta: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoMandar {
    pub conversa: i64,
    pub troca: Option<i64>,
    pub entregue: String,
    pub fechou_aberta: bool,
    pub soltou_escopo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventoTrocaModelo {
    pub agente: String,
    pub sessao: String,
    pub antes_agente: Option<String>,
    pub antes_sessao: Option<String>,
    pub para_modelo: Option<String>,
    pub cwd: Option<String>,
    pub titulo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultadoTrocaModelo {
    pub ignorado: bool,
    pub conversa: Option<i64>,
    pub sessao: Option<String>,
    pub arquivou_antiga: bool,
}

/// Reconcilia troca de modelo/sessão (até 8 sessões anteriores preservadas em `sessoes_antes`).
pub async fn registrar_troca_de_modelo(
    pool: &SqlitePool,
    ev: &EventoTrocaModelo,
    agora_ms: i64,
) -> Result<ResultadoTrocaModelo, Recusa> {
    let mudou_sessao = ev.antes_sessao.as_deref().is_some_and(|s| s != ev.sessao)
        || ev.antes_agente.as_deref().is_some_and(|a| a != ev.agente);
    let busca_agente = if mudou_sessao {
        ev.antes_agente.as_deref().unwrap_or(&ev.agente)
    } else {
        &ev.agente
    };
    let busca_sessao = if mudou_sessao {
        ev.antes_sessao.as_deref().unwrap_or(&ev.sessao)
    } else {
        &ev.sessao
    };

    let mut guarda = adquirir_conexao_tx_limpa(pool)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let mut tx = sqlx::Connection::begin_with(&mut *guarda, "BEGIN IMMEDIATE")
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

    let Some(row) = sqlx::query(
        "SELECT id, email, sessao, sessoes_antes, orquestrada, funcionario_id, item_origem \
         FROM conversas WHERE agente = ? AND sessao = ? LIMIT 1",
    )
    .bind(busca_agente)
    .bind(busca_sessao)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?
    else {
        tx.rollback()
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        guarda.marcar_limpa_se_fora_tx();
        return Ok(ResultadoTrocaModelo {
            ignorado: true,
            conversa: None,
            sessao: None,
            arquivou_antiga: false,
        });
    };

    let conv_id: i64 = row
        .try_get("id")
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let email: String = row
        .try_get("email")
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let conv_sessao: Option<String> = row
        .try_get("sessao")
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let conv_antes_raw: String = row
        .try_get("sessoes_antes")
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let modelo = cortar_chars(&normalizar_id_modelo(ev.para_modelo.as_deref()), 80, false);

    if !mudou_sessao {
        if !modelo.is_empty() {
            sqlx::query(
                "UPDATE conversas SET modelo_atual = ?, limite = '', ultima_atividade = ?, atualizado_em = ? WHERE id = ?",
            )
            .bind(&modelo)
            .bind(agora_ms)
            .bind(agora_ms)
            .bind(conv_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        } else {
            sqlx::query(
                "UPDATE conversas SET limite = '', ultima_atividade = ?, atualizado_em = ? WHERE id = ?",
            )
            .bind(agora_ms)
            .bind(agora_ms)
            .bind(conv_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        guarda.marcar_limpa_se_fora_tx();
        return Ok(ResultadoTrocaModelo {
            ignorado: false,
            conversa: Some(conv_id),
            sessao: Some(ev.sessao.clone()),
            arquivou_antiga: false,
        });
    }

    let conv_antes: Vec<String> = serde_json::from_str(&conv_antes_raw).unwrap_or_default();
    let ja_row = sqlx::query(
        "SELECT id, estado, sessoes_antes, orquestrada, funcionario_id, item_origem \
         FROM conversas WHERE email = ? AND sessao = ? LIMIT 1",
    )
    .bind(&email)
    .bind(&ev.sessao)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

    let mut sessoes_ja: Vec<String> = Vec::new();
    if let Some(ja) = ja_row {
        let ja_id: i64 = ja
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ja_id != conv_id {
            let ja_antes_raw: String = ja
                .try_get("sessoes_antes")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sessoes_ja = serde_json::from_str(&ja_antes_raw).unwrap_or_default();
            let orq: i64 = ja
                .try_get("orquestrada")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let fid: Option<i64> = ja
                .try_get("funcionario_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let item_orig: Option<i64> = ja
                .try_get("item_origem")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if orq != 0 || fid.is_some() || item_orig.is_some() {
                let fundidas = juntar_sessoes_antes(
                    &sessoes_ja,
                    &conv_antes,
                    conv_sessao.as_deref(),
                    &ev.sessao,
                );
                let json = serde_json::to_string(&fundidas)
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                //  (legado): a que continua é outra linha. A antiga sai arquivada
                // com `substituidaPorId`, escopo limpo, e tudo o que pendia dela (trocas de
                // origem e em andamento como destino, filhas, dúvidas, entregas, agendados,
                // retomadas, itens abertos) passa para a que continua, na mesma transação:
                // a volta de um sub chat chega a uma coordenadora só.
                // Migra mais que o legado (que só levava trocas e mae_id) de propósito: é a
                // mesma função da passagem de bastão (ok do chefe).
                migrar_vinculos_mae_em_tx(
                    &mut tx,
                    &OpcoesMigracao {
                        email: &email,
                        antiga_id: conv_id,
                        nova_id: ja_id,
                        agora: agora_ms,
                        motivo: "troca de agente",
                        retornos_embutidos: &[],
                        migrar_itens: true,
                        arquivar_antiga: true,
                        reserva: None,
                    },
                )
                .await?;
                levar_lotes_para_sessao(
                    &mut tx,
                    &email,
                    &sessoes_antigas(&sessoes_ja, &conv_antes, conv_sessao.as_deref(), &ev.sessao),
                    &ev.sessao,
                )
                .await?;
                sqlx::query(
                    "UPDATE conversas SET sessoes_antes = ?, estado = 'ativa', atualizado_em = ? WHERE id = ?",
                )
                .bind(&json)
                .bind(agora_ms)
                .bind(ja_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                tx.commit()
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                guarda.marcar_limpa_se_fora_tx();
                return Ok(ResultadoTrocaModelo {
                    ignorado: false,
                    conversa: Some(ja_id),
                    sessao: Some(ev.sessao.clone()),
                    arquivou_antiga: true,
                });
            }
            sqlx::query("DELETE FROM conversas WHERE id = ?")
                .bind(ja_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        }
    }

    let fundidas =
        juntar_sessoes_antes(&conv_antes, &sessoes_ja, conv_sessao.as_deref(), &ev.sessao);
    let sessoes_json =
        serde_json::to_string(&fundidas).map_err(|e| Recusa::erro_interno(e.to_string()))?;
    let novo_titulo = ev
        .titulo
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| cortar_chars(s, 200, true));

    sqlx::query(
        "UPDATE conversas SET agente = ?, sessao = ?, sessoes_antes = ?, modelo_atual = ?, \
         limite = '', cwd = COALESCE(NULLIF(?, ''), cwd), titulo = COALESCE(?, titulo), \
         situacao = 'trabalhando', situacao_em = ?, situacao_de = 'app', espera = '', \
         pede = '', pede_subir = '', parou_em = NULL, pessoa_em = NULL, rodando = 0, \
         rodando_desde = NULL, contexto_tokens = NULL, vistas = '', vistas_desde = NULL, \
         ultima_atividade = ?, atualizado_em = ? WHERE id = ?",
    )
    .bind(&ev.agente)
    .bind(&ev.sessao)
    .bind(&sessoes_json)
    .bind(&modelo)
    .bind(ev.cwd.as_deref().unwrap_or(""))
    .bind(novo_titulo.as_deref())
    .bind(agora_ms)
    .bind(agora_ms)
    .bind(agora_ms)
    .bind(conv_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    levar_lotes_para_sessao(
        &mut tx,
        &email,
        &sessoes_antigas(&conv_antes, &sessoes_ja, conv_sessao.as_deref(), &ev.sessao),
        &ev.sessao,
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    guarda.marcar_limpa_se_fora_tx();
    Ok(ResultadoTrocaModelo {
        ignorado: false,
        conversa: Some(conv_id),
        sessao: Some(ev.sessao.clone()),
        arquivou_antiga: false,
    })
}

/// Todas as sessões antigas da conversa (sem o corte de 8 de `sessoes_antes`), sem a nova.
fn sessoes_antigas(a: &[String], b: &[String], atual: Option<&str>, nova: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for s in a.iter().chain(b.iter()).map(String::as_str).chain(atual) {
        if !s.is_empty() && s != nova && vistos.insert(s.to_owned()) {
            out.push(s.to_owned());
        }
    }
    out
}

///  (legado `trocouDeModelo`): os lotes de subida que apontavam para uma sessão antiga da
/// conversa passam para a sessão que continua (senão a subida aprovada não acha a sessão).
async fn levar_lotes_para_sessao(
    tx: &mut sqlx::SqliteConnection,
    email: &str,
    antigas: &[String],
    nova: &str,
) -> Result<(), Recusa> {
    if antigas.is_empty() || nova.is_empty() {
        return Ok(());
    }
    let lista = serde_json::to_string(antigas).map_err(|e| Recusa::erro_interno(e.to_string()))?;
    sqlx::query(
        "UPDATE lotes SET sessao = ? WHERE email = ? \
         AND sessao IN (SELECT value FROM json_each(?))",
    )
    .bind(nova)
    .bind(email)
    .bind(lista)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        Recusa::erro_interno(format!("Falha ao levar os lotes para a sessão nova: {e}"))
    })?;
    Ok(())
}

fn juntar_sessoes_antes(
    a: &[String],
    b: &[String],
    atual: Option<&str>,
    nova: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut vistos = HashSet::new();
    for s in a.iter().chain(b.iter()).map(String::as_str).chain(atual) {
        if !s.is_empty() && s != nova && vistos.insert(s.to_owned()) {
            out.push(s.to_owned());
        }
    }
    if out.len() > 8 {
        out.drain(..out.len() - 8);
    }
    out
}

pub(crate) fn validar_harness_opcional(h: Option<&str>) -> Result<Option<String>, Recusa> {
    match h.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(v) if HARNESSES.contains(&v) => Ok(Some(v.to_owned())),
        Some(v) => Err(Recusa::entrada_invalida(format!(
            "Agente/harness inválido: \"{v}\"."
        ))),
    }
}

#[cfg(test)]
mod testes_pedido_abrir {
    use super::*;

    fn base(mae_id: Option<i64>, no_de: Option<i64>) -> PedidoAbrirConversa {
        PedidoAbrirConversa {
            email: "ana@ex.com".to_owned(),
            pedido: "executar".to_owned(),
            agente: "claude".to_owned(),
            modelo: String::new(),
            esforco: String::new(),
            cwd: "/proj".to_owned(),
            titulo: "Filha".to_owned(),
            funcionario_id: None,
            startup_id: None,
            mae_id,
            area: "trabalho".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            no_de,
            de: None,
        }
    }

    #[test]
    fn helpers_de_heranca_diferenciam_filha_bastao_e_raiz() {
        let filha = base(Some(10), Some(10));
        assert_eq!(filha.origem_abertura(), "colega");
        assert_eq!(filha.conversa_origem_heranca(), Some(10));
        assert!(filha.eh_abertura_filha_da_mae());

        let filha_sem_no_de = base(Some(10), None);
        assert_eq!(filha_sem_no_de.conversa_origem_heranca(), Some(10));
        assert!(filha_sem_no_de.eh_abertura_filha_da_mae());

        // Passagem de bastão: `no_de` é a conversa que quebrou (20), não a mãe (10).
        let bastao = base(Some(10), Some(20));
        assert_eq!(bastao.conversa_origem_heranca(), Some(20));
        assert!(!bastao.eh_abertura_filha_da_mae());

        // Repasse / consulta / aviso / revisão: `no_de` aponta para a origem sem vínculo `mae_id`.
        let repasse = base(None, Some(10));
        assert_eq!(repasse.conversa_origem_heranca(), Some(10));
        assert!(!repasse.eh_abertura_filha_da_mae());

        let raiz = base(None, None);
        assert_eq!(raiz.conversa_origem_heranca(), None);
        assert!(!raiz.eh_abertura_filha_da_mae());
    }
}
