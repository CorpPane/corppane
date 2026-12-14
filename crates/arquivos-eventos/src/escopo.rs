//! Escopo declarado e detecção de colisão de arquivos e recursos mutáveis entre conversas.
//!
//! Portado de `lib/escopo.ts` com paridade exata de normalização, glob (`*` e `**`),
//! colisão e persistência/consulta tipada em `nucleo.db`.

use std::collections::{HashMap, HashSet};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

pub const MAX_PADROES: usize = 20;
pub const MAX_RECURSOS: usize = 10;
pub const MAX_LEN_PADRAO: usize = 200;
pub const MAX_LEN_RECURSO: usize = 120;
/// Escopo de conversa parada há mais de 24 h não segura outras conversas.
pub const ESCOPO_VENCE_MS: i64 = 24 * 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModoColisao {
    Avisar,
    Enfileirar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrigemEscopo {
    Conversa,
    Abrir,
    Repasse,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Escopo {
    pub arquivos: Vec<String>,
    pub recursos: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscopoGuardado {
    pub arquivos: Vec<String>,
    pub recursos: Vec<String>,
    pub em: i64,
    pub por: OrigemEscopo,
}

impl EscopoGuardado {
    pub fn como_escopo(&self) -> Escopo {
        Escopo {
            arquivos: self.arquivos.clone(),
            recursos: self.recursos.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OndeEscopo<'a> {
    pub raiz: Option<&'a str>,
    pub cwd: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscopoLido {
    pub arquivos: Vec<String>,
    pub recursos: Vec<String>,
    pub recusados: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Colisao {
    pub arquivos: Vec<(String, String)>,
    pub recursos: Vec<String>,
}

/// Extrai o resto após prefixo de worktree `~/wt/<nome>(/|$)` ou `/home/<user>/wt/<nome>(/|$)`.
fn cortar_prefixo_worktree(p: &str) -> Option<&str> {
    let apos_base = if let Some(r) = p.strip_prefix("~/wt/") {
        r
    } else {
        let r = p.strip_prefix("/home/")?;
        let idx = r.find('/')?;
        if idx == 0 {
            return None;
        }
        r.get(idx + 1..)?.strip_prefix("wt/")?
    };
    if apos_base.is_empty() {
        return None;
    }
    match apos_base.find('/') {
        Some(0) => None,
        Some(idx) => apos_base.get(idx + 1..),
        None => Some(""),
    }
}

fn dentro_da_area<'a>(cwd: &'a str, raiz: &str) -> Option<&'a str> {
    if cwd.is_empty() {
        return None;
    }
    if !raiz.is_empty() {
        if cwd == raiz {
            return Some("");
        }
        if let Some(resto) = cwd.strip_prefix(raiz).and_then(|r| r.strip_prefix('/')) {
            return Some(resto);
        }
    }
    cortar_prefixo_worktree(cwd)
}

fn colapsar_barras(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for c in s.chars() {
        let ch = if c == '\\' { '/' } else { c };
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

/// Normaliza um padrão de arquivo para comparação canônica relativa à raiz da área.
pub fn normalizar_padrao(cru: &str, onde: OndeEscopo<'_>) -> Option<String> {
    let trimmed = cru.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let mut p = colapsar_barras(trimmed);
    let raiz = onde.raiz.map(|r| r.trim_end_matches('/')).unwrap_or("");

    if let Some(resto_wt) = cortar_prefixo_worktree(&p) {
        p = resto_wt.to_owned();
    } else if p.starts_with('/') {
        if !raiz.is_empty() {
            if p == raiz {
                p.clear();
            } else if let Some(resto) = p.strip_prefix(raiz).and_then(|r| r.strip_prefix('/')) {
                p = resto.to_owned();
            }
        }
    } else {
        while let Some(r) = p.strip_prefix("./") {
            p = r.to_owned();
        }
        let cwd = onde.cwd.map(|c| c.trim_end_matches('/')).unwrap_or("");
        if let Some(dentro) = dentro_da_area(cwd, raiz)
            && !dentro.is_empty()
            && p != dentro
            && !p.strip_prefix(dentro).is_some_and(|r| r.starts_with('/'))
        {
            p = format!("{dentro}/{p}");
        }
    }

    while p.ends_with('/') {
        p.pop();
    }
    if p.is_empty() || p.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(p)
}

pub fn normalizar_recurso(cru: &str) -> String {
    cru.trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn ler_escopo_de_entrada(
    arquivos_in: &[String],
    recursos_in: &[String],
    onde: OndeEscopo<'_>,
) -> EscopoLido {
    let mut arquivos = Vec::new();
    let mut recusados = Vec::new();
    for a in arquivos_in {
        match normalizar_padrao(a, onde.clone()) {
            None => recusados.push(a.clone()),
            Some(n) => {
                if !arquivos.contains(&n) {
                    arquivos.push(n);
                }
            }
        }
    }
    let mut vistos = HashSet::new();
    let mut recursos = Vec::new();
    for r in recursos_in {
        let norm = normalizar_recurso(r);
        if !norm.is_empty() && vistos.insert(norm.clone()) {
            recursos.push(norm);
        }
    }
    EscopoLido {
        arquivos,
        recursos,
        recusados,
    }
}

pub fn escopo_vazio(e: &Escopo) -> bool {
    e.arquivos.is_empty() && e.recursos.is_empty()
}

pub fn ler_escopo(json: Option<&str>) -> Option<EscopoGuardado> {
    let txt = json?;
    if txt.is_empty() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(txt).ok()?;
    let obj = val.as_object()?;
    let extrair_lista = |chave: &str, max: usize| -> Vec<String> {
        obj.get(chave)
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                    .take(max)
                    .collect()
            })
            .unwrap_or_default()
    };
    let arquivos = extrair_lista("arquivos", MAX_PADROES);
    let recursos = extrair_lista("recursos", MAX_RECURSOS);
    if arquivos.is_empty() && recursos.is_empty() {
        return None;
    }
    let em = obj
        .get("em")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
        })
        .unwrap_or(0);
    let por = match obj.get("por").and_then(serde_json::Value::as_str) {
        Some("abrir") => OrigemEscopo::Abrir,
        Some("repasse") => OrigemEscopo::Repasse,
        _ => OrigemEscopo::Conversa,
    };
    Some(EscopoGuardado {
        arquivos,
        recursos,
        em,
        por,
    })
}

pub struct ConversaEscopo<'a> {
    pub estado: &'a str,
    pub situacao: &'a str,
    pub escopo: &'a str,
    pub ultima_atividade: Option<i64>,
    pub atualizado_em: i64,
}

/// Retorna o escopo ativo de uma conversa se aberta, não concluída e mexida há menos de 24 h.
pub fn escopo_que_vale(c: &ConversaEscopo<'_>, agora_ms: i64) -> Option<EscopoGuardado> {
    if c.estado != "ativa" || c.situacao == "concluida" || c.escopo.is_empty() {
        return None;
    }
    let ref_ms = c.ultima_atividade.unwrap_or(c.atualizado_em);
    if agora_ms - ref_ms >= ESCOPO_VENCE_MS {
        return None;
    }
    ler_escopo(Some(c.escopo))
}

pub fn ler_padroes(json: Option<&str>) -> Vec<String> {
    let txt = json.filter(|s| !s.is_empty()).unwrap_or("[]");
    serde_json::from_str::<serde_json::Value>(txt)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                .take(MAX_PADROES)
                .collect()
        })
        .unwrap_or_default()
}

/// Equivalente a `/[^./]\.[A-Za-z0-9*]{1,10}$/`.
fn parece_arquivo(seg: &str) -> bool {
    let Some(pos) = seg.rfind('.') else {
        return false;
    };
    if pos == 0 {
        return false;
    }
    let prev = seg[..pos].chars().next_back();
    if matches!(prev, None | Some('.') | Some('/')) {
        return false;
    }
    let ext = &seg[pos + 1..];
    (1..=10).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'*')
}

fn cobre_tudo_abaixo(segs: &[&str]) -> bool {
    segs.last().is_some_and(|ult| !parece_arquivo(ult))
}

fn nomes_batem(p: &str, q: &str) -> bool {
    if p == q || p == "*" || q == "*" {
        return true;
    }
    if !p.contains('*') && !q.contains('*') {
        return false;
    }
    let pc: Vec<char> = p.chars().collect();
    let qc: Vec<char> = q.chars().collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn ir(
        i: usize,
        j: usize,
        pc: &[char],
        qc: &[char],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&v) = memo.get(&(i, j)) {
            return v;
        }
        let r = if i == pc.len() && j == qc.len() {
            true
        } else if i < pc.len() && pc[i] == '*' {
            ir(i + 1, j, pc, qc, memo) || (j < qc.len() && ir(i, j + 1, pc, qc, memo))
        } else if j < qc.len() && qc[j] == '*' {
            ir(i, j + 1, pc, qc, memo) || (i < pc.len() && ir(i + 1, j, pc, qc, memo))
        } else if i < pc.len() && j < qc.len() && pc[i] == qc[j] {
            ir(i + 1, j + 1, pc, qc, memo)
        } else {
            false
        };
        memo.insert((i, j), r);
        r
    }
    ir(0, 0, &pc, &qc, &mut memo)
}

/// Verifica de forma simétrica se dois padrões de caminho podem atingir o mesmo arquivo.
pub fn padroes_batem(a: &str, b: &str) -> bool {
    let x: Vec<&str> = a.split('/').collect();
    let y: Vec<&str> = b.split('/').collect();
    let mut memo: HashMap<(usize, usize), bool> = HashMap::new();
    fn so_resto(s: &[&str], k: usize) -> bool {
        s.get(k..).is_some_and(|sl| sl.iter().all(|&v| v == "**"))
    }
    fn ir(
        i: usize,
        j: usize,
        x: &[&str],
        y: &[&str],
        memo: &mut HashMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(&v) = memo.get(&(i, j)) {
            return v;
        }
        let r = if i == x.len() && j == y.len() {
            true
        } else if i == x.len() {
            cobre_tudo_abaixo(x) || so_resto(y, j)
        } else if j == y.len() {
            cobre_tudo_abaixo(y) || so_resto(x, i)
        } else if x[i] == "**" || y[j] == "**" {
            ir(i + 1, j, x, y, memo) || ir(i, j + 1, x, y, memo)
        } else {
            nomes_batem(x[i], y[j]) && ir(i + 1, j + 1, x, y, memo)
        };
        memo.insert((i, j), r);
        r
    }
    ir(0, 0, &x, &y, &mut memo)
}

pub fn colisao_entre(a: &Escopo, b: &Escopo) -> Option<Colisao> {
    let mut arquivos = Vec::new();
    for pa in &a.arquivos {
        for pb in &b.arquivos {
            if arquivos.len() < 6 && padroes_batem(pa, pb) {
                arquivos.push((pa.clone(), pb.clone()));
            }
        }
    }
    let recursos: Vec<String> = a
        .recursos
        .iter()
        .filter(|r| b.recursos.contains(r))
        .take(6)
        .cloned()
        .collect();
    if arquivos.is_empty() && recursos.is_empty() {
        None
    } else {
        Some(Colisao { arquivos, recursos })
    }
}

pub fn texto_da_colisao(c: &Colisao) -> String {
    let mut partes: Vec<String> = c
        .arquivos
        .iter()
        .map(|(a, b)| {
            if a == b {
                a.clone()
            } else {
                format!("{a} × {b}")
            }
        })
        .collect();
    for r in &c.recursos {
        partes.push(format!("recurso {r}"));
    }
    partes.join("; ")
}

pub fn texto_do_escopo(e: &Escopo) -> String {
    let mut partes = Vec::new();
    if !e.arquivos.is_empty() {
        partes.push(format!("arquivos: {}", e.arquivos.join(", ")));
    }
    if !e.recursos.is_empty() {
        partes.push(format!("recursos: {}", e.recursos.join(", ")));
    }
    partes.join(" · ")
}

/// Colisão detectada em `nucleo.db` contra outra conversa ativa na mesma área.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColisaoConversa {
    pub conversa_id: i64,
    pub email: String,
    pub titulo: String,
    pub colisao: Colisao,
}

/// Declara (grava) o escopo de uma conversa em `nucleo.db`, validando tetos e normalizando caminhos.
pub async fn declarar_escopo(
    pool: &SqlitePool,
    conversa_id: i64,
    arquivos_in: &[String],
    recursos_in: &[String],
    onde: OndeEscopo<'_>,
    por: OrigemEscopo,
    agora_ms: i64,
) -> Result<(EscopoGuardado, Vec<String>), Recusa> {
    if arquivos_in.len() > MAX_PADROES {
        return Err(Recusa::entrada_invalida(format!(
            "máximo de {MAX_PADROES} padrões de arquivo por escopo"
        )));
    }
    if recursos_in.len() > MAX_RECURSOS {
        return Err(Recusa::entrada_invalida(format!(
            "máximo de {MAX_RECURSOS} recursos mutáveis por escopo"
        )));
    }
    for a in arquivos_in {
        if a.trim().chars().count() > MAX_LEN_PADRAO {
            return Err(Recusa::entrada_invalida(format!(
                "padrão de arquivo excede {MAX_LEN_PADRAO} caracteres"
            )));
        }
    }
    for r in recursos_in {
        if r.trim().chars().count() > MAX_LEN_RECURSO {
            return Err(Recusa::entrada_invalida(format!(
                "nome de recurso excede {MAX_LEN_RECURSO} caracteres"
            )));
        }
    }
    let lido = ler_escopo_de_entrada(arquivos_in, recursos_in, onde);
    if lido.arquivos.is_empty() && lido.recursos.is_empty() {
        return Err(Recusa::entrada_invalida(
            "informe ao menos um arquivo válido ou recurso mutável",
        ));
    }
    let guardado = EscopoGuardado {
        arquivos: lido.arquivos,
        recursos: lido.recursos,
        em: agora_ms,
        por,
    };
    let json = serde_json::to_string(&guardado)
        .map_err(|e| Recusa::erro_interno(format!("falha ao serializar escopo: {e}")))?;
    let res = sqlx::query("UPDATE conversas SET escopo = ?, atualizado_em = ? WHERE id = ?")
        .bind(&json)
        .bind(agora_ms)
        .bind(conversa_id)
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao gravar escopo: {e}")))?;
    if res.rows_affected() == 0 {
        return Err(Recusa::nao_encontrado("conversa não encontrada."));
    }
    Ok((guardado, lido.recusados))
}

/// Libera (zera) o escopo declarado de uma conversa em `nucleo.db`.
pub async fn soltar_escopo(
    pool: &SqlitePool,
    conversa_id: i64,
    agora_ms: i64,
) -> Result<bool, Recusa> {
    let res = sqlx::query("UPDATE conversas SET escopo = '', atualizado_em = ? WHERE id = ?")
        .bind(agora_ms)
        .bind(conversa_id)
        .execute(pool)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao soltar escopo: {e}")))?;
    Ok(res.rows_affected() > 0)
}

/// Busca colisões entre `escopo` e todas as conversas ativas da mesma `area_trabalho` em `nucleo.db`,
/// ignorando `ignorar_ids` (ex.: a própria conversa e ancestrais no grafo de delegação).
pub async fn colisoes_ativas_no_banco(
    pool: &SqlitePool,
    area_trabalho: &str,
    escopo: &Escopo,
    ignorar_ids: &HashSet<i64>,
    agora_ms: i64,
) -> Result<Vec<ColisaoConversa>, Recusa> {
    if escopo_vazio(escopo) {
        return Ok(Vec::new());
    }
    let linhas = sqlx::query(
        "SELECT id, email, titulo, estado, situacao, escopo, ultima_atividade, atualizado_em \
         FROM conversas \
         WHERE area_trabalho = ? AND estado = 'ativa' AND situacao != 'concluida' AND escopo != '' \
         ORDER BY atualizado_em DESC",
    )
    .bind(area_trabalho)
    .fetch_all(pool)
    .await
    .map_err(|e| Recusa::erro_interno(format!("falha ao consultar escopos ativos: {e}")))?;

    let mut out = Vec::new();
    for r in linhas {
        let id: i64 = r
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        if ignorar_ids.contains(&id) {
            continue;
        }
        let email: String = r
            .try_get("email")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let titulo: String = r
            .try_get("titulo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let estado: String = r
            .try_get("estado")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let situacao: String = r
            .try_get("situacao")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let escopo_txt: String = r
            .try_get("escopo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let ultima_atividade: Option<i64> = r
            .try_get("ultima_atividade")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let atualizado_em: i64 = r
            .try_get("atualizado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let Some(outro) = escopo_que_vale(
            &ConversaEscopo {
                estado: &estado,
                situacao: &situacao,
                escopo: &escopo_txt,
                ultima_atividade,
                atualizado_em,
            },
            agora_ms,
        ) else {
            continue;
        };
        if let Some(colisao) = colisao_entre(escopo, &outro.como_escopo()) {
            out.push(ColisaoConversa {
                conversa_id: id,
                email,
                titulo,
                colisao,
            });
            if out.len() >= 8 {
                break;
            }
        }
    }
    Ok(out)
}
