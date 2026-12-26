//! Barramento e trilha de eventos sobre o split SQLite (`nucleo.db` + `eventos.db`).
//!
//! Portado de `lib/eventos.ts`, gravando `eventos` e consultando `registro` em **`eventos.db`**
//! (split da Onda 0 Lote 2) e atualizando rotinas armadas em **`nucleo.db`**.
//! Inclui os 3 eventos ausentes do catálogo TS descobertos na Entrega B:
//! `rotina.suspensa`, `computador.site_criado` e `computador.cookies_importados`.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{Row, SqlitePool};

use crate::texto::cortar_chars;

const MIN_MS: i64 = 60_000;
pub const MAX_DISPAROS_HORA: i64 = 12;
pub const ESPERA_MIN_AGENTE: i64 = 5;
pub const GUARDA_EVENTOS_MS: i64 = 7 * 86_400_000;
pub const MAX_EVENTOS_POR_PESSOA: i64 = 500;
pub const MAX_CAMPOS_DADOS: usize = 24;
pub const MAX_CAMPOS_FILTRO: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EntradaCatalogo {
    pub nome: &'static str,
    pub quando: &'static str,
    pub campos: &'static str,
}

/// Catálogo completo de eventos do núcleo (31 originais + 3 descobertos na 2ª passada).
pub const CATALOGO: &[EntradaCatalogo] = &[
    EntradaCatalogo {
        nome: "pedido.entregue",
        quando: "um pedido da Caixa chegou numa conversa",
        campos: "pedido, conversa, area, funcionario",
    },
    EntradaCatalogo {
        nome: "duvida.aberta",
        quando: "uma conversa (ou uma rotina) deixou uma dúvida pra pessoa",
        campos: "duvida, conversa, origem",
    },
    EntradaCatalogo {
        nome: "duvida.respondida",
        quando: "a pessoa respondeu uma dúvida",
        campos: "duvida, conversa",
    },
    EntradaCatalogo {
        nome: "entrega.declarada",
        quando: "uma conversa declarou um branch pronto pra subir",
        campos: "entrega, produto, branch, conversa",
    },
    EntradaCatalogo {
        nome: "entrega.aprovada",
        quando: "uma entrega recebeu o ok pra subir (da pessoa ou da subida automática)",
        campos: "entrega, produto, branch, conversa, auto",
    },
    EntradaCatalogo {
        nome: "entrega.no_ar",
        quando: "uma entrega subiu e foi conferida",
        campos: "entrega, produto, branch, conversa",
    },
    EntradaCatalogo {
        nome: "entrega.falhou",
        quando: "uma entrega não subiu",
        campos: "entrega, produto, branch, conversa",
    },
    EntradaCatalogo {
        nome: "entrega.retirada",
        quando: "uma entrega foi retirada (não sobe mais assim)",
        campos: "entrega, produto, branch, conversa",
    },
    EntradaCatalogo {
        nome: "revisao.aprovado",
        quando: "o revisor aprovou uma entrega",
        campos: "entrega, produto, branch",
    },
    EntradaCatalogo {
        nome: "revisao.ajustes",
        quando: "o revisor pediu ajustes numa entrega",
        campos: "entrega, produto, branch",
    },
    EntradaCatalogo {
        nome: "revisao.bloqueado",
        quando: "o revisor bloqueou uma entrega",
        campos: "entrega, produto, branch",
    },
    EntradaCatalogo {
        nome: "conversa.concluida",
        quando: "o agente de uma conversa disse que concluiu",
        campos: "conversa, area, titulo, funcionario",
    },
    EntradaCatalogo {
        nome: "conversa.esperando",
        quando: "o agente de uma conversa parou esperando a pessoa",
        campos: "conversa, area, titulo, funcionario",
    },
    EntradaCatalogo {
        nome: "conversa.limite",
        quando: "uma conversa orquestrada parou no limite da conta ou num erro",
        campos: "conversa, area, titulo, tipo",
    },
    EntradaCatalogo {
        nome: "conversa.troca",
        quando: "uma conversa de funcionário acabou o limite e seguiu no próximo modelo da lista",
        campos: "conversa, area, titulo, funcionario, agente, modelo",
    },
    EntradaCatalogo {
        nome: "memoria.disputa",
        quando: "um agente propôs algo que contradiz uma regra verificada",
        campos: "memoria",
    },
    EntradaCatalogo {
        nome: "drive.salvo",
        quando: "um arquivo do Drive ganhou uma versão",
        campos: "arquivo, caminho, pasta, nome, versao, via",
    },
    EntradaCatalogo {
        nome: "conector.pedido",
        quando: "um funcionário pediu uma ferramenta de conector que espera o ok da pessoa",
        campos: "pedido, conector, ferramenta, funcionario",
    },
    EntradaCatalogo {
        nome: "computador.ajuda",
        quando: "um funcionário pediu que a pessoa assuma o computador dele",
        campos: "funcionario, conversa",
    },
    EntradaCatalogo {
        nome: "computador.site_criado",
        quando: "um navegador dedicado de site foi cadastrado no servidor",
        campos: "slug, nome, dominios",
    },
    EntradaCatalogo {
        nome: "computador.cookies_importados",
        quando: "cookies e storage foram importados para um navegador de site ou funcionário",
        campos: "alvo, dominios, cookies, storage_chaves, sessao_chrome",
    },
    EntradaCatalogo {
        nome: "rotina.falhou",
        quando: "uma rotina ou automação atingiu o limiar de falhas seguidas",
        campos: "rotina, nome, modo, codigo, falhas, resumo",
    },
    EntradaCatalogo {
        nome: "rotina.voltou",
        quando: "uma rotina ou automação que estava em alarme voltou ao normal",
        campos: "rotina, nome, modo",
    },
    EntradaCatalogo {
        nome: "rotina.suspensa",
        quando: "uma rotina foi suspensa por alteração fora da aprovação da tela",
        campos: "rotina, nome, modo",
    },
    EntradaCatalogo {
        nome: "desktop.concluida",
        quando: "uma tarefa despachada para um nó Desktop terminou com sucesso",
        campos: "tarefa, no, slug, titulo",
    },
    EntradaCatalogo {
        nome: "desktop.falhou",
        quando: "uma tarefa despachada para um nó Desktop falhou",
        campos: "tarefa, no, slug, titulo, erro",
    },
    EntradaCatalogo {
        nome: "chrome.conectado",
        quando: "a extensão Chrome pessoal conectou ao serviço",
        campos: "sessao, slug, nome, navegador",
    },
    EntradaCatalogo {
        nome: "chrome.ajuda",
        quando: "um agente pediu que a pessoa resolva login, 2FA ou captcha no navegador dela",
        campos: "sessao, slug, conversa, motivo",
    },
    EntradaCatalogo {
        nome: "wiki.fonte",
        quando: "uma nova fonte bruta entrou no LLM Wiki",
        campos: "projeto, caminho, titulo, origem",
    },
    EntradaCatalogo {
        nome: "wiki.pagina",
        quando: "uma página do LLM Wiki foi criada ou atualizada",
        campos: "projeto, caminho, titulo, tipo, via",
    },
    EntradaCatalogo {
        nome: "wiki.revisao",
        quando: "um item de revisão humana foi aberto no LLM Wiki",
        campos: "projeto, revisao, tipo, titulo",
    },
    EntradaCatalogo {
        nome: "wiki.ingestao",
        quando: "uma ingestão do LLM Wiki terminou ou falhou",
        campos: "projeto, fonte, modo, estado, paginas",
    },
    EntradaCatalogo {
        nome: "externo.*",
        quando: "um script ou automação externa enviou um evento",
        campos: "os que o script mandar",
    },
    EntradaCatalogo {
        nome: "webhook.*",
        quando: "um chamador externo acionou o webhook de uma rotina",
        campos: "rotina e os que o chamador mandou",
    },
];

fn dominio_valido(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=31).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn segmento_evento_valido(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=41).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Valida `dominio.acontecimento` (1 a 3 segmentos após o domínio).
pub fn nome_evento_valido(nome: &str) -> bool {
    let mut partes = nome.split('.');
    let Some(dom) = partes.next() else {
        return false;
    };
    if !dominio_valido(dom) {
        return false;
    }
    let resto: Vec<&str> = partes.collect();
    (1..=3).contains(&resto.len()) && resto.into_iter().all(segmento_evento_valido)
}

/// Valida padrão esperado por uma rotina (`entrega.no_ar` ou `entrega.*`).
pub fn padrao_valido(padrao: &str) -> bool {
    if !padrao.contains('.') {
        return false;
    }
    let (sem_coringa, tinha_coringa) = match padrao.strip_suffix(".*") {
        Some(base) => (base, true),
        None => (padrao, false),
    };
    let mut partes = sem_coringa.split('.');
    let Some(dom) = partes.next() else {
        return false;
    };
    if !dominio_valido(dom) {
        return false;
    }
    let resto: Vec<&str> = partes.collect();
    let max_resto = 3;
    if resto.len() > max_resto {
        return false;
    }
    if !tinha_coringa && resto.is_empty() {
        return false;
    }
    resto.into_iter().all(segmento_evento_valido)
}

pub fn bate(padrao: &str, nome: &str) -> bool {
    if let Some(prefixo) = padrao.strip_suffix('*') {
        nome.starts_with(prefixo)
    } else {
        padrao == nome
    }
}

fn chave_dado_valida(k: &str) -> bool {
    let bytes = k.as_bytes();
    (1..=31).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Achata um valor JSON arbitrário para até 24 campos escalares (string ≤ 300 chars, número finito,
/// booleano ou nulo), descartando objetos, arrays e chaves inválidas.
pub fn achatar(cru: &Value) -> Map<String, Value> {
    let mut saida = Map::new();
    let Some(obj) = cru.as_object() else {
        return saida;
    };
    for (k, v) in obj {
        if saida.len() >= MAX_CAMPOS_DADOS {
            break;
        }
        if !chave_dado_valida(k) {
            continue;
        }
        match v {
            Value::Null | Value::Bool(_) => {
                saida.insert(k.clone(), v.clone());
            }
            Value::Number(n) => {
                if n.as_f64().is_some_and(f64::is_finite) {
                    saida.insert(k.clone(), Value::Number(n.clone()));
                }
            }
            Value::String(s) => {
                let cortada = cortar_chars(s, 300, true);
                saida.insert(k.clone(), Value::String(cortada));
            }
            Value::Array(_) | Value::Object(_) => {}
        }
    }
    saida
}

pub fn ler_filtro(json: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if json.is_empty() {
        return out;
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(json) else {
        return out;
    };
    for (k, v) in obj {
        match v {
            Value::String(s) => {
                out.insert(k, s);
            }
            Value::Number(n) => {
                out.insert(k, n.to_string());
            }
            Value::Bool(b) => {
                out.insert(k, b.to_string());
            }
            _ => {}
        }
    }
    out
}

pub fn validar_filtro(obj: &Map<String, Value>) -> Result<BTreeMap<String, String>, Recusa> {
    if obj.len() > MAX_CAMPOS_FILTRO {
        return Err(Recusa::entrada_invalida(format!(
            "filtro: até {MAX_CAMPOS_FILTRO} campos"
        )));
    }
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if !chave_dado_valida(k) {
            return Err(Recusa::entrada_invalida(format!(
                "chave de filtro inválida: {k}"
            )));
        }
        match v {
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() || t.chars().count() > 120 {
                    return Err(Recusa::entrada_invalida(
                        "valor de filtro deve ter entre 1 e 120 caracteres",
                    ));
                }
                out.insert(k.clone(), t.to_owned());
            }
            Value::Number(n) => {
                out.insert(k.clone(), n.to_string());
            }
            Value::Bool(b) => {
                out.insert(k.clone(), b.to_string());
            }
            _ => {
                return Err(Recusa::entrada_invalida(
                    "valor de filtro deve ser texto, número ou booleano",
                ));
            }
        }
    }
    Ok(out)
}

fn valor_para_texto_filtro(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}

pub fn filtro_bate(json: &str, dados: &Map<String, Value>) -> bool {
    for (k, querido) in ler_filtro(json) {
        let tem = valor_para_texto_filtro(dados.get(&k)).to_lowercase();
        let q = querido.to_lowercase();
        if let Some(pref) = q.strip_suffix('*') {
            if !tem.starts_with(pref) {
                return false;
            }
        } else if tem != q {
            return false;
        }
    }
    true
}

/// Extrai o ID numérico da entrega quando o filtro aponta para uma entrega concreta
/// (sem coringa `*`), por exemplo `{"entrega": "2069"}` ou `{"entrega": 2069}`.
pub fn entrega_no_filtro(filtro_json: &str) -> Option<i64> {
    let mapa = ler_filtro(filtro_json);
    let val = mapa.get("entrega")?.trim();
    if val.is_empty() || val.ends_with('*') {
        return None;
    }
    let id = val.parse::<i64>().ok()?;
    (id > 0).then_some(id)
}

/// Decide se uma rotina armada (`padrao`, `filtro_json`) deve acordar para o evento (`nome`, `dados`).
///
/// Além do casamento normal (`bate && filtro_bate`), uma rotina que espera especificamente
/// `entrega.no_ar` de uma entrega concreta (`{"entrega": N}`) também acorda quando essa mesma
/// entrega entra em `entrega.retirada`, porque ela nunca mais chegará a `no_ar` e a conversa
/// não pode ficar presa esperando (casos #905 e #2069).
pub fn rotina_acorda_para_evento(
    padrao: &str,
    filtro_json: &str,
    nome: &str,
    dados: &Map<String, Value>,
) -> bool {
    if !filtro_bate(filtro_json, dados) {
        return false;
    }
    if bate(padrao, nome) {
        return true;
    }
    padrao == "entrega.no_ar"
        && nome == "entrega.retirada"
        && entrega_no_filtro(filtro_json).is_some()
}

fn estado_subida_do_detalhe(acao: &str, detalhe: &str, estado_atual: &str) -> Option<&'static str> {
    match acao {
        "entrega-no-ar" => Some("no_ar"),
        "entrega-dispensar" => Some("retirada"),
        "subida-falhou" => Some("falhou"),
        "subida" | "subida-release" => {
            let d = detalhe.trim();
            for est in ["no_ar", "falhou", "retirada"] {
                if d == est
                    || d.strip_prefix(est).is_some_and(|resto| {
                        resto.starts_with(' ') || resto.starts_with('·') || resto.starts_with(':')
                    })
                {
                    return Some(est);
                }
            }
            match estado_atual {
                "no_ar" => Some("no_ar"),
                "falhou" => Some("falhou"),
                "retirada" => Some("retirada"),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Evento de domínio traduzido a partir de uma linha da tabela `registro`, pronto para emissão.
#[derive(Debug, Clone, PartialEq)]
pub struct EventoTraduzido {
    pub nome: String,
    pub dados: Value,
    pub conversa_id: Option<i64>,
}

/// Estado persistido em `servico_meta` para o leitor periódico de `registro`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorRegistroEventos {
    pub ultimo_id: i64,
    pub agendado_id_desde: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrigemEvento {
    App,
    Externo,
    Webhook,
}

impl OrigemEvento {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Externo => "externo",
            Self::Webhook => "webhook",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventoEmitido {
    pub id: i64,
    pub email: String,
    pub nome: String,
    pub dados: Map<String, Value>,
    pub em: i64,
    pub conversa_id: Option<i64>,
    pub origem: String,
    pub disparos: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoEventos {
    pub ultimo: i64,
    pub em: i64,
}

pub type OuvinteEvento =
    Arc<dyn Fn(EventoEmitido) -> Pin<Box<dyn Future<Output = i64> + Send>> + Send + Sync + 'static>;

/// Serviço de eventos operando sobre os dois bancos do split (`nucleo.db` + `eventos.db`).
pub struct ServicoEventos {
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    ouvintes: Vec<OuvinteEvento>,
    ultima_limpeza_ms: i64,
}

impl ServicoEventos {
    pub fn novo(pool_nucleo: SqlitePool, pool_eventos: SqlitePool) -> Self {
        Self {
            pool_nucleo,
            pool_eventos,
            ouvintes: Vec::new(),
            ultima_limpeza_ms: 0,
        }
    }

    pub fn ouvir(&mut self, fn_ouvinte: OuvinteEvento) {
        self.ouvintes.push(fn_ouvinte);
    }

    async fn slug_funcionario(&self, id: Option<i64>) -> String {
        let Some(fid) = id else {
            return String::new();
        };
        if fid <= 0 {
            return String::new();
        }
        sqlx::query_scalar::<_, String>("SELECT slug FROM funcionarios WHERE id = ?")
            .bind(fid)
            .fetch_optional(&self.pool_nucleo)
            .await
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    pub async fn disparos_na_ultima_hora(&self, agendado_id: i64, agora_ms: i64) -> i64 {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM registro WHERE acao = 'agendado-mandado' AND alvo = ? AND em >= ?",
        )
        .bind(agendado_id.to_string())
        .bind(agora_ms - 60 * MIN_MS)
        .fetch_one(&self.pool_eventos)
        .await
        .unwrap_or(0)
    }

    /// Grava o evento em `eventos.db`, acorda rotinas por evento compatíveis em `nucleo.db`
    /// e notifica ouvintes registrados.
    pub async fn emitir(
        &self,
        email: &str,
        nome: &str,
        cru: &Value,
        conversa_id: Option<i64>,
        origem: OrigemEvento,
        agora_ms: i64,
    ) -> Result<Option<EventoEmitido>, Recusa> {
        if email.is_empty() || !nome_evento_valido(nome) {
            return Ok(None);
        }
        let dados = achatar(cru);
        let dados_json = serde_json::to_string(&Value::Object(dados.clone())).map_err(|e| {
            Recusa::erro_interno(format!("falha ao serializar dados do evento: {e}"))
        })?;

        let ev_id: i64 = sqlx::query_scalar(
            "INSERT INTO eventos (email, nome, dados, origem, conversa_id, disparos, em) \
             VALUES (?, ?, ?, ?, ?, 0, ?) RETURNING id",
        )
        .bind(email)
        .bind(nome)
        .bind(&dados_json)
        .bind(origem.as_str())
        .bind(conversa_id)
        .bind(agora_ms)
        .fetch_one(&self.pool_eventos)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao gravar evento {nome}: {e}")))?;

        let rotinas = sqlx::query(
            "SELECT id, conversa_id, estado, evento, evento_filtro, evento_espera_min, ultimo_em \
             FROM agendados \
             WHERE email = ? AND evento != '' AND estado IN ('armado', 'agendado', 'mandando')",
        )
        .bind(email)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao buscar rotinas por evento: {e}")))?;

        let mut disparos: i64 = 0;
        for row in rotinas {
            let id: i64 = row
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let rot_conv: Option<i64> = row
                .try_get("conversa_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let estado: String = row
                .try_get("estado")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let padrao: String = row
                .try_get("evento")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let filtro_json: String = row
                .try_get("evento_filtro")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let espera_min: i64 = row
                .try_get("evento_espera_min")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ultimo_em: Option<i64> = row
                .try_get("ultimo_em")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            if !rotina_acorda_para_evento(&padrao, &filtro_json, nome, &dados) {
                continue;
            }
            if let (Some(a_conv), Some(ev_conv)) = (rot_conv, conversa_id)
                && a_conv > 0
                && a_conv == ev_conv
            {
                continue;
            }
            let em_espera = ultimo_em
                .is_some_and(|u| u > 0 && espera_min > 0 && agora_ms - u < espera_min * MIN_MS);
            if estado != "armado"
                || em_espera
                || self.disparos_na_ultima_hora(id, agora_ms).await >= MAX_DISPAROS_HORA
            {
                let _ = sqlx::query(
                    "UPDATE agendados SET evento_pulados = evento_pulados + 1 WHERE id = ?",
                )
                .bind(id)
                .execute(&self.pool_nucleo)
                .await;
                continue;
            }
            let payload_ev = serde_json::json!({
                "id": ev_id,
                "nome": nome,
                "em": agora_ms,
                "dados": Value::Object(dados.clone()),
            });
            let payload_str = payload_ev.to_string();
            let res = sqlx::query(
                "UPDATE agendados \
                 SET estado = 'agendado', quando = ?, evento_dados = ?, atualizado_em = ? \
                 WHERE id = ? AND estado = 'armado'",
            )
            .bind(agora_ms)
            .bind(&payload_str)
            .bind(agora_ms)
            .bind(id)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao disparar rotina {id}: {e}")))?;
            if res.rows_affected() > 0 {
                disparos += 1;
            }
        }

        let emitido = EventoEmitido {
            id: ev_id,
            email: email.to_owned(),
            nome: nome.to_owned(),
            dados,
            em: agora_ms,
            conversa_id,
            origem: origem.as_str().to_owned(),
            disparos,
        };
        for ouvinte in &self.ouvintes {
            disparos += ouvinte(emitido.clone()).await;
        }
        if disparos > 0 {
            sqlx::query("UPDATE eventos SET disparos = ? WHERE id = ?")
                .bind(disparos)
                .bind(ev_id)
                .execute(&self.pool_eventos)
                .await
                .map_err(|e| {
                    Recusa::erro_interno(format!("falha ao atualizar disparos do evento: {e}"))
                })?;
        }
        Ok(Some(EventoEmitido {
            disparos,
            ..emitido
        }))
    }

    /// Normaliza e emite um evento de fonte externa (sempre sob o namespace `externo.`).
    pub async fn emitir_externo(
        &self,
        email: &str,
        nome_cru: &str,
        dados: &Value,
        agora_ms: i64,
    ) -> Result<EventoEmitido, Recusa> {
        let limpo = nome_cru.trim().to_lowercase();
        if limpo.len() > 90 {
            return Err(Recusa::entrada_invalida(
                "Nome de evento inválido: longo demais.",
            ));
        }
        let nome = if limpo.starts_with("externo.") {
            limpo
        } else {
            format!("externo.{limpo}")
        };
        if !nome_evento_valido(&nome) {
            return Err(Recusa::entrada_invalida(
                "Nome de evento inválido: letras minúsculas, números, ponto e hífen (ex.: pedido-novo).",
            ));
        }
        self.emitir(email, &nome, dados, None, OrigemEvento::Externo, agora_ms)
            .await?
            .ok_or_else(|| Recusa::entrada_invalida("Nome de evento inválido."))
    }

    /// Procura uma entrega substituta ativa ou já no ar do mesmo `(email, produto, branch)`
    /// para enriquecer eventos `entrega.retirada` quando a entrega foi refeita com outro número.
    pub async fn buscar_entrega_substituta(
        &self,
        email: &str,
        produto: &str,
        branch: &str,
        entrega_id: i64,
    ) -> Option<(i64, String)> {
        if email.is_empty() || produto.is_empty() || branch.is_empty() {
            return None;
        }
        let row = sqlx::query(
            "SELECT id, estado FROM entregas \
             WHERE email = ? AND produto = ? AND branch = ? AND id != ? AND estado != 'retirada' \
             ORDER BY CASE estado \
                        WHEN 'no_ar' THEN 0 \
                        WHEN 'subindo' THEN 1 \
                        WHEN 'aprovada' THEN 2 \
                        WHEN 'pronta' THEN 3 \
                        WHEN 'falhou' THEN 4 \
                        ELSE 5 \
                      END ASC, id DESC \
             LIMIT 1",
        )
        .bind(email)
        .bind(produto)
        .bind(branch)
        .bind(entrega_id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .ok()
        .flatten()?;
        let sub_id: i64 = row.try_get("id").ok()?;
        let sub_estado: String = row.try_get("estado").ok()?;
        (sub_id > 0).then_some((sub_id, sub_estado))
    }

    /// Traduz uma ação gravada na tabela `registro` nos eventos de domínio correspondentes
    /// (sem emiti-los ainda).
    pub async fn traduzir_acao(
        &self,
        email: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
    ) -> Result<Vec<EventoTraduzido>, Recusa> {
        let id: i64 = alvo.trim().parse().unwrap_or(0);
        match acao {
            "entregue" if id > 0 => {
                let row = sqlx::query(
                    "SELECT id, origem, conversa_id, area, funcionario_id FROM itens WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if let Some(r) = row {
                    let origem: String = r
                        .try_get("origem")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    if origem != "rotina" {
                        let conv: Option<i64> = r
                            .try_get("conversa_id")
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        let area: String = r
                            .try_get("area")
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        let fid: Option<i64> = r
                            .try_get("funcionario_id")
                            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                        let slug = self.slug_funcionario(fid).await;
                        return Ok(vec![EventoTraduzido {
                            nome: "pedido.entregue".to_owned(),
                            dados: serde_json::json!({
                                "pedido": id,
                                "conversa": conv,
                                "area": area,
                                "funcionario": slug,
                            }),
                            conversa_id: conv,
                        }]);
                    }
                }
            }
            "duvida" | "resposta" if id > 0 => {
                let row =
                    sqlx::query("SELECT id, conversa_id, origem, titulo FROM duvidas WHERE id = ?")
                        .bind(id)
                        .fetch_optional(&self.pool_nucleo)
                        .await
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if let Some(r) = row {
                    let conv: Option<i64> = r
                        .try_get("conversa_id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let orig: String = r
                        .try_get("origem")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let titulo: String = r
                        .try_get("titulo")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let nome_ev = if acao == "duvida" {
                        "duvida.aberta"
                    } else {
                        "duvida.respondida"
                    };
                    let conv_opt = conv.filter(|&c| c > 0);
                    return Ok(vec![EventoTraduzido {
                        nome: nome_ev.to_owned(),
                        dados: serde_json::json!({
                            "duvida": id,
                            "conversa": conv_opt,
                            "origem": if orig.is_empty() { "conversa" } else { &orig },
                            "titulo": titulo,
                        }),
                        conversa_id: conv_opt,
                    }]);
                }
            }
            "entrega" | "aprovar" | "aprovar-auto" | "subida" | "subida-release"
            | "subida-falhou" | "entrega-no-ar" | "entrega-dispensar"
                if id > 0 =>
            {
                let row = sqlx::query(
                    "SELECT id, produto, branch, sha, conversa_id, estado FROM entregas WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if let Some(r) = row {
                    let produto: String = r
                        .try_get("produto")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let branch: String = r
                        .try_get("branch")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let sha: String = r
                        .try_get("sha")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let conv: i64 = r
                        .try_get("conversa_id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let estado: String = r
                        .try_get("estado")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let sha_curto = cortar_chars(&sha, 12, false);
                    match acao {
                        "entrega" => {
                            return Ok(vec![EventoTraduzido {
                                nome: "entrega.declarada".to_owned(),
                                dados: serde_json::json!({
                                    "entrega": id,
                                    "produto": produto,
                                    "branch": branch,
                                    "sha": sha_curto,
                                    "conversa": conv,
                                }),
                                conversa_id: Some(conv),
                            }]);
                        }
                        "aprovar" | "aprovar-auto" => {
                            return Ok(vec![EventoTraduzido {
                                nome: "entrega.aprovada".to_owned(),
                                dados: serde_json::json!({
                                    "entrega": id,
                                    "produto": produto,
                                    "branch": branch,
                                    "sha": sha_curto,
                                    "conversa": conv,
                                    "auto": acao == "aprovar-auto",
                                }),
                                conversa_id: Some(conv),
                            }]);
                        }
                        _ => {
                            if let Some(est_ev) = estado_subida_do_detalhe(acao, detalhe, &estado) {
                                let nome_ev = format!("entrega.{est_ev}");
                                let conv_origem = if acao == "subida" { Some(conv) } else { None };
                                let mut obj = Map::new();
                                obj.insert("entrega".to_owned(), Value::from(id));
                                obj.insert("produto".to_owned(), Value::from(produto.clone()));
                                obj.insert("branch".to_owned(), Value::from(branch.clone()));
                                obj.insert("sha".to_owned(), Value::from(sha_curto));
                                obj.insert("conversa".to_owned(), Value::from(conv));
                                if est_ev == "retirada"
                                    && let Some((sub_id, sub_estado)) = self
                                        .buscar_entrega_substituta(email, &produto, &branch, id)
                                        .await
                                {
                                    obj.insert("substituta".to_owned(), Value::from(sub_id));
                                    obj.insert(
                                        "substituta_estado".to_owned(),
                                        Value::from(sub_estado),
                                    );
                                }
                                return Ok(vec![EventoTraduzido {
                                    nome: nome_ev,
                                    dados: Value::Object(obj),
                                    conversa_id: conv_origem,
                                }]);
                            }
                        }
                    }
                }
            }
            "subida-lote-falhou" if id > 0 => {
                let rows = sqlx::query(
                    "SELECT id, produto, branch, sha, conversa_id \
                     FROM entregas \
                     WHERE email = ? AND lote = ? AND estado = 'falhou' \
                     ORDER BY id ASC",
                )
                .bind(email)
                .bind(id)
                .fetch_all(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let mut saida = Vec::with_capacity(rows.len());
                for r in rows {
                    let eid: i64 = r
                        .try_get("id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let produto: String = r
                        .try_get("produto")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let branch: String = r
                        .try_get("branch")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let sha: String = r
                        .try_get("sha")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let conv: i64 = r
                        .try_get("conversa_id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    saida.push(EventoTraduzido {
                        nome: "entrega.falhou".to_owned(),
                        dados: serde_json::json!({
                            "entrega": eid,
                            "produto": produto,
                            "branch": branch,
                            "sha": cortar_chars(&sha, 12, false),
                            "conversa": conv,
                        }),
                        conversa_id: None,
                    });
                }
                return Ok(saida);
            }
            "revisao-aprovado" | "revisao-ajustes" | "revisao-bloqueado" if id > 0 => {
                let sufixo = acao.strip_prefix("revisao-").unwrap_or("");
                let row = sqlx::query(
                    "SELECT id, produto, branch, sha, conversa_id FROM entregas WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if let Some(r) = row {
                    let produto: String = r
                        .try_get("produto")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let branch: String = r
                        .try_get("branch")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let sha: String = r
                        .try_get("sha")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let conv: i64 = r
                        .try_get("conversa_id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    return Ok(vec![EventoTraduzido {
                        nome: format!("revisao.{sufixo}"),
                        dados: serde_json::json!({
                            "entrega": id,
                            "produto": produto,
                            "branch": branch,
                            "sha": cortar_chars(&sha, 12, false),
                            "conversa": conv,
                        }),
                        conversa_id: None,
                    }]);
                }
            }
            "atualizar" if id > 0 && matches!(detalhe, "concluida" | "esperando") => {
                let row = sqlx::query(
                    "SELECT id, area, titulo, funcionario_id FROM conversas WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if let Some(r) = row {
                    let area: String = r
                        .try_get("area")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let titulo: String = r
                        .try_get("titulo")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let fid: Option<i64> = r
                        .try_get("funcionario_id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let slug = self.slug_funcionario(fid).await;
                    return Ok(vec![EventoTraduzido {
                        nome: format!("conversa.{detalhe}"),
                        dados: serde_json::json!({
                            "conversa": id,
                            "area": area,
                            "titulo": titulo,
                            "funcionario": slug,
                        }),
                        conversa_id: Some(id),
                    }]);
                }
            }
            "troca-modelo" if id > 0 => {
                let row = sqlx::query(
                    "SELECT id, area, titulo, funcionario_id, agente, modelo_atual FROM conversas WHERE id = ?",
                )
                .bind(id)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if let Some(r) = row {
                    let area: String = r
                        .try_get("area")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let titulo: String = r
                        .try_get("titulo")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let fid: Option<i64> = r
                        .try_get("funcionario_id")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let agente: String = r
                        .try_get("agente")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let modelo: String = r
                        .try_get("modelo_atual")
                        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                    let slug = self.slug_funcionario(fid).await;
                    return Ok(vec![EventoTraduzido {
                        nome: "conversa.troca".to_owned(),
                        dados: serde_json::json!({
                            "conversa": id,
                            "area": area,
                            "titulo": titulo,
                            "funcionario": slug,
                            "agente": agente,
                            "modelo": modelo,
                        }),
                        conversa_id: Some(id),
                    }]);
                }
            }
            "memoria-disputa" if id > 0 => {
                return Ok(vec![EventoTraduzido {
                    nome: "memoria.disputa".to_owned(),
                    dados: serde_json::json!({ "memoria": id }),
                    conversa_id: None,
                }]);
            }
            "rotina-suspensa" => {
                return Ok(vec![EventoTraduzido {
                    nome: "rotina.suspensa".to_owned(),
                    dados: serde_json::json!({ "rotina": alvo, "motivo": detalhe }),
                    conversa_id: None,
                }]);
            }
            "computador-site-criar" | "site-criar" => {
                return Ok(vec![EventoTraduzido {
                    nome: "computador.site_criado".to_owned(),
                    dados: serde_json::json!({ "site": alvo, "detalhe": detalhe }),
                    conversa_id: None,
                }]);
            }
            "computador-cookies" => {
                return Ok(vec![EventoTraduzido {
                    nome: "computador.cookies_importados".to_owned(),
                    dados: serde_json::json!({ "computador": alvo, "detalhe": detalhe }),
                    conversa_id: None,
                }]);
            }
            _ => {}
        }
        Ok(Vec::new())
    }

    /// Emite eventos traduzidos de uma linha de `registro` (`registro_id`) de forma idempotente e
    /// segura contra queda entre leitura, disparo de `agendados` e gravação do cursor em
    /// `servico_meta` (`nucleo.db`):
    ///
    /// - Se `servico_meta[chave_cursor].ultimo_id >= registro_id`, retorna vazio sem duplicar.
    /// - Dedup em `eventos.db` por `registro_id` (e `entrega`, quando houver): se a linha já
    ///   existe em `eventos` com `disparos > 0`, não dispara novamente; se existe com `disparos == 0`
    ///   (queda entre `eventos.db` e `nucleo.db`), reutiliza o `ev_id` sem duplicar a linha.
    /// - Acorda os `agendados` elegíveis e avança `servico_meta[chave_cursor]` na **mesma**
    ///   transação `BEGIN IMMEDIATE` de `nucleo.db`.
    pub async fn emitir_do_registro(
        &self,
        chave_cursor: &str,
        registro_id: i64,
        agendado_id_desde: i64,
        email: &str,
        traduzidos: &[EventoTraduzido],
        agora_ms: i64,
    ) -> Result<Vec<EventoEmitido>, Recusa> {
        let atual_json: Option<String> =
            sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
                .bind(chave_cursor)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(format!("ler cursor de eventos: {e}")))?;
        if let Some(ref js) = atual_json
            && let Ok(cur) = serde_json::from_str::<CursorRegistroEventos>(js)
            && cur.ultimo_id >= registro_id
        {
            return Ok(Vec::new());
        }

        let validos: Vec<&EventoTraduzido> = traduzidos
            .iter()
            .filter(|ev| !email.is_empty() && nome_evento_valido(&ev.nome))
            .collect();

        // 1. Grava ou reutiliza cada evento em `eventos.db`, deduplicando por `registro_id`.
        struct Preparado {
            ev_id: i64,
            nome: String,
            dados: Map<String, Value>,
            conversa_id: Option<i64>,
            ja_disparou: bool,
        }
        let mut preparados = Vec::with_capacity(validos.len());
        for ev in validos {
            let mut dados = achatar(&ev.dados);
            if dados.len() < MAX_CAMPOS_DADOS {
                dados.insert("registro_id".to_owned(), Value::from(registro_id));
            }
            let entrega_opt = dados.get("entrega").and_then(Value::as_i64);
            let existente: Option<(i64, i64)> = if let Some(eid) = entrega_opt {
                sqlx::query_as(
                    "SELECT id, disparos FROM eventos \
                     WHERE email = ?1 AND nome = ?2 AND origem = 'app' \
                       AND json_extract(dados, '$.registro_id') = ?3 \
                       AND json_extract(dados, '$.entrega') = ?4 \
                     ORDER BY id DESC LIMIT 1",
                )
                .bind(email)
                .bind(&ev.nome)
                .bind(registro_id)
                .bind(eid)
                .fetch_optional(&self.pool_eventos)
                .await
                .map_err(|e| Recusa::erro_interno(format!("dedup evento {}: {e}", ev.nome)))?
            } else {
                sqlx::query_as(
                    "SELECT id, disparos FROM eventos \
                     WHERE email = ?1 AND nome = ?2 AND origem = 'app' \
                       AND json_extract(dados, '$.registro_id') = ?3 \
                     ORDER BY id DESC LIMIT 1",
                )
                .bind(email)
                .bind(&ev.nome)
                .bind(registro_id)
                .fetch_optional(&self.pool_eventos)
                .await
                .map_err(|e| Recusa::erro_interno(format!("dedup evento {}: {e}", ev.nome)))?
            };

            let (ev_id, ja_disparou) = match existente {
                Some((id_ja, disp_ja)) => (id_ja, disp_ja > 0),
                None => {
                    let dados_json =
                        serde_json::to_string(&Value::Object(dados.clone())).map_err(|e| {
                            Recusa::erro_interno(format!("falha ao serializar dados do evento: {e}"))
                        })?;
                    let novo_id: i64 = sqlx::query_scalar(
                        "INSERT INTO eventos (email, nome, dados, origem, conversa_id, disparos, em) \
                         VALUES (?, ?, ?, 'app', ?, 0, ?) RETURNING id",
                    )
                    .bind(email)
                    .bind(&ev.nome)
                    .bind(&dados_json)
                    .bind(ev.conversa_id)
                    .bind(agora_ms)
                    .fetch_one(&self.pool_eventos)
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!("falha ao gravar evento {}: {e}", ev.nome))
                    })?;
                    (novo_id, false)
                }
            };
            preparados.push(Preparado {
                ev_id,
                nome: ev.nome.clone(),
                dados,
                conversa_id: ev.conversa_id,
                ja_disparou,
            });
        }

        // 2. Pré-consulta do limite/hora em `eventos.db` fora da transação de escrita em `nucleo.db`.
        let mut disparos_hora: HashMap<i64, i64> = HashMap::new();
        if preparados.iter().any(|p| !p.ja_disparou) {
            let rotinas_pre = sqlx::query(
                "SELECT id, conversa_id, evento, evento_filtro \
                 FROM agendados \
                 WHERE email = ? AND evento != '' AND estado IN ('armado', 'agendado', 'mandando')",
            )
            .bind(email)
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao buscar rotinas por evento: {e}")))?;

            for row in rotinas_pre {
                let id: i64 = row
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let rot_conv: Option<i64> = row
                    .try_get("conversa_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let padrao: String = row
                    .try_get("evento")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let filtro_json: String = row
                    .try_get("evento_filtro")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let interessa = preparados.iter().any(|p| {
                    if p.ja_disparou
                        || !rotina_acorda_para_evento(&padrao, &filtro_json, &p.nome, &p.dados)
                    {
                        return false;
                    }
                    !matches!((rot_conv, p.conversa_id), (Some(a), Some(e)) if a > 0 && a == e)
                });
                if interessa && !disparos_hora.contains_key(&id) {
                    let n = self.disparos_na_ultima_hora(id, agora_ms).await;
                    disparos_hora.insert(id, n);
                }
            }
        }

        // 3. Transação atômica em `nucleo.db`: verifica cursor, acorda `agendados` e grava novo cursor.
        let mut tx = self
            .pool_nucleo
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| Recusa::erro_interno(format!("iniciar tx eventos_do_registro: {e}")))?;

        let cur_tx_json: Option<String> =
            sqlx::query_scalar("SELECT valor_json FROM servico_meta WHERE chave = ?1")
                .bind(chave_cursor)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(format!("ler cursor na tx: {e}")))?;
        let mut desde_final = agendado_id_desde;
        if let Some(ref js) = cur_tx_json
            && let Ok(cur) = serde_json::from_str::<CursorRegistroEventos>(js)
        {
            if cur.ultimo_id >= registro_id {
                let _ = tx.commit().await;
                return Ok(Vec::new());
            }
            desde_final = cur.agendado_id_desde;
        }

        let mut emitidos: Vec<EventoEmitido> = Vec::with_capacity(preparados.len());
        for p in preparados {
            if p.ja_disparou {
                continue;
            }
            let rotinas = sqlx::query(
                "SELECT id, conversa_id, estado, evento, evento_filtro, evento_espera_min, ultimo_em \
                 FROM agendados \
                 WHERE email = ? AND evento != '' AND estado IN ('armado', 'agendado', 'mandando')",
            )
            .bind(email)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| {
                Recusa::erro_interno(format!("falha ao buscar rotinas por evento na tx: {e}"))
            })?;

            let mut disparos: i64 = 0;
            for row in rotinas {
                let id: i64 = row
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let rot_conv: Option<i64> = row
                    .try_get("conversa_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let estado: String = row
                    .try_get("estado")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let padrao: String = row
                    .try_get("evento")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let filtro_json: String = row
                    .try_get("evento_filtro")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let espera_min: i64 = row
                    .try_get("evento_espera_min")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let ultimo_em: Option<i64> = row
                    .try_get("ultimo_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;

                if !rotina_acorda_para_evento(&padrao, &filtro_json, &p.nome, &p.dados) {
                    continue;
                }
                if let (Some(a_conv), Some(ev_conv)) = (rot_conv, p.conversa_id)
                    && a_conv > 0
                    && a_conv == ev_conv
                {
                    continue;
                }
                let em_espera = ultimo_em.is_some_and(|u| {
                    u > 0 && espera_min > 0 && agora_ms - u < espera_min * MIN_MS
                });
                let ja_na_hora = disparos_hora.get(&id).copied().unwrap_or(0);
                if estado != "armado" || em_espera || ja_na_hora >= MAX_DISPAROS_HORA {
                    let _ = sqlx::query(
                        "UPDATE agendados SET evento_pulados = evento_pulados + 1 WHERE id = ?",
                    )
                    .bind(id)
                    .execute(&mut *tx)
                    .await;
                    continue;
                }
                let payload_ev = serde_json::json!({
                    "id": p.ev_id,
                    "nome": p.nome,
                    "em": agora_ms,
                    "dados": Value::Object(p.dados.clone()),
                });
                let payload_str = payload_ev.to_string();
                let res = sqlx::query(
                    "UPDATE agendados \
                     SET estado = 'agendado', quando = ?, evento_dados = ?, atualizado_em = ? \
                     WHERE id = ? AND estado = 'armado'",
                )
                .bind(agora_ms)
                .bind(&payload_str)
                .bind(agora_ms)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao disparar rotina {id}: {e}")))?;
                if res.rows_affected() > 0 {
                    disparos += 1;
                    if let Some(c) = disparos_hora.get_mut(&id) {
                        *c += 1;
                    }
                }
            }

            emitidos.push(EventoEmitido {
                id: p.ev_id,
                email: email.to_owned(),
                nome: p.nome,
                dados: p.dados,
                em: agora_ms,
                conversa_id: p.conversa_id,
                origem: OrigemEvento::App.as_str().to_owned(),
                disparos,
            });
        }

        let novo_cursor = CursorRegistroEventos {
            ultimo_id: registro_id,
            agendado_id_desde: desde_final,
        };
        let novo_json = serde_json::to_string(&novo_cursor)
            .map_err(|e| Recusa::erro_interno(format!("serializar cursor de eventos: {e}")))?;
        sqlx::query(
            "INSERT INTO servico_meta (chave, valor_json, atualizado_em) VALUES (?1, ?2, ?3) \
             ON CONFLICT(chave) DO UPDATE SET valor_json = excluded.valor_json, atualizado_em = excluded.atualizado_em",
        )
        .bind(chave_cursor)
        .bind(&novo_json)
        .bind(agora_ms / 1_000)
        .execute(&mut *tx)
        .await
        .map_err(|e| Recusa::erro_interno(format!("gravar cursor de eventos: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| Recusa::erro_interno(format!("commitar tx eventos_do_registro: {e}")))?;

        // 4. Notifica ouvintes registrados e atualiza contagem de disparos em `eventos.db`.
        for ev in &mut emitidos {
            for ouvinte in &self.ouvintes {
                ev.disparos += ouvinte(ev.clone()).await;
            }
            if ev.disparos > 0 {
                sqlx::query("UPDATE eventos SET disparos = ? WHERE id = ?")
                    .bind(ev.disparos)
                    .bind(ev.id)
                    .execute(&self.pool_eventos)
                    .await
                    .map_err(|e| {
                        Recusa::erro_interno(format!("falha ao atualizar disparos do evento: {e}"))
                    })?;
            }
        }
        Ok(emitidos)
    }

    /// Traduz uma ação gravada no registro de auditoria para o evento de domínio correspondente.
    pub async fn da_acao(
        &self,
        email: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_ms: i64,
    ) -> Result<Option<EventoEmitido>, Recusa> {
        let traduzidos = self.traduzir_acao(email, acao, alvo, detalhe).await?;
        let mut ultimo = None;
        for ev in traduzidos {
            if let Some(em) = self
                .emitir(
                    email,
                    &ev.nome,
                    &ev.dados,
                    ev.conversa_id,
                    OrigemEvento::App,
                    agora_ms,
                )
                .await?
            {
                ultimo = Some(em);
            }
        }
        Ok(ultimo)
    }

    pub async fn listar_recentes(
        &self,
        email: &str,
        limite: i64,
    ) -> Result<Vec<EventoEmitido>, Recusa> {
        let lim = limite.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT id, email, nome, dados, origem, conversa_id, disparos, em \
             FROM eventos WHERE email = ? ORDER BY id DESC LIMIT ?",
        )
        .bind(email)
        .bind(lim)
        .fetch_all(&self.pool_eventos)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao listar eventos: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let dados_str: String = r
                .try_get("dados")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let val: Value = serde_json::from_str(&dados_str).unwrap_or(Value::Null);
            out.push(EventoEmitido {
                id: r
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                email: r
                    .try_get("email")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                nome: r
                    .try_get("nome")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                dados: achatar(&val),
                origem: r
                    .try_get("origem")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                conversa_id: r
                    .try_get("conversa_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                disparos: r
                    .try_get("disparos")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                em: r
                    .try_get("em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
            });
        }
        Ok(out)
    }

    pub async fn resumo(&self, email: &str) -> Result<ResumoEventos, Recusa> {
        let row =
            sqlx::query("SELECT id, em FROM eventos WHERE email = ? ORDER BY id DESC LIMIT 1")
                .bind(email)
                .fetch_optional(&self.pool_eventos)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao resumir eventos: {e}")))?;
        match row {
            Some(r) => Ok(ResumoEventos {
                ultimo: r
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                em: r
                    .try_get("em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
            }),
            None => Ok(ResumoEventos { ultimo: 0, em: 0 }),
        }
    }

    /// Remove eventos com mais de 7 dias e mantém no máximo `MAX_EVENTOS_POR_PESSOA` por pessoa.
    pub async fn limpar(&mut self, agora_ms: i64, forcar: bool) -> Result<u64, Recusa> {
        if !forcar && agora_ms - self.ultima_limpeza_ms < 3_600_000 {
            return Ok(0);
        }
        self.ultima_limpeza_ms = agora_ms;
        let mut removidos = sqlx::query("DELETE FROM eventos WHERE em < ?")
            .bind(agora_ms - GUARDA_EVENTOS_MS)
            .execute(&self.pool_eventos)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao podar eventos antigos: {e}")))?
            .rows_affected();

        let grupos = sqlx::query("SELECT email, COUNT(*) AS n FROM eventos GROUP BY email")
            .fetch_all(&self.pool_eventos)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        for g in grupos {
            let email: String = g
                .try_get("email")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let n: i64 = g
                .try_get("n")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if n <= MAX_EVENTOS_POR_PESSOA {
                continue;
            }
            let corte: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM eventos WHERE email = ? ORDER BY id DESC LIMIT 1 OFFSET ?",
            )
            .bind(&email)
            .bind(MAX_EVENTOS_POR_PESSOA)
            .fetch_optional(&self.pool_eventos)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if let Some(id_corte) = corte {
                removidos += sqlx::query("DELETE FROM eventos WHERE email = ? AND id <= ?")
                    .bind(&email)
                    .bind(id_corte)
                    .execute(&self.pool_eventos)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
                    .rows_affected();
            }
        }
        Ok(removidos)
    }
}
