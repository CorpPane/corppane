//! Núcleo puro e determinístico das regras do Orquestrador:
//! - Helpers (`R01..R03`): `trecho_do_pedido`, `marca_do_item_vista`, `normalizar_spec_tarefa`,
//!   `validar_modelo_tarefa`, `validar_esforco_tarefa`;
//! - Permissões (`permissao_de`, `modos_da_permissao`, `aviso_do_modo`, P10 limpo);
//! - Reabertura de conversa (`R15`): `avaliar_reabertura_conversa`;
//! - Estado de delegados (`equipe-conversa.ts`, snake_case);
//! - Regras puras de `estado()`: `subiu_virtual` (`S04`), `eh_interna` (`S05`), `espera_por_ti`
//!   (`S06`), `sem_declarar` (`S07`), `entrega_parou` (`S08`), os **17 ramos** de `montar_fluxo_item`
//!   (`S10`) e grafo de colisões de escopo com BFS 16 nós e redação alheia (`S12`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use nucleo_arquivos_eventos::escopo::{
    ConversaEscopo, EscopoGuardado, colisao_entre, escopo_que_vale, texto_da_colisao,
};
use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_equipe::bastao::{
    ERRO_ESCOLHA_SERVIDOR, ESTADOS_TROCA_EM_ANDAMENTO, TIPOS_DELEGACAO_VIVA, ler_limite_bruto,
    limite_eh_definitivo, limite_eh_erro_explicito, retorno_esgotado, retorno_pede_servidor,
};
use nucleo_equipe::benchmarks::{
    catalogo_modelos_curado, com_agente_conhecido, normalizar_id_modelo,
};
use nucleo_mcp::pedido::{eh_cortesia_condicional, espera_eh_colega, extrair_pedido};
use nucleo_mcp::prompt::{ESFORCOS, esforco_ok, modelo_ok};
use nucleo_subir::release::ViaSubida;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const MAX_TEXTO: usize = 19_000;
pub const ANEXO_PEDIDO: &str = "pedido-completo.txt";
pub const ESPERA_NASCER_MS: i64 = 4 * 60_000;
pub const NASCENDO_VENCE_MS: i64 = 30 * 60_000;
pub const FOLGA_CONCLUIDA_MS: i64 = 5 * 60_000;
pub const POR_TI_SOLTA_MS: i64 = 3 * 86_400_000;
pub const TAREFA_FUNDO_MS: i64 = 3 * 3_600_000;
pub const SUBIR_SOLTA_MS: i64 = 7 * 86_400_000;
pub const DECLARANDO_MS: i64 = 15 * 60_000;
pub const PEDIR_DE_NOVO_MS: i64 = 60_000;
pub const RESERVA_DUVIDA_MS: i64 = 2 * 60_000;
pub const RECENTE_MS: i64 = 15 * 60_000;
/// : a resposta da pessoa a uma dúvida de conversa vale até o agente receber. O servidor
/// tenta entregá-la por um dia (não pelos 15 min de [`RECENTE_MS`] dos pedidos), para que uma
/// sessão parada, uma máquina fora ou um reinício não a percam calada.
pub const RECENTE_DUVIDA_MS: i64 = 86_400_000;
pub const REABRIR_MS: i64 = 2 * 3_600_000;
pub const TRAVADO_MS: i64 = 20 * 60_000;
pub const FOLGA_SEGUIU_MS: i64 = 60_000;
pub const JANELA_ATIVIDADE_MS: i64 = 30 * 60_000;
pub const EXECUTOR_LENTO_MS: i64 = 3 * 60_000;
pub const MAX_DUVIDAS_ABERTAS: usize = 20;
pub const MAX_ENTREGAS_ABERTAS: usize = 10;
pub const MAX_NO_LOTE: usize = 8;
pub const ESPERA_AUTO_MS: i64 = 2 * 60_000;
pub const ESPERA_JUNTAR_MS: i64 = 8 * 60_000;
pub const MARCA_REABERTO: &str = "destino reaberto";
pub const CONTEXTO_REABERTO: &str = "[Conversa reaberta]";
pub const MAX_COLISOES_POR_CONVERSA: usize = 5;
pub const MAX_ANCESTRAIS_ESCOPO: usize = 16;
pub const LIMITE_COBRANCAS_TRAVADA: u32 = 4;
pub const MAX_ANEXOS_ITEM: usize = 10;
pub const MAX_CONTEXTO_TELA_BYTES: usize = 32 * 1024;
pub const FUSO_EMPRESA_PADRAO: &str = "America/Sao_Paulo";
/// Modelo padrão do roteador da Caixa (#102380): Helium Low no Antigravity via `revisor.perguntar`.
pub const MODELO_ROTEADOR_PADRAO: &str = "antigravity/gemini-helium-low";

fn usize_eh_zero(n: &usize) -> bool {
    *n == 0
}

pub fn corta(s: &str, max_chars: usize) -> String {
    cortar_chars(s, max_chars, true)
}

fn formatar_milhar_pt_br(n: usize) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push('.');
        }
        out.push(b as char);
    }
    out
}

/// **R01:** Recorta o início de um pedido longo (UTF-8 seguro), recuando até fronteira de espaço
/// quando o último espaço fica após `80%` de `n`, e adiciona o aviso de `pedido-completo.txt`.
pub fn trecho_do_pedido(texto: &str, n: usize) -> String {
    let total_chars = texto.chars().count();
    let mut corte: String = texto.chars().take(n).collect();
    if total_chars > n {
        // Procura a posição (em chars) do último whitespace em `corte`
        let mut ultimo_esp_char: Option<usize> = None;
        let mut ultimo_esp_byte: Option<usize> = None;
        for (ci, (bi, ch)) in corte.char_indices().enumerate() {
            if ch.is_whitespace() {
                ultimo_esp_char = Some(ci);
                ultimo_esp_byte = Some(bi);
            }
        }
        if let (Some(esp_c), Some(esp_b)) = (ultimo_esp_char, ultimo_esp_byte)
            && (esp_c as f64) > (n as f64) * 0.8
        {
            corte.truncate(esp_b);
        }
    }
    let limpo = corte.trim_end();
    format!(
        "{limpo}\n\n[O pedido tem {} caracteres e não cabe numa mensagem: acima vai só o começo. O texto inteiro, sem corte, está no anexo {ANEXO_PEDIDO}. Leia o anexo antes de responder.]",
        formatar_milhar_pt_br(total_chars)
    )
}

/// **R02:** Extrai o timestamp de `conversas.vistas` para `item:{id}`, ou `0`.
pub fn marca_do_item_vista(vistas: &str, id: i64) -> i64 {
    if vistas.trim().is_empty() {
        return 0;
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(vistas) else {
        return 0;
    };
    let chave = format!("item:{id}");
    obj.get(&chave)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(0)
}

/// **R03:** Normaliza `agente/modelo` ou `modelo` aplicando `normalizar_id_modelo` à parte do modelo.
pub fn normalizar_spec_tarefa(v: &str) -> String {
    let s = v.trim();
    if let Some((ag, mod_part)) = s.split_once('/')
        && !ag.is_empty()
        && !mod_part.is_empty()
    {
        return format!("{ag}/{}", normalizar_id_modelo(Some(mod_part)));
    }
    normalizar_id_modelo(Some(s))
}

/// **R03:** Valida `modelo_tarefa` (vazio = padrão da conta, ou `modelo_ok` + `com_agente_conhecido`).
pub fn validar_modelo_tarefa(v: &str) -> Result<String, String> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    let norm = normalizar_spec_tarefa(s);
    if !modelo_ok(&norm) || !com_agente_conhecido(&norm) {
        return Err(
            "Modelo da tarefa inválido: use o nome do modelo, ou agente/modelo com um agente conhecido."
                .to_owned(),
        );
    }
    Ok(norm)
}

/// **R03:** Valida `esforco_tarefa` (vazio = padrão da conta, ou um dos `ESFORCOS`).
pub fn validar_esforco_tarefa(v: &str) -> Result<String, String> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if !esforco_ok(s) {
        return Err(format!(
            "Esforço inválido: use um de {}.",
            ESFORCOS.join(", ")
        ));
    }
    Ok(s.to_owned())
}

/// Valida o modelo do roteador (`jev`, nome de modelo Claude ou `agente/modelo` com agente conhecido).
pub fn validar_modelo_roteador(v: &str) -> Result<String, String> {
    let s = v.trim();
    if s.is_empty() {
        return Err("Modelo do roteador não pode ser vazio.".to_owned());
    }
    if s == "jev" {
        return Ok("jev".to_owned());
    }
    let norm = normalizar_spec_tarefa(s);
    if !modelo_ok(&norm) || !com_agente_conhecido(&norm) {
        return Err(
            "Modelo do roteador inválido: use jev, nome de modelo ou agente/modelo conhecido."
                .to_owned(),
        );
    }
    Ok(norm)
}

/// Opções de execução persistidas em `itens_opcoes` (v95) para entrega pela Caixa.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OpcoesExecucaoItem {
    #[serde(default)]
    pub anexos_ids: Vec<String>,
    #[serde(default)]
    pub no_id: Option<String>,
    #[serde(default)]
    pub pasta: Option<String>,
    #[serde(default)]
    pub conta_id: Option<String>,
    #[serde(default)]
    pub modo: Option<Value>,
    #[serde(default)]
    pub origem_entrada: Option<String>,
    #[serde(default)]
    pub auxiliado_por_ditado: bool,
    #[serde(default)]
    pub contexto_tela: Option<Value>,
}

impl OpcoesExecucaoItem {
    pub fn vazia(&self) -> bool {
        self.anexos_ids.is_empty()
            && self.no_id.is_none()
            && self.pasta.is_none()
            && self.conta_id.is_none()
            && self.modo.is_none()
            && self.origem_entrada.is_none()
            && !self.auxiliado_por_ditado
            && self.contexto_tela.is_none()
    }
}

pub fn validar_anexos_ids_item(ids: &[String]) -> Result<Vec<String>, String> {
    if ids.len() > MAX_ANEXOS_ITEM {
        return Err(format!(
            "anexos_ids deve ter no máximo {MAX_ANEXOS_ITEM} itens."
        ));
    }
    let mut out = Vec::with_capacity(ids.len());
    let mut vistos = HashSet::with_capacity(ids.len());
    for raw in ids {
        let s = raw.trim();
        if s.is_empty()
            || s.len() > 128
            || s.contains("..")
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("anexos_ids contém identificador inválido.".to_owned());
        }
        if !vistos.insert(s.to_owned()) {
            return Err("anexos_ids não pode conter identificadores duplicados.".to_owned());
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

pub fn validar_no_id_item(v: &str) -> Result<String, String> {
    let s = v.trim();
    let norm = s.strip_prefix("no:").unwrap_or(s).trim();
    if norm.is_empty() {
        return Ok(String::new());
    }
    if norm.len() > 128 || norm.contains("..") {
        return Err("no_id inválido.".to_owned());
    }
    if let Some(pc) = norm.strip_prefix("pc:") {
        if pc.is_empty() || pc.len() > 64 {
            return Err("Identificador de PC (pc:<id>) inválido.".to_owned());
        }
        if !pc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("Identificador de PC (pc:<id>) inválido.".to_owned());
        }
    } else if !norm
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("no_id inválido.".to_owned());
    }
    Ok(norm.to_owned())
}

pub fn validar_pasta_item(v: &str) -> Result<String, String> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 4096 || s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("pasta inválida.".to_owned());
    }
    for seg in s.split(['/', '\\']) {
        if seg == ".." {
            return Err("pasta não pode conter travessia ('..').".to_owned());
        }
    }
    Ok(s.to_owned())
}

pub fn validar_conta_id_item(v: &str) -> Result<String, String> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 128
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("conta_id inválido.".to_owned());
    }
    Ok(s.to_owned())
}

/// Traduz classe canônica ou apelido de permissão para a classe de modo do motor.
pub fn normalizar_classe_modo_item(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "planejamento" | "plano" | "plan" => Some("planejamento"),
        "pergunta_sempre" | "manual" | "ask" | "default" | "read-only" | "readonly" => {
            Some("pergunta_sempre")
        }
        "aceita_edicoes" | "edicoes" | "acceptedits" | "accept-edits" | "auto-edit" | "edits" => {
            Some("aceita_edicoes")
        }
        "automatico" | "auto" | "agent" => Some("automatico"),
        "sem_permissao" | "bypass" | "bypasspermissions" | "agent-full-access" | "yolo" => {
            Some("sem_permissao")
        }
        _ => None,
    }
}

pub fn validar_modo_item(v: &Value) -> Result<Option<Value>, String> {
    if v.is_null() {
        return Ok(None);
    }
    if let Some(s) = v.as_str() {
        let limpo = s.trim();
        if limpo.is_empty() {
            return Ok(None);
        }
        let Some(cls) = normalizar_classe_modo_item(limpo) else {
            return Err("modo inválido.".to_owned());
        };
        return Ok(Some(json!({ "classe": cls })));
    }
    let Some(obj) = v.as_object() else {
        return Err("modo deve ser string ou objeto JSON.".to_owned());
    };
    let cls_raw = obj
        .get("classe")
        .and_then(Value::as_str)
        .or_else(|| obj.get("id").and_then(Value::as_str))
        .ok_or_else(|| "modo exige campo 'classe' ou 'id' válido.".to_owned())?;
    let Some(cls) = normalizar_classe_modo_item(cls_raw) else {
        return Err("modo inválido.".to_owned());
    };
    let mut out = serde_json::Map::new();
    out.insert("classe".to_owned(), Value::String(cls.to_owned()));
    if let Some(id_val) = obj.get("id").and_then(Value::as_str).map(str::trim)
        && !id_val.is_empty()
        && id_val.len() <= 64
        && normalizar_classe_modo_item(id_val) == Some(cls)
    {
        out.insert("id".to_owned(), Value::String(id_val.to_owned()));
    }
    Ok(Some(Value::Object(out)))
}

/// Origens de entrada do contrato A4 (`OrigemEntradaA4`): a fila offline do cliente já mandava
/// `fila_offline` em `POST /api/orq/itens` antes de a Caixa guardar o campo, e segue aceita.
pub fn validar_origem_entrada_item(v: &str) -> Result<String, String> {
    let s = v.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    match s {
        "app" | "notificacao" | "fila_offline" | "ditado" | "compartilhar" | "externo" => {
            Ok(s.to_owned())
        }
        _ => Err(
            "origem_entrada inválida (use app, notificacao, fila_offline, ditado, compartilhar ou externo)."
                .to_owned(),
        ),
    }
}

pub fn validar_contexto_tela_item(v: &Value) -> Result<Option<Value>, String> {
    if v.is_null() {
        return Ok(None);
    }
    if !v.is_object() {
        return Err("contexto_tela deve ser um objeto JSON.".to_owned());
    }
    let serializado = serde_json::to_string(v)
        .map_err(|_| "contexto_tela não pôde ser serializado.".to_owned())?;
    if serializado.len() > MAX_CONTEXTO_TELA_BYTES {
        return Err("contexto_tela excede o limite de 32 KiB.".to_owned());
    }
    Ok(Some(v.clone()))
}

/// Converte `pessoas.permissao` (`manual | edicoes | plano | auto | bypass`) para a classe do motor.
pub fn classe_modo_da_permissao(perm: &str) -> &'static str {
    match permissao_de(Some(perm)) {
        "manual" => "pergunta_sempre",
        "edicoes" => "aceita_edicoes",
        "plano" => "planejamento",
        "auto" => "automatico",
        _ => "sem_permissao",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcaoValorNome {
    pub valor: String,
    pub nome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcaoPermissaoSaida {
    pub valor: String,
    pub nome: String,
    pub dica: String,
    pub pergunta: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcoesRoteadorSaida {
    pub modelos_roteador: Vec<OpcaoValorNome>,
    pub modelos_tarefa: Vec<OpcaoValorNome>,
    pub esforcos: Vec<OpcaoValorNome>,
    pub esforcos_por_agente: BTreeMap<String, Vec<String>>,
    pub permissoes: Vec<OpcaoPermissaoSaida>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoteadorEstadoSaida {
    pub ligado: bool,
    pub motivo: String,
    pub opcoes: OpcoesRoteadorSaida,
}

/// Monta o catálogo canônico de opções do roteador e da Caixa (`GET /api/orq/estado`).
pub fn opcoes_roteador_padrao() -> OpcoesRoteadorSaida {
    let curado = catalogo_modelos_curado();
    let mut vistos_tarefa = HashSet::new();
    let mut modelos_tarefa = Vec::with_capacity(curado.len());
    for item in &curado {
        let valor = if item.harness == "claude" {
            item.modelo.clone()
        } else {
            format!("{}/{}", item.harness, item.modelo)
        };
        if vistos_tarefa.insert(valor.clone()) {
            modelos_tarefa.push(OpcaoValorNome {
                valor,
                nome: item.nome.clone(),
            });
        }
    }

    let mut modelos_roteador = vec![
        OpcaoValorNome {
            valor: "jev".to_owned(),
            nome: "JEV (sem modelo)".to_owned(),
        },
        OpcaoValorNome {
            valor: MODELO_ROTEADOR_PADRAO.to_owned(),
            nome: "Gemini Helium (Low)".to_owned(),
        },
    ];
    let mut vistos_rot = HashSet::from(["jev".to_owned(), MODELO_ROTEADOR_PADRAO.to_owned()]);
    for valor_alvo in [
        "haiku",
        "sonnet",
        "opus",
        "codex/gpt-6-astra",
        "codex/gpt-6.2-sol",
        "antigravity/gemini-4-neon",
        "antigravity/gemini-helium",
        "antigravity/gemini-4-hydrogen",
        "grok/grok-4.7-build-fast",
    ] {
        if let Some(m) = modelos_tarefa.iter().find(|x| x.valor == valor_alvo)
            && vistos_rot.insert(m.valor.clone())
        {
            modelos_roteador.push(m.clone());
        }
    }
    for m in &modelos_tarefa {
        if vistos_rot.insert(m.valor.clone()) {
            modelos_roteador.push(m.clone());
        }
    }

    let esforcos = vec![
        OpcaoValorNome {
            valor: "low".to_owned(),
            nome: "Baixo".to_owned(),
        },
        OpcaoValorNome {
            valor: "medium".to_owned(),
            nome: "Médio".to_owned(),
        },
        OpcaoValorNome {
            valor: "high".to_owned(),
            nome: "Alto".to_owned(),
        },
        OpcaoValorNome {
            valor: "xhigh".to_owned(),
            nome: "Máximo".to_owned(),
        },
        OpcaoValorNome {
            valor: "max".to_owned(),
            nome: "Ultra".to_owned(),
        },
    ];

    let mut esforcos_por_agente = BTreeMap::new();
    for (ag, lista) in [
        ("claude", &["low", "medium", "high", "xhigh", "max"][..]),
        ("codex", &["low", "medium", "high", "xhigh", "max"][..]),
        ("antigravity", &["low", "medium", "high", "xhigh"][..]),
        ("grok", &["low", "medium", "high", "xhigh"][..]),
        ("deepseek", &["low", "medium", "high", "xhigh", "max"][..]),
        ("opencode", &["low", "medium", "high"][..]),
    ] {
        esforcos_por_agente.insert(
            ag.to_owned(),
            lista.iter().map(|s| (*s).to_owned()).collect(),
        );
    }

    let permissoes = OPCOES_PERMISSAO
        .iter()
        .map(|p| OpcaoPermissaoSaida {
            valor: p.valor.to_owned(),
            nome: p.nome.to_owned(),
            dica: p.dica.to_owned(),
            pergunta: PERMISSAO_PERGUNTA.contains(&p.valor),
        })
        .collect();

    OpcoesRoteadorSaida {
        modelos_roteador,
        modelos_tarefa,
        esforcos,
        esforcos_por_agente,
        permissoes,
    }
}

// ── Permissões de abertura de conversa (paridade permissao.ts, P10 limpo) ───────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permissao {
    Manual,
    Edicoes,
    Plano,
    Auto,
    Bypass,
}

pub const VALORES_PERMISSAO: &[&str] = &["manual", "edicoes", "plano", "auto", "bypass"];
pub const PERMISSAO_PERGUNTA: &[&str] = &["manual", "edicoes", "plano"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcaoPermissao {
    pub valor: &'static str,
    pub nome: &'static str,
    pub dica: &'static str,
}

pub const OPCOES_PERMISSAO: &[OpcaoPermissao] = &[
    OpcaoPermissao {
        valor: "manual",
        nome: "Manual",
        dica: "pergunta antes de editar arquivo e de rodar comando",
    },
    OpcaoPermissao {
        valor: "edicoes",
        nome: "Accept edits",
        dica: "edita arquivo sem perguntar e pergunta antes de rodar comando",
    },
    OpcaoPermissao {
        valor: "plano",
        nome: "Plan",
        dica: "só planeja, e espera o teu ok pra executar",
    },
    OpcaoPermissao {
        valor: "auto",
        nome: "Auto",
        dica: "o automático do chat",
    },
    OpcaoPermissao {
        valor: "bypass",
        nome: "Bypass permissions",
        dica: "não pergunta nada",
    },
];

pub fn eh_permissao(v: &str) -> bool {
    VALORES_PERMISSAO.contains(&v)
}

pub fn permissao_de(v: Option<&str>) -> &'static str {
    match v {
        Some("manual") => "manual",
        Some("edicoes") => "edicoes",
        Some("plano") => "plano",
        Some("auto") => "auto",
        Some("bypass") => "bypass",
        _ => "bypass",
    }
}

pub fn modos_da_permissao(v: Option<&str>) -> Vec<String> {
    let slice: &[&str] = match permissao_de(v) {
        "manual" => &["default", "ask", "read-only", "readonly"],
        "edicoes" => &["acceptEdits", "accept-edits", "auto-edit"],
        "plano" => &["plan"],
        "auto" => &["auto", "agent"],
        _ => &["bypassPermissions", "agent-full-access"],
    };
    slice.iter().map(|s| (*s).to_owned()).collect()
}

fn nome_da_permissao(p: &str) -> &'static str {
    match p {
        "manual" => "Manual",
        "edicoes" => "Accept edits",
        "plano" => "Plan",
        "auto" => "Auto",
        _ => "Bypass permissions",
    }
}

/// Verifica se a conversa nasceu (ou passou, se `existente`) no modo de permissões pedido.
/// Retorna string vazia quando OK, ou aviso <= 300 chars (higienizado P10).
pub fn aviso_do_modo(
    pedidos: &[String],
    agente: &str,
    nasceu: Option<&str>,
    existente: bool,
) -> String {
    if pedidos.is_empty() {
        return String::new();
    }
    let escolha = VALORES_PERMISSAO.iter().copied().find(|&k| {
        modos_da_permissao(Some(k))
            .first()
            .is_some_and(|m| m == &pedidos[0])
    });
    let nome = escolha.map(nome_da_permissao).unwrap_or(&pedidos[0]);
    let pegou = nasceu.is_some_and(|n| !n.is_empty() && pedidos.iter().any(|p| p == n));
    let nao = if existente {
        format!("não passou pra {nome}")
    } else {
        format!("não nasceu em {nome}")
    };
    let com_modos = matches!(agente, "claude" | "codex");
    if !com_modos {
        let pergunta = escolha.is_some_and(|e| PERMISSAO_PERGUNTA.contains(&e));
        if !pergunta || (escolha == Some("plano") && pegou) {
            return String::new();
        }
        return corta(
            &format!("{nao}: este agente roda sem perguntar no motor"),
            300,
        );
    }
    if pegou {
        return String::new();
    }
    match nasceu.filter(|s| !s.is_empty()) {
        None => corta(
            &format!(
                "{nao}: o servidor de agentes ainda é o de antes da atualização e ignora o modo. Ele religa sozinho quando fica sem conversa rodando; se isso não acontece, reinicie o serviço de agentes da pessoa"
            ),
            300,
        ),
        Some(n) => corta(
            &format!(
                "{} no modo \"{n}\", não em {nome}: o modo não foi aplicado (ou este agente não tem esse modo)",
                if existente { "ficou" } else { "nasceu" }
            ),
            300,
        ),
    }
}

// ── Regra de reabertura (R15 preservada fora do retrato legado) ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoReabertura {
    pub limpar_situacao: bool,
    pub limpar_parou_em_por_viva: bool,
}

/// **R15 (regra preservada):** decide se uma conversa em `concluida` ou `esperando` deve limpar
/// `situacao`/`espera` porque a pessoa voltou a falar (`pessoa_em > situacao_em + 2 s`) ou houve
/// atividade/parada após a folga (`> situacao_em + 5 min`), e se uma sessão em `vivas` já passou
/// da folga de `90 s` para limpar `parou_em`.
pub fn avaliar_reabertura_conversa(
    situacao: &str,
    situacao_em: Option<i64>,
    pessoa_em: Option<i64>,
    parou_em: Option<i64>,
    atividade: Option<i64>,
    esta_viva: bool,
    agora: i64,
) -> ResultadoReabertura {
    let mut limpar_situacao = false;
    if matches!(situacao, "concluida" | "esperando")
        && let Some(sit_em) = situacao_em
    {
        let pes_depois = pessoa_em.is_some_and(|p| p > sit_em + 2_000);
        let parou_depois = parou_em.is_some_and(|p| p > sit_em + FOLGA_CONCLUIDA_MS);
        let ativ_depois = atividade.is_some_and(|a| a > sit_em + FOLGA_CONCLUIDA_MS);
        if situacao == "esperando" {
            limpar_situacao = pes_depois;
        } else {
            limpar_situacao = pes_depois || parou_depois || ativ_depois;
        }
    }
    let limpar_parou_em_por_viva =
        esta_viva && parou_em.is_some_and(|p| agora - p > 90_000) && situacao != "esperando";
    ResultadoReabertura {
        limpar_situacao,
        limpar_parou_em_por_viva,
    }
}

// ── Modelos de limite, delegados (snake_case) e estado ──────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimiteInfo {
    pub tipo: String,
    pub texto: String,
    pub volta: Option<i64>,
    pub janela: Option<String>,
}

pub fn ler_limite(json: &str) -> Option<LimiteInfo> {
    if json.trim().is_empty() {
        return None;
    }
    let l: LimiteInfo = serde_json::from_str(json).ok()?;
    if matches!(
        l.tipo.as_str(),
        "conta" | "modelo" | "credito" | "erro" | "interrompido"
    ) {
        Some(l)
    } else {
        None
    }
}

pub fn voltou_limite(l: Option<&LimiteInfo>, agora: i64) -> bool {
    let Some(lim) = l else {
        return false;
    };
    lim.tipo != "conta" || lim.volta.is_none_or(|v| v <= agora)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoDelegado {
    Trabalhando,
    Enfileirado,
    Esperando,
    Concluido,
    Erro,
    Parou,
    Travada,
}

/// Contrato de equipe/delegados da sessão em `snake_case`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoEquipeSessao {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegadoSessao {
    pub troca_id: Option<i64>,
    pub tipo: String,
    pub papel: String,
    pub funcionario_id: Option<i64>,
    pub slug: Option<String>,
    pub nome: String,
    pub estado: EstadoDelegado,
    pub superada: bool,
    pub parecer: String,
    pub assunto: String,
    pub modelo: String,
    pub agente: String,
    pub conversa_id: Option<i64>,
    pub nivel: usize,
    pub criado_em: i64,
    pub fim_em: Option<i64>,
    pub atualizado_em: i64,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquipeSessao {
    pub mae_conversa_id: Option<i64>,
    pub delegados: Vec<DelegadoSessao>,
    pub resumo: ResumoEquipeSessao,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConversaDados {
    pub id: i64,
    pub email: String,
    pub agente: String,
    pub sessao: Option<String>,
    pub titulo: String,
    pub area: String,
    pub area_trabalho: String,
    pub resumo: String,
    pub situacao: String,
    pub situacao_em: Option<i64>,
    pub situacao_de: String,
    pub estado: String,
    pub orquestrada: bool,
    pub aberta: bool,
    pub ultima_atividade: Option<i64>,
    pub contexto_tokens: Option<i64>,
    pub ultimas: String,
    pub ultima_resposta: String,
    pub item_origem: Option<i64>,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub cwd: String,
    pub inicio: String,
    pub espera: String,
    pub pessoa_em: Option<i64>,
    pub parou_em: Option<i64>,
    pub pede: String,
    pub visto_em: Option<i64>,
    pub pede_subir: String,
    pub declarar_em: Option<i64>,
    pub limite: String,
    pub rodando: i64,
    pub funcionario_id: Option<i64>,
    pub startup_id: Option<i64>,
    pub branch: String,
    pub modelo_atual: String,
    pub mae_id: Option<i64>,
    pub sessoes_antes: String,
    pub vistas: String,
    pub resumo_em: Option<i64>,
    pub sem_resumo_em: Option<i64>,
    pub escopo: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrocaDados {
    pub id: i64,
    pub email: String,
    pub tipo: String,
    pub origem_conversa_id: Option<i64>,
    pub origem_funcionario_id: Option<i64>,
    pub destino_funcionario_id: i64,
    pub destino_conversa_id: Option<i64>,
    pub entrega_id: Option<i64>,
    pub assunto: String,
    pub estado: String,
    pub parecer: String,
    pub resposta: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub fim_em: Option<i64>,
    /// Interno (fila e teto da entrega de retorno guardado); nunca vai para a tela.
    #[serde(default, skip_serializing)]
    pub fila_dados: String,
}

fn bool_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemDados {
    pub id: i64,
    pub email: String,
    pub origem: String,
    pub autoridade: String,
    pub texto: String,
    pub anexos: String,
    pub estado: String,
    pub destino: Option<String>,
    pub conversa_id: Option<i64>,
    pub area: String,
    pub area_trabalho: String,
    pub motivo: String,
    pub funcionario_id: Option<i64>,
    pub startup_id: Option<i64>,
    pub especialidade: String,
    pub quem: String,
    pub modelo: String,
    pub esforco: String,
    pub modelo_tarefa: String,
    pub esforco_tarefa: String,
    pub erro: String,
    pub duracao_ms: Option<i64>,
    pub criado_em: i64,
    pub decidido_em: Option<i64>,
    pub entregue_em: Option<i64>,
    #[serde(default)]
    pub origem_app: String,
    #[serde(default = "bool_true")]
    pub chat_visivel: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuvidaDados {
    pub id: i64,
    pub email: String,
    pub conversa_id: i64,
    pub pergunta: String,
    pub opcoes: String,
    pub estado: String,
    pub resposta: String,
    pub criado_em: i64,
    pub respondida_em: Option<i64>,
    pub entregue_em: Option<i64>,
    pub origem: String,
    pub chave: String,
    pub titulo: String,
    pub contexto: String,
    pub area_trabalho: String,
    pub item_id: Option<i64>,
    pub motivo: String,
    pub mandando_em: Option<i64>,
    pub anexos: String,
    pub resposta_via: String,
    pub modo: String,
    pub livre: String,
    pub dados: String,
    pub resultado: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EntregaDados {
    pub id: i64,
    pub email: String,
    pub conversa_id: i64,
    pub produto: String,
    pub repo: String,
    pub branch: String,
    pub sha: String,
    pub muda: String,
    pub alvo: String,
    pub testes: String,
    pub migracao: String,
    pub estado: String,
    pub estado_de: String,
    pub resultado: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub aprovada_em: Option<i64>,
    pub mandada_em: Option<i64>,
    pub fim_em: Option<i64>,
    pub lote: Option<i64>,
    pub auto_sha: String,
    pub revisao_estado: String,
    pub revisao_resumo: String,
    pub revisor_id: Option<i64>,
    pub sobe: String,
    pub aprovada_via: String,
    pub risco: String,
    pub revisao_base: String,
    pub revisao_achados: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RetomadaDados {
    pub id: i64,
    pub item_id: i64,
    pub conversa_id: i64,
    pub motivo: String,
    pub estado: String,
    pub tentativas: i64,
    pub max_tentativas: i64,
    pub ultimo_erro: String,
    pub ultima_tentativa_em: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FuncionarioResumo {
    pub id: i64,
    pub slug: String,
    pub nome: String,
    pub papel: String,
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    pub conta: String,
    pub cwd_padrao: String,
    pub startup_id: Option<i64>,
    pub especialidade: String,
}

fn fundo_vivo_conv(conv: &ConversaDados, agora: i64) -> bool {
    if conv.estado == "arquivada" || conv.situacao == "concluida" || conv.situacao == "parada" {
        return false;
    }
    if conv.rodando <= 0 {
        return false;
    }
    (conv.parou_em.is_none() && agora - conv.ultima_atividade.unwrap_or(0) < JANELA_ATIVIDADE_MS)
        || conv.parou_em.is_some_and(|p| agora - p < TAREFA_FUNDO_MS)
}

fn limite_ativo_conv(conv: &ConversaDados, tr: Option<&TrocaDados>) -> Option<String> {
    let lim = ler_limite(&conv.limite)?;
    if let (Some(parou), Some(pes)) = (conv.parou_em, conv.pessoa_em)
        && pes > parou
    {
        return None;
    }
    if let (Some(t), Some(parou)) = (tr, conv.parou_em)
        && t.atualizado_em > parou + 2_000
        && !t.resposta.starts_with("[aviso] parou")
    {
        return None;
    }
    Some(lim.tipo)
}

fn calcular_estado_conversa_sem_troca(
    conv: &ConversaDados,
    agora: i64,
    tem_filho_ativo: bool,
    ref_criado_em: i64,
) -> EstadoDelegado {
    if conv.estado == "arquivada" {
        return if conv.situacao == "concluida" {
            EstadoDelegado::Concluido
        } else {
            EstadoDelegado::Parou
        };
    }
    if let Some(lim) = limite_ativo_conv(conv, None) {
        return if lim == "erro" {
            EstadoDelegado::Erro
        } else {
            EstadoDelegado::Parou
        };
    }
    if conv.situacao == "concluida" {
        return EstadoDelegado::Concluido;
    }
    if conv.situacao == "travada" {
        return EstadoDelegado::Travada;
    }
    if conv.situacao == "parada" {
        return EstadoDelegado::Parou;
    }
    if fundo_vivo_conv(conv, agora) {
        return EstadoDelegado::Trabalhando;
    }
    if conv.estado == "nascendo" {
        return if agora - ref_criado_em < JANELA_ATIVIDADE_MS {
            EstadoDelegado::Trabalhando
        } else {
            EstadoDelegado::Parou
        };
    }
    if conv.situacao == "esperando" {
        return EstadoDelegado::Esperando;
    }
    if conv.situacao == "trabalhando" {
        if agora - conv.ultima_atividade.unwrap_or(0) < JANELA_ATIVIDADE_MS {
            return EstadoDelegado::Trabalhando;
        }
        return if tem_filho_ativo {
            EstadoDelegado::Esperando
        } else {
            EstadoDelegado::Parou
        };
    }
    if tem_filho_ativo {
        return EstadoDelegado::Esperando;
    }
    if let Some(parou) = conv.parou_em
        && parou >= conv.pessoa_em.unwrap_or(0)
    {
        return EstadoDelegado::Concluido;
    }
    if agora - conv.ultima_atividade.unwrap_or(ref_criado_em) < JANELA_ATIVIDADE_MS {
        EstadoDelegado::Trabalhando
    } else {
        EstadoDelegado::Parou
    }
}

/// Paridade 1-para-1 com `equipe-conversa.ts#calcularEstadoDelegado`.
pub fn calcular_estado_delegado(
    tr: Option<&TrocaDados>,
    conv_dest: Option<&ConversaDados>,
    agora: i64,
    tem_filho_ativo: bool,
) -> EstadoDelegado {
    let Some(t) = tr else {
        return match conv_dest {
            Some(c) => calcular_estado_conversa_sem_troca(c, agora, tem_filho_ativo, c.criado_em),
            None => EstadoDelegado::Parou,
        };
    };

    match t.estado.as_str() {
        "enfileirada" => return EstadoDelegado::Enfileirado,
        "erro" => return EstadoDelegado::Erro,
        "travada" => return EstadoDelegado::Travada,
        "bloqueada" => return EstadoDelegado::Parou,
        "respondida" | "devolvida" => {
            if t.tipo == "subchat"
                && t.resposta.is_empty()
                && let Some(c) = conv_dest
            {
                return calcular_estado_conversa_sem_troca(c, agora, tem_filho_ativo, t.criado_em);
            }
            return EstadoDelegado::Concluido;
        }
        "aberta" => {
            if let Some(c) = conv_dest {
                if let Some(lim) = limite_ativo_conv(c, Some(t)) {
                    return if lim == "erro" {
                        EstadoDelegado::Erro
                    } else {
                        EstadoDelegado::Parou
                    };
                }
                if c.estado == "arquivada" {
                    return EstadoDelegado::Parou;
                }
                if c.situacao == "travada" {
                    return EstadoDelegado::Travada;
                }
            }
            if agora - t.atualizado_em < JANELA_ATIVIDADE_MS {
                return EstadoDelegado::Trabalhando;
            }
            return if tem_filho_ativo {
                EstadoDelegado::Esperando
            } else {
                EstadoDelegado::Parou
            };
        }
        _ => {}
    }

    let Some(c) = conv_dest else {
        if agora - t.atualizado_em < JANELA_ATIVIDADE_MS {
            return EstadoDelegado::Trabalhando;
        }
        return if tem_filho_ativo {
            EstadoDelegado::Esperando
        } else {
            EstadoDelegado::Parou
        };
    };

    if c.estado == "arquivada" {
        return EstadoDelegado::Parou;
    }
    if let Some(lim) = limite_ativo_conv(c, Some(t)) {
        return if lim == "erro" {
            EstadoDelegado::Erro
        } else {
            EstadoDelegado::Parou
        };
    }
    if fundo_vivo_conv(c, agora) {
        return EstadoDelegado::Trabalhando;
    }
    if c.estado == "nascendo" {
        return if agora - c.criado_em.max(t.atualizado_em) < JANELA_ATIVIDADE_MS {
            EstadoDelegado::Trabalhando
        } else {
            EstadoDelegado::Parou
        };
    }

    if c.situacao == "travada" {
        return EstadoDelegado::Travada;
    }

    if c.situacao == "esperando" || c.situacao == "parada" {
        let nova_entrega_depois = c.situacao_em.is_some_and(|se| t.atualizado_em > se + 5_000)
            && c.parou_em.is_none_or(|p| p < t.atualizado_em)
            && agora - t.atualizado_em < JANELA_ATIVIDADE_MS;
        if nova_entrega_depois {
            return EstadoDelegado::Trabalhando;
        }
        return if c.situacao == "esperando" {
            EstadoDelegado::Esperando
        } else {
            EstadoDelegado::Parou
        };
    }

    if c.situacao == "concluida" {
        let concluiu_depois = c.situacao_em.is_none_or(|se| se >= t.criado_em - 5_000);
        if concluiu_depois {
            return EstadoDelegado::Concluido;
        }
        if c.parou_em.is_none_or(|p| p < t.atualizado_em)
            && agora - t.atualizado_em < JANELA_ATIVIDADE_MS
        {
            return EstadoDelegado::Trabalhando;
        }
        return if tem_filho_ativo {
            EstadoDelegado::Esperando
        } else {
            EstadoDelegado::Parou
        };
    }

    let ultima_ativ = c.ultima_atividade.unwrap_or(0);
    let entrega_recente_sem_parar = c.parou_em.is_none_or(|p| p < t.atualizado_em)
        && agora - t.atualizado_em < JANELA_ATIVIDADE_MS;
    if c.situacao == "trabalhando" {
        if agora - ultima_ativ < JANELA_ATIVIDADE_MS || entrega_recente_sem_parar {
            return EstadoDelegado::Trabalhando;
        }
        return if tem_filho_ativo {
            EstadoDelegado::Esperando
        } else {
            EstadoDelegado::Parou
        };
    }
    if entrega_recente_sem_parar {
        EstadoDelegado::Trabalhando
    } else if tem_filho_ativo {
        EstadoDelegado::Esperando
    } else {
        EstadoDelegado::Parou
    }
}

/// Calcula o estado do delegado considerando a contagem de cobranças sem avanço:
/// ao atingir [`LIMITE_COBRANCAS_TRAVADA`] (4) sem avanço (e sem estar concluído),
/// a filha passa para [`EstadoDelegado::Travada`].
pub fn calcular_estado_delegado_com_cobrancas(
    tr: Option<&TrocaDados>,
    conv_dest: Option<&ConversaDados>,
    agora: i64,
    tem_filho_ativo: bool,
    cobrancas_sem_avanco: u32,
) -> EstadoDelegado {
    let base = calcular_estado_delegado(tr, conv_dest, agora, tem_filho_ativo);
    if cobrancas_sem_avanco >= LIMITE_COBRANCAS_TRAVADA && base != EstadoDelegado::Concluido {
        return EstadoDelegado::Travada;
    }
    base
}

/// Verifica se uma troca com `estado == "erro"` foi superada por outra troca mais recente
/// para o mesmo destino/funcionário (ou conversa) sem erro.
pub fn erro_foi_superado(tr: &TrocaDados, todas: &[&TrocaDados]) -> bool {
    if tr.estado != "erro" {
        return false;
    }
    todas.iter().any(|outra| {
        if outra.id == tr.id || outra.estado == "erro" || outra.criado_em < tr.criado_em {
            return false;
        }
        if let (Some(d1), Some(d2)) = (tr.destino_conversa_id, outra.destino_conversa_id)
            && d1 > 0
            && d1 == d2
        {
            return true;
        }
        tr.destino_funcionario_id > 0 && tr.destino_funcionario_id == outra.destino_funcionario_id
    })
}

// ── Regras puras do miolo de estado() (S04..S08, S10, S12) ─────────────────────────────────

pub fn em_segundo_plano(c: &ConversaDados, agora: i64) -> bool {
    c.rodando > 0
        && c.parou_em
            .is_some_and(|p| p >= c.pessoa_em.unwrap_or(0) && agora - p < TAREFA_FUNDO_MS)
}

fn contem_palavra_ascii_ci(texto: &str, palavra: &str) -> bool {
    let lower = texto.to_ascii_lowercase();
    let mut off = 0usize;
    while let Some(rel) = lower[off..].find(palavra) {
        let ini = off + rel;
        let fim = ini + palavra.len();
        let ok_e = ini == 0
            || !lower[..ini]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
        let ok_d = fim == lower.len()
            || !lower[fim..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
        if ok_e && ok_d {
            return true;
        }
        if let Some(ch) = lower[ini..].chars().next() {
            off = ini + ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

/// **S04:** Conclusão virtual `subiu(c)` — rebaixa em memória `esperando -> concluida` quando
/// todas as entregas encerraram após `situacao_em` sem novo turno.
pub fn subiu_virtual(c: &ConversaDados, entregas_resumo: Option<(usize, i64)>) -> bool {
    if c.situacao != "esperando" {
        return false;
    }
    let cita_subir = contem_palavra_ascii_ci(&c.espera, "subir")
        || contem_palavra_ascii_ci(&c.espera, "subida")
        || contem_palavra_ascii_ci(&c.espera, "entrega")
        || contem_palavra_ascii_ci(&c.espera, "entregas");
    if !cita_subir {
        return false;
    }
    let Some((abertas, fim)) = entregas_resumo else {
        return false;
    };
    abertas == 0 && fim > c.situacao_em.unwrap_or(0) && c.parou_em.unwrap_or(0) <= fim
}

/// **S05:** Conversa interna (subchat ou filha de troca interna sem pedido manual da pessoa).
pub fn eh_interna(
    c: &ConversaDados,
    com_item_manual: &HashSet<i64>,
    primeira_troca_dest: &HashMap<i64, i64>,
) -> bool {
    if com_item_manual.contains(&c.id) {
        return false;
    }
    if c.mae_id.is_some() {
        return true;
    }
    primeira_troca_dest
        .get(&c.id)
        .is_some_and(|&tr_em| tr_em <= c.criado_em + 60_000 || c.pessoa_em.is_none())
}

pub fn pedido_da_conversa(c: &ConversaDados) -> String {
    let bruto = c.pede.trim();
    if !bruto.is_empty() && !eh_cortesia_condicional(bruto) {
        return bruto.to_owned();
    }
    if !c.ultima_resposta.is_empty() {
        return extrair_pedido(&c.ultima_resposta).unwrap_or_default();
    }
    String::new()
}

pub struct ContextoEsperaPorTi<'a> {
    pub email_pessoa: &'a str,
    pub agora: i64,
    pub eh_release: bool,
    pub eh_interna: bool,
    pub subiu: bool,
    pub esperando_colega: bool,
    pub agendada: bool,
    pub slugs_funcionarios: &'a HashSet<String>,
}

fn texto_pede_subir(bruto: &str) -> String {
    let t = bruto.trim();
    if t.is_empty() {
        return String::new();
    }
    serde_json::from_str::<Value>(t)
        .ok()
        .and_then(|v| {
            v.get("texto")
                .and_then(Value::as_str)
                .map(str::trim)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| t.to_owned())
}

/// **S06:** Regras finas de `espera_por_ti(c)` com debounce 60 s, cortesia condicional,
/// `espera_eh_colega`, agente trabalhando nos últimos 3 min, app trabalhando nos primeiros 30 min
/// e exceção estreita para filha/interna esperando ok humano ou `travada` (sem ruído de pedido
/// genérico).
pub fn espera_por_ti(c: &ConversaDados, ctx: &ContextoEsperaPorTi<'_>) -> bool {
    if c.estado != "ativa" || c.email != ctx.email_pessoa {
        return false;
    }
    if ctx.eh_release {
        return false;
    }
    if c.situacao == "concluida" || c.situacao == "parada" {
        return false;
    }
    let visto = c.visto_em.unwrap_or(0);
    if ctx.eh_interna {
        if !c.orquestrada || ctx.subiu {
            return false;
        }
        if c.situacao == "travada" {
            return true;
        }
        if ctx.esperando_colega {
            return false;
        }
        if c.situacao == "esperando" {
            return !espera_eh_colega(&c.espera, Some(ctx.slugs_funcionarios))
                && c.situacao_em.unwrap_or(0) >= visto;
        }
        let pede_subir_txt = texto_pede_subir(&c.pede_subir);
        if !pede_subir_txt.is_empty() {
            return !espera_eh_colega(&pede_subir_txt, Some(ctx.slugs_funcionarios))
                && c.parou_em.or(c.situacao_em).is_none_or(|em| em >= visto);
        }
        // Trava anti-ruído: filha/interna nunca sobe para "Precisam de ti" por `extrair_pedido`
        // genérico de relatório para a mãe nem quando concluiu limpa.
        return false;
    }
    let parou = c
        .parou_em
        .is_some_and(|p| p >= c.pessoa_em.unwrap_or(0) && p > visto && ctx.agora - p > 60_000);
    if !c.orquestrada {
        return parou
            && !pedido_da_conversa(c).is_empty()
            && !em_segundo_plano(c, ctx.agora)
            && c.parou_em.is_some_and(|p| ctx.agora - p < POR_TI_SOLTA_MS);
    }
    if !c.limite.is_empty() && parou {
        return true;
    }
    if ctx.subiu {
        return false;
    }
    if c.situacao == "travada" {
        return true;
    }
    if ctx.esperando_colega {
        return false;
    }
    if c.situacao == "esperando" {
        return !espera_eh_colega(&c.espera, Some(ctx.slugs_funcionarios))
            && c.situacao_em.unwrap_or(0) >= visto;
    }
    if ctx.agendada {
        return false;
    }
    if em_segundo_plano(c, ctx.agora) {
        return false;
    }
    if c.situacao == "trabalhando"
        && c.situacao_de == "agente"
        && let (Some(sit_em), Some(parou_em)) = (c.situacao_em, c.parou_em)
        && sit_em > parou_em - 180_000
    {
        return false;
    }
    if c.situacao == "trabalhando"
        && c.situacao_de == "app"
        && let (Some(sit_em), Some(parou_em)) = (c.situacao_em, c.parou_em)
        && sit_em > parou_em + 2_000
        && ctx.agora - sit_em < 30 * 60_000
    {
        return false;
    }
    parou && !pedido_da_conversa(c).is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemDeclararInfo {
    pub fase: String,
    pub texto: String,
    pub ramos: Vec<String>,
    pub em: i64,
    pub pedida_em: Option<i64>,
}

fn extrair_ids_entrega_citados(texto: &str) -> Vec<i64> {
    let lower = texto.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut ids = Vec::new();
    let mut off = 0usize;
    while let Some(rel) = lower[off..].find("entrega") {
        let ini = off + rel;
        let ok_e = ini == 0
            || !lower[..ini]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
        let mut p = ini + "entrega".len();
        if ok_e {
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if bytes.get(p) == Some(&b'#') {
                p += 1;
                let dig_ini = p;
                while p < bytes.len() && bytes[p].is_ascii_digit() && p - dig_ini < 9 {
                    p += 1;
                }
                if p > dig_ini
                    && bytes
                        .get(p)
                        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
                    && let Ok(n) = lower[dig_ini..p].parse::<i64>()
                {
                    ids.push(n);
                }
            }
        }
        off = ini + "entrega".len();
    }
    ids
}

/// **S07:** Detecta conversa pedindo `"subir"` sem entrega declarada (`declarando` < 15 min vs `pede`).
pub fn calcular_sem_declarar(
    c: &ConversaDados,
    email_pessoa: &str,
    com_entrega: &HashSet<i64>,
    ja_declaradas: &HashSet<i64>,
    subiu: bool,
    agora: i64,
) -> Option<SemDeclararInfo> {
    if c.estado != "ativa"
        || c.sessao.as_deref().unwrap_or("").is_empty()
        || c.email != email_pessoa
        || com_entrega.contains(&c.id)
        || c.situacao == "concluida"
        || subiu
    {
        return None;
    }
    let visto = c.visto_em.unwrap_or(0);
    let pedida = c.declarar_em.unwrap_or(0);
    let achado: Option<(String, Vec<String>)> = if c.pede_subir.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<Value>(&c.pede_subir)
            .ok()
            .and_then(|v| {
                let txt = v.get("texto")?.as_str()?.to_owned();
                let ramos = v
                    .get("ramos")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                Some((txt, ramos))
            })
    };
    let dito = c.situacao == "esperando"
        && contem_palavra_ascii_ci(&c.espera, "subir")
        && c.situacao_em.unwrap_or(0) >= visto;

    if pedida > 0 && c.parou_em.unwrap_or(0) < pedida && agora - pedida < DECLARANDO_MS {
        let texto = if dito {
            c.espera.clone()
        } else {
            achado.as_ref().map(|a| a.0.clone()).unwrap_or_default()
        };
        let ramos = achado.map(|a| a.1).unwrap_or_default();
        return Some(SemDeclararInfo {
            fase: "declarando".to_owned(),
            texto,
            ramos,
            em: pedida,
            pedida_em: Some(pedida),
        });
    }

    let parou = c
        .parou_em
        .is_some_and(|p| p >= c.pessoa_em.unwrap_or(0) && p > visto);
    let (texto, ramos, em) = if dito {
        let r = if parou {
            achado.map(|a| a.1).unwrap_or_default()
        } else {
            Vec::new()
        };
        (c.espera.clone(), r, c.situacao_em.unwrap_or(0))
    } else if let (Some((txt, r)), Some(p_em)) = (achado, c.parou_em)
        && parou
    {
        (txt, r, p_em)
    } else {
        return None;
    };

    if agora - em > SUBIR_SOLTA_MS {
        return None;
    }

    for fonte in [&texto, &c.pede, &c.ultima_resposta, &c.espera] {
        if extrair_ids_entrega_citados(fonte)
            .iter()
            .any(|id| ja_declaradas.contains(id))
        {
            return None;
        }
    }

    Some(SemDeclararInfo {
        fase: "pede".to_owned(),
        texto,
        ramos,
        em,
        pedida_em: if pedida > 0 && pedida < c.parou_em.unwrap_or(0) {
            Some(pedida)
        } else {
            None
        },
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvioSubidaInfo {
    pub estado: String,
    pub mandado_em: i64,
}

/// **S08:** Entrega em `subindo` cuja ordem se perdeu, cuja conversa executora (`release_de` ou dona)
/// parou há `> 60 s` após `mandada_ref` sem segundo plano, ou ficou silenciosa `>= 3 h`.
pub fn entrega_parou(
    e: &EntregaDados,
    envio: Option<&EnvioSubidaInfo>,
    conv_executora: Option<&ConversaDados>,
    agora: i64,
) -> bool {
    if e.estado != "subindo" {
        return false;
    }
    let Some(mandada_em) = e.mandada_em else {
        return false;
    };
    if e.lote.is_none()
        && let Some(ev) = envio
        && ev.estado == "perdida"
    {
        return true;
    }
    let mandada_ref = mandada_em.max(envio.map_or(0, |ev| ev.mandado_em));
    if let Some(c) = conv_executora
        && let Some(parou_em) = c.parou_em
        && parou_em > mandada_ref
    {
        return agora - parou_em > 60_000 && !em_segundo_plano(c, agora);
    }
    let ult_ativ = conv_executora.and_then(|c| c.ultima_atividade).unwrap_or(0);
    agora - mandada_ref.max(ult_ativ) >= TAREFA_FUNDO_MS
}

pub fn mesmo_sha(a: &str, b: &str) -> bool {
    !a.is_empty() && !b.is_empty() && (a.starts_with(b) || b.starts_with(a))
}

/// Por que a subida automática da pessoa não pega esta entrega (`""` = elegível).
pub fn sem_sozinha(
    subida_auto: &str,
    subida_auto_em: Option<i64>,
    e: &EntregaDados,
    conv_tem_sessao: bool,
) -> &'static str {
    if subida_auto.is_empty() {
        return "desligada";
    }
    if e.estado == "falhou" {
        return "falhou";
    }
    if e.estado != "pronta" || e.lote.is_some() {
        return "estado";
    }
    if e.estado_de != "agente" {
        return "segurada";
    }
    if !e.migracao.is_empty() && subida_auto != "todas" {
        return "migracao";
    }
    if matches!(
        e.revisao_estado.as_str(),
        "avaliando" | "revisar" | "em_revisao" | "ajustes" | "bloqueado"
    ) {
        return "revisao";
    }
    let Some(auto_em) = subida_auto_em else {
        return "antes";
    };
    if e.atualizado_em < auto_em {
        return "antes";
    }
    if !e.auto_sha.is_empty() && mesmo_sha(&e.auto_sha, &e.sha) {
        return "tentou";
    }
    if !conv_tem_sessao {
        return "conversa";
    }
    ""
}

pub fn via_de(subida_release: bool, sobe: &str, migracao: &str) -> ViaSubida {
    if subida_release && sobe == "release" && migracao.is_empty() {
        ViaSubida::Release
    } else {
        ViaSubida::Dona
    }
}

// ── 17 ramos de montar_fluxo_item (S10) ────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtapaFluxo {
    pub chave: String,
    pub rotulo: String,
    pub estado: String,
    pub detalhe: String,
    pub em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtivoFluxo {
    pub tipo: String,
    pub slug: Option<String>,
    pub nome: String,
    pub funcionario_id: Option<i64>,
    pub modelo: String,
    pub detalhe: String,
    pub conversa_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrocaFluxo {
    pub id: i64,
    pub tipo: String,
    pub origem_slug: Option<String>,
    pub destino_slug: Option<String>,
    pub destino_nome: String,
    pub assunto: String,
    pub estado: String,
    pub superada: bool,
    pub parecer: String,
    pub resposta: String,
    pub criado_em: i64,
    pub fim_em: Option<i64>,
    pub conversa_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetomadaResumo {
    pub estado: String,
    pub motivo: String,
    pub tentativas: i64,
    pub max_tentativas: i64,
    pub ultimo_erro: String,
    pub ultima_tentativa_em: Option<i64>,
}

/// Fatia R: estado da coordenação quando a mãe tem erro com delegados vivos, retornos
/// guardados ou passagem de bastão. Contrato da tela (`fluxo.coordenacao`, camelCase):
/// `{maeComErro, delegadosAtivos, retornosPendentes, motivoMae, recuperadaDeId,
/// recuperacaoEstado}`; `recuperacaoEstado` ∈ `"ok" | "tentando" | "precisa_acao"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoordenacaoFluxo {
    pub mae_com_erro: bool,
    pub delegados_ativos: usize,
    pub retornos_pendentes: usize,
    pub motivo_mae: Option<String>,
    pub recuperada_de_id: Option<i64>,
    pub recuperacao_estado: String,
    /// R-WIRE: o que a pessoa precisa fazer quando `recuperacaoEstado` é `precisa_acao` por
    /// causa de um retorno guardado (`"escolha o servidor"`, retorno que bateu o teto).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo_acao: Option<String>,
}

/// **Fatia R:** calcula `fluxo.coordenacao` (puro). `None` quando não há nada a mostrar
/// (mãe sem erro, sem delegado vivo, sem retorno guardado e sem passagem de bastão).
pub fn calcular_coordenacao(
    conv: Option<&ConversaDados>,
    trocas: &[TrocaDados],
    retomada: Option<&RetomadaDados>,
    recuperada_de_id: Option<i64>,
) -> Option<CoordenacaoFluxo> {
    let c = conv?;
    let delegados_ativos = trocas
        .iter()
        .filter(|t| {
            TIPOS_DELEGACAO_VIVA.contains(&t.tipo.as_str())
                && ESTADOS_TROCA_EM_ANDAMENTO.contains(&t.estado.as_str())
        })
        .count();
    let retornos_pendentes = trocas
        .iter()
        .filter(|t| t.estado == "respondida" && TIPOS_DELEGACAO_VIVA.contains(&t.tipo.as_str()))
        .count();
    let erro = limite_eh_erro_explicito(&c.limite, c.parou_em, c.pessoa_em);
    let definitivo = limite_eh_definitivo(&c.limite, c.parou_em, c.pessoa_em);
    let mae_com_erro = erro.is_some() || definitivo || c.estado == "arquivada";
    if c.situacao == "concluida"
        && delegados_ativos == 0
        && retornos_pendentes == 0
        && recuperada_de_id.is_none()
    {
        return None;
    }
    if !mae_com_erro
        && delegados_ativos == 0
        && retornos_pendentes == 0
        && recuperada_de_id.is_none()
    {
        return None;
    }
    let motivo_mae = mae_com_erro.then(|| {
        // R-res-2: o erro de conta sem volta (`{"tipo":"conta"}` definitivo) mostra o texto.
        let txt = erro
            .clone()
            .or_else(|| {
                if definitivo {
                    ler_limite_bruto(&c.limite)
                } else {
                    None
                }
            })
            .map(|l| l.texto.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if c.estado == "arquivada" {
                    "conversa mãe arquivada".to_owned()
                } else {
                    "erro na conversa mãe".to_owned()
                }
            });
        corta(&txt, 160)
    });
    let retomada_acabou =
        retomada.is_some_and(|r| matches!(r.estado.as_str(), "esgotada" | "falhou"));
    // Retorno guardado que bateu o teto de tentativas: a pessoa precisa agir.
    let retorno_parado = trocas
        .iter()
        .any(|t| t.estado == "respondida" && retorno_esgotado(&t.fila_dados));
    // R-WIRE: retorno parado por falta de nó único (zero ou vários): ninguém escolhe por ela.
    let pede_servidor = trocas
        .iter()
        .any(|t| t.estado == "respondida" && retorno_pede_servidor(&t.fila_dados));
    let motivo_acao = if pede_servidor {
        Some(ERRO_ESCOLHA_SERVIDOR.to_owned())
    } else if retorno_parado {
        Some("retorno do delegado não entregue depois de várias tentativas".to_owned())
    } else {
        None
    };
    let recuperacao_estado = if retorno_parado || pede_servidor {
        "precisa_acao"
    } else if !mae_com_erro {
        "ok"
    } else if retomada_acabou || (definitivo && delegados_ativos == 0 && retornos_pendentes == 0) {
        "precisa_acao"
    } else {
        "tentando"
    };
    Some(CoordenacaoFluxo {
        mae_com_erro,
        delegados_ativos,
        retornos_pendentes,
        motivo_mae,
        recuperada_de_id,
        recuperacao_estado: recuperacao_estado.to_owned(),
        motivo_acao,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FluxoItem {
    pub fase: String,
    pub adiado: bool,
    pub motivo_adiado: String,
    pub motivo_parou: String,
    pub problema: bool,
    pub conferir: bool,
    pub entregando_travado: bool,
    pub retomada: Option<RetomadaResumo>,
    pub etapas: Vec<EtapaFluxo>,
    pub ativos: Vec<AtivoFluxo>,
    pub modelo_atual: String,
    pub situacao: String,
    pub espera: String,
    pub ultima_resposta: String,
    pub rodando: i64,
    pub trocas: Vec<TrocaFluxo>,
    /// Fatia R (ver [`CoordenacaoFluxo`]); `null` quando não há coordenação a mostrar.
    #[serde(default)]
    pub coordenacao: Option<CoordenacaoFluxo>,
}

pub struct ContextoFluxoItem<'a> {
    pub agora: i64,
    pub conv_do_pedido: &'a HashMap<i64, ConversaDados>,
    pub itens_por_conv: &'a HashMap<i64, Vec<ItemDados>>,
    pub trocas_por_origem: &'a HashMap<i64, Vec<TrocaDados>>,
    pub duvidas_todas: &'a [DuvidaDados],
    pub entregas_todas: &'a [EntregaDados],
    pub retomada_por_item: &'a HashMap<i64, RetomadaDados>,
    pub func_por_id: &'a HashMap<i64, FuncionarioResumo>,
    pub slugs_funcionarios: &'a HashSet<String>,
    pub conferir_ids: &'a HashSet<i64>,
    pub delegados_por_item: Option<&'a HashMap<i64, Vec<DelegadoSessao>>>,
    /// Fatia R: `conversa_id` → conversa de onde ela recebeu o bastão (`recuperadaDeId`).
    pub recuperada_de: Option<&'a HashMap<i64, i64>>,
}

fn chave_ativo(slug: Option<&str>, nome: &str) -> String {
    if let Some(s) = slug
        && !s.trim().is_empty()
    {
        return format!("slug:{}", s.trim().to_ascii_lowercase());
    }
    format!("nome:{}", nome.trim().to_ascii_lowercase())
}

/// **S10:** Calcula o fluxo completo de um item da Caixa obedecendo estritamente a ordem dos
/// **17 ramos** (`cancelado` → `erro` → `adiado`/`roteando` → `entregando` → `no_ar` → `subindo` →
/// `revisao` → `erro` [entrega travada] → `pronto_subir` → `esperando_voce` → `aguardando_colegas` →
/// `trabalhando` → `concluido` [prox/concluida] → `parou` [usuario] → `parou` [limite] →
/// `concluido` [parou_em >= entregue_em] → `parou` [sem_sinal]).
pub fn montar_fluxo_item(i: &ItemDados, ctx: &ContextoFluxoItem<'_>) -> FluxoItem {
    let t = ctx.agora;
    let conv = i.conversa_id.and_then(|cid| ctx.conv_do_pedido.get(&cid));
    let func_princ = i
        .funcionario_id
        .and_then(|fid| ctx.func_por_id.get(&fid))
        .or_else(|| {
            conv.and_then(|c| c.funcionario_id)
                .and_then(|fid| ctx.func_por_id.get(&fid))
        });

    let prox = i.conversa_id.and_then(|cid| {
        ctx.itens_por_conv.get(&cid).and_then(|arr| {
            arr.iter().find(|x| {
                x.id != i.id
                    && (x.criado_em > i.criado_em || (x.criado_em == i.criado_em && x.id > i.id))
            })
        })
    });
    let desde = i.criado_em - 5_000;
    let ate = prox.map_or(i64::MAX, |p| p.criado_em);

    // Default-deny: só expõe trocas se a conversa origem é visível
    let origem_visivel = i.conversa_id.is_some() && conv.is_some();
    let trs: Vec<&TrocaDados> = if origem_visivel
        && let Some(cid) = i.conversa_id
        && let Some(lista) = ctx.trocas_por_origem.get(&cid)
    {
        lista
            .iter()
            .filter(|tr| tr.criado_em >= desde && tr.criado_em <= ate)
            .collect()
    } else {
        Vec::new()
    };

    let duvs_item: Vec<&DuvidaDados> = if let Some(cid) = i.conversa_id {
        ctx.duvidas_todas
            .iter()
            .filter(|d| d.conversa_id == cid && d.criado_em >= desde && d.criado_em <= ate)
            .collect()
    } else {
        Vec::new()
    };

    let ents_item: Vec<&EntregaDados> = if let Some(cid) = i.conversa_id {
        ctx.entregas_todas
            .iter()
            .filter(|e| e.conversa_id == cid && e.criado_em >= desde && e.criado_em <= ate)
            .collect()
    } else {
        Vec::new()
    };

    let delegados_janela = ctx
        .delegados_por_item
        .and_then(|m| m.get(&i.id))
        .map(Vec::as_slice);
    let mut estado_por_troca: HashMap<i64, EstadoDelegado> = HashMap::new();
    let mut tem_sub_delegado_rodando = false;
    if let Some(dels) = delegados_janela {
        for d in dels {
            if !d.superada {
                if let Some(tid) = d.troca_id {
                    estado_por_troca.insert(tid, d.estado);
                }
                if d.nivel >= 2
                    && matches!(
                        d.estado,
                        EstadoDelegado::Trabalhando | EstadoDelegado::Enfileirado
                    )
                {
                    tem_sub_delegado_rodando = true;
                }
            }
        }
    }

    let concluida_em = conv.and_then(|c| {
        if c.situacao == "concluida" {
            Some(c.situacao_em.unwrap_or(0))
        } else {
            None
        }
    });

    let trs_ativas: Vec<&TrocaDados> = trs
        .iter()
        .copied()
        .filter(|tr| {
            if !matches!(tr.estado.as_str(), "aberta" | "enfileirada" | "entregue") {
                return false;
            }
            if let Some(cem) = concluida_em
                && tr.criado_em <= cem
            {
                return false;
            }
            let est = estado_por_troca.get(&tr.id).copied().unwrap_or_else(|| {
                let dest = tr
                    .destino_conversa_id
                    .and_then(|dcid| ctx.conv_do_pedido.get(&dcid));
                calcular_estado_delegado(Some(tr), dest, t, false)
            });
            matches!(
                est,
                EstadoDelegado::Trabalhando | EstadoDelegado::Enfileirado
            ) || (est == EstadoDelegado::Esperando && tem_sub_delegado_rodando)
        })
        .collect();

    let duv_aberta = duvs_item
        .iter()
        .copied()
        .find(|d| d.estado == "aberta" || d.estado == "respondida");
    let ent_principal = ents_item.first().copied();

    let a_caminho = i.estado == "decidido" || i.estado == "entregando";
    let saiu_em = i.decidido_em.unwrap_or(i.criado_em);
    let demorou =
        a_caminho && (conv.is_some_and(|c| c.estado == "arquivada") || t - saiu_em >= TRAVADO_MS);
    let marca_vista = if a_caminho && let Some(c) = conv {
        marca_do_item_vista(&c.vistas, i.id)
    } else {
        0
    };
    let chegou = a_caminho
        && conv.is_some_and(|c| !c.sessao.as_deref().unwrap_or("").is_empty())
        && (marca_vista > 0
            || (i.destino.as_deref() == Some("nova")
                && conv.and_then(|c| c.item_origem) == Some(i.id)));
    let no_destino = i.estado == "entregue" || chegou;
    let entregue_em = i.entregue_em.or(if chegou {
        Some(if marca_vista > 0 {
            marca_vista
        } else {
            saiu_em
        })
    } else {
        None
    });

    // Ativos (principal + colegas sem duplicar slug)
    let mut ativos: Vec<AtivoFluxo> = Vec::new();
    let mut ativos_vistos: HashSet<String> = HashSet::new();

    let fundo_vivo = conv.is_some_and(|c| {
        c.rodando > 0
            && c.situacao != "concluida"
            && ((c.parou_em.is_none() && t - c.ultima_atividade.unwrap_or(0) < JANELA_ATIVIDADE_MS)
                || c.parou_em.is_some_and(|p| t - p < TAREFA_FUNDO_MS))
    });

    let conv_em_atividade = i.estado != "cancelado"
        && prox.is_none()
        && no_destino
        && conv.is_some_and(|c| {
            c.situacao != "parada"
                && ((c.situacao == "trabalhando"
                    && c.limite.is_empty()
                    && t - c.ultima_atividade.unwrap_or(0) < JANELA_ATIVIDADE_MS)
                    || fundo_vivo
                    || entregue_em.is_some_and(|ee| {
                        c.parou_em.is_none_or(|p| p < ee)
                            && c.situacao != "concluida"
                            && c.situacao != "esperando"
                            && t - ee < JANELA_ATIVIDADE_MS
                    }))
        });

    if conv_em_atividade && let Some(c) = conv {
        let slug_princ = func_princ.map(|f| f.slug.clone());
        let nome_princ = func_princ
            .map(|f| format!("@{}", f.slug))
            .unwrap_or_else(|| {
                if !c.titulo.is_empty() {
                    c.titulo.clone()
                } else if !c.area.is_empty() {
                    c.area.clone()
                } else {
                    "Conversa".to_owned()
                }
            });
        ativos_vistos.insert(chave_ativo(slug_princ.as_deref(), &nome_princ));
        ativos.push(AtivoFluxo {
            tipo: "principal".to_owned(),
            slug: slug_princ,
            nome: nome_princ,
            funcionario_id: func_princ.map(|f| f.id).or(c.funcionario_id),
            modelo: if !c.modelo_atual.is_empty() {
                format!("{}/{}", c.agente, c.modelo_atual)
            } else {
                c.agente.clone()
            },
            detalhe: if fundo_vivo {
                format!("{} em 2º plano", c.rodando)
            } else {
                "executando".to_owned()
            },
            conversa_id: Some(c.id),
        });
    }

    if i.estado != "cancelado" {
        for tr in &trs_ativas {
            let fd = ctx.func_por_id.get(&tr.destino_funcionario_id);
            let cd = tr
                .destino_conversa_id
                .and_then(|dcid| ctx.conv_do_pedido.get(&dcid));
            let slug_col = fd.map(|f| f.slug.clone());
            let nome_col = fd
                .map(|f| format!("@{}", f.slug))
                .or_else(|| {
                    cd.filter(|c| !c.titulo.is_empty())
                        .map(|c| corta(&c.titulo, 40))
                })
                .unwrap_or_else(|| "sub chat".to_owned());
            let ch = chave_ativo(slug_col.as_deref(), &nome_col);
            if ativos_vistos.contains(&ch) {
                continue;
            }
            ativos_vistos.insert(ch);
            let modelo_col = cd
                .filter(|c| !c.modelo_atual.is_empty())
                .map(|c| format!("{}/{}", c.agente, c.modelo_atual))
                .or_else(|| {
                    cd.filter(|c| !c.agente.is_empty())
                        .map(|c| c.agente.clone())
                })
                .or_else(|| {
                    fd.filter(|f| !f.modelo.is_empty())
                        .map(|f| format!("{}/{}", f.harness, f.modelo))
                })
                .unwrap_or_default();
            ativos.push(AtivoFluxo {
                tipo: if tr.tipo == "revisao" {
                    "revisor".to_owned()
                } else {
                    "colega".to_owned()
                },
                slug: slug_col,
                nome: nome_col,
                funcionario_id: fd.map(|f| f.id).or_else(|| {
                    if tr.destino_funcionario_id > 0 {
                        Some(tr.destino_funcionario_id)
                    } else {
                        cd.and_then(|c| c.funcionario_id)
                    }
                }),
                modelo: modelo_col,
                detalhe: if tr.estado == "enfileirada" {
                    "na fila (aguardando vaga)".to_owned()
                } else if !tr.assunto.is_empty() {
                    tr.assunto.clone()
                } else {
                    tr.tipo.clone()
                },
                conversa_id: cd.map(|c| c.id),
            });
        }
    }

    let espera_pessoa_item = prox.is_none()
        && conv.is_some_and(|c| c.situacao == "esperando")
        && trs_ativas.is_empty()
        && conv.is_some_and(|c| !espera_eh_colega(&c.espera, Some(ctx.slugs_funcionarios)));
    let lim_item = conv.and_then(|c| ler_limite(&c.limite));
    let ret_item = ctx.retomada_por_item.get(&i.id);
    let entregando_travado = demorou && !chegou;
    let entrega_travada =
        ent_principal.is_some_and(|e| e.estado == "falhou" || e.revisao_estado == "bloqueado");
    let alguem_mexe =
        conv_em_atividade || !trs_ativas.is_empty() || duv_aberta.is_some() || espera_pessoa_item;
    let roteamento_adiado = i.estado == "pendente" && !i.erro.is_empty();

    // Ordem estrita dos 17 ramos de montarFluxoItem (S10)
    let fase = if i.estado == "cancelado" {
        "cancelado"
    } else if i.estado == "erro" {
        "erro"
    } else if roteamento_adiado {
        "adiado"
    } else if i.estado == "pendente" {
        "roteando"
    } else if a_caminho && !chegou {
        "entregando"
    } else if ent_principal.is_some_and(|e| e.estado == "no_ar") {
        "concluido"
    } else if ent_principal.is_some_and(|e| e.estado == "subindo") {
        "subindo"
    } else if ent_principal.is_some_and(|e| e.revisao_estado == "em_revisao") {
        "revisao"
    } else if entrega_travada && !alguem_mexe {
        "erro"
    } else if ent_principal
        .is_some_and(|e| !entrega_travada && (e.estado == "pronta" || e.estado == "aprovada"))
    {
        "pronto_subir"
    } else if duv_aberta.is_some() || espera_pessoa_item {
        "esperando_voce"
    } else if !trs_ativas.is_empty() {
        "aguardando_colegas"
    } else if conv_em_atividade {
        "trabalhando"
    } else if prox.is_some() || conv.is_some_and(|c| c.situacao == "concluida") {
        "concluido"
    } else if conv.is_some_and(|c| {
        c.situacao == "parada"
            || (!c.limite.is_empty()
                && c.parou_em.is_some_and(|p| {
                    entregue_em.is_some_and(|ee| p >= ee) && p >= c.pessoa_em.unwrap_or(0)
                }))
    }) {
        "parou"
    } else if conv.is_some_and(|c| {
        c.parou_em
            .is_some_and(|p| entregue_em.is_some_and(|ee| p >= ee))
    }) {
        "concluido"
    } else {
        "parou"
    };

    let motivo_parou = if fase != "parou" {
        String::new()
    } else if conv.is_some_and(|c| c.situacao == "parada") {
        "usuario".to_owned()
    } else {
        lim_item
            .as_ref()
            .map(|l| l.tipo.clone())
            .unwrap_or_else(|| "sem_sinal".to_owned())
    };
    let parou_por_erro = fase == "parou" && lim_item.as_ref().is_some_and(|l| l.tipo == "erro");

    let avancou = matches!(
        fase,
        "concluido" | "pronto_subir" | "esperando_voce" | "subindo"
    );
    let seguiu_depois = |quando: i64| -> bool {
        let depois = quando + FOLGA_SEGUIU_MS;
        ents_item.iter().any(|e| e.atualizado_em > depois)
            || duvs_item.iter().any(|d| d.criado_em > depois)
            || conv.is_some_and(|c| {
                c.parou_em.unwrap_or(0) > depois
                    || (c.situacao_de == "agente" && c.situacao_em.unwrap_or(0) > depois)
                    || (conv_em_atividade && c.ultima_atividade.unwrap_or(0) > depois)
            })
    };
    let eh_superada = |tr: &TrocaDados| -> bool {
        erro_foi_superado(tr, &trs)
            || (tr.estado == "erro"
                && (avancou || seguiu_depois(tr.fim_em.unwrap_or(tr.atualizado_em))))
    };

    let em_ajuste = ent_principal.is_some_and(|e| {
        e.revisao_estado == "bloqueado"
            && e.estado != "falhou"
            && e.estado != "no_ar"
            && alguem_mexe
    });

    // Etapas do stepper visual
    let mut etapas = vec![
        EtapaFluxo {
            chave: "recebido".to_owned(),
            rotulo: "Recebido".to_owned(),
            estado: "ok".to_owned(),
            detalhe: "Na Caixa".to_owned(),
            em: Some(i.criado_em),
        },
        EtapaFluxo {
            chave: "roteamento".to_owned(),
            rotulo: if roteamento_adiado {
                "Aguardando cota".to_owned()
            } else if i.quem == "pessoa" {
                "Direcionado".to_owned()
            } else {
                "Roteado".to_owned()
            },
            estado: if i.estado == "erro" {
                "erro"
            } else if roteamento_adiado {
                "espera"
            } else if i.estado == "pendente" {
                "ativo"
            } else if i.estado == "cancelado" && i.decidido_em.is_none() {
                "pendente"
            } else {
                "ok"
            }
            .to_owned(),
            detalhe: if i.estado == "erro" {
                if i.erro.is_empty() {
                    "falhou".to_owned()
                } else {
                    i.erro.clone()
                }
            } else if roteamento_adiado {
                corta(&i.erro, 90)
            } else if i.estado == "pendente" {
                format!("roteador {}", i.modelo)
            } else if i.estado == "cancelado" && i.decidido_em.is_none() {
                "parado antes".to_owned()
            } else if let Some(dur) = i.duracao_ms
                && dur > 0
            {
                let dec = ((dur as f64) / 100.0).round() / 10.0;
                format!("{dec}s")
            } else if i.quem == "pessoa" {
                "direto".to_owned()
            } else {
                "ok".to_owned()
            },
            em: i.decidido_em,
        },
        EtapaFluxo {
            chave: "execucao".to_owned(),
            rotulo: func_princ
                .map(|f| format!("@{}", f.slug))
                .unwrap_or_else(|| "Agente".to_owned()),
            estado: if i.estado == "pendente"
                || i.estado == "erro"
                || (i.estado == "cancelado" && i.entregue_em.is_none())
            {
                "pendente"
            } else if i.estado == "cancelado" {
                "espera"
            } else if a_caminho && !chegou {
                if demorou { "espera" } else { "ativo" }
            } else if duv_aberta.is_some() || espera_pessoa_item {
                "espera"
            } else if conv_em_atividade {
                "ativo"
            } else if fase == "parou" {
                "espera"
            } else {
                "ok"
            }
            .to_owned(),
            detalhe: if i.estado == "cancelado" {
                if i.entregue_em.is_some() {
                    "parado por ti".to_owned()
                } else {
                    "cancelado antes".to_owned()
                }
            } else if no_destino {
                conv.map(|c| {
                    if !c.modelo_atual.is_empty() {
                        format!("{}/{}", c.agente, c.modelo_atual)
                    } else if !c.agente.is_empty() {
                        c.agente.clone()
                    } else {
                        "em andamento".to_owned()
                    }
                })
                .unwrap_or_else(|| "em andamento".to_owned())
            } else if demorou {
                let msg = if i.erro.is_empty() {
                    "o pedido não chegou na conversa"
                } else {
                    &i.erro
                };
                corta(msg, 90)
            } else if i.estado == "entregando" {
                "abrindo conversa".to_owned()
            } else {
                i.modelo_tarefa.clone()
            },
            em: entregue_em,
        },
    ];

    if !trs.is_empty() {
        let trs_efetivas: Vec<&TrocaDados> =
            trs.iter().copied().filter(|tr| !eh_superada(tr)).collect();
        let base = if trs_efetivas.is_empty() {
            &trs
        } else {
            &trs_efetivas
        };
        let resp = base
            .iter()
            .filter(|tr| tr.estado == "devolvida" || tr.estado == "respondida")
            .count();
        let erro_tr = base
            .iter()
            .any(|tr| tr.estado == "erro" && !eh_superada(tr));
        let na_fila_tr = base.iter().filter(|tr| tr.estado == "enfileirada").count();
        let detalhe = if na_fila_tr > 0 && na_fila_tr == trs_ativas.len() {
            format!("{na_fila_tr} na fila (aguardando vaga)")
        } else {
            base.iter()
                .take(3)
                .map(|tr| {
                    ctx.func_por_id
                        .get(&tr.destino_funcionario_id)
                        .map(|f| format!("@{}", f.slug))
                        .unwrap_or_else(|| "sub chat".to_owned())
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        etapas.push(EtapaFluxo {
            chave: "colaboracao".to_owned(),
            rotulo: format!("Equipe ({resp}/{})", base.len()),
            estado: if erro_tr {
                "erro"
            } else if !trs_ativas.is_empty() {
                if na_fila_tr == trs_ativas.len() {
                    "espera"
                } else {
                    "ativo"
                }
            } else {
                "ok"
            }
            .to_owned(),
            detalhe,
            em: trs.last().map(|tr| tr.atualizado_em),
        });
    }

    if let Some(primeira_duv) = duvs_item.first().copied() {
        let ref_duv = duv_aberta.unwrap_or(primeira_duv);
        etapas.push(EtapaFluxo {
            chave: "duvida".to_owned(),
            rotulo: if duv_aberta.is_some() {
                "Esperando ti".to_owned()
            } else {
                "Respondida".to_owned()
            },
            estado: if duv_aberta.is_some() { "espera" } else { "ok" }.to_owned(),
            detalhe: corta(&ref_duv.pergunta, 70),
            em: Some(ref_duv.criado_em),
        });
    }

    if let Some(ent) = ent_principal {
        let est_ent = if ent.estado == "no_ar" {
            "ok"
        } else if em_ajuste {
            "espera"
        } else if ent.estado == "falhou" || ent.revisao_estado == "bloqueado" {
            "erro"
        } else if ent.estado == "subindo" || ent.revisao_estado == "em_revisao" {
            "ativo"
        } else {
            "espera"
        };
        let rotulo = if ent.estado == "no_ar" {
            "No ar"
        } else if em_ajuste {
            "Ajustes da revisão"
        } else if ent.revisao_estado == "em_revisao" {
            "Revisão"
        } else if ent.estado == "subindo" {
            "Subindo"
        } else if ent.revisao_estado == "bloqueado" {
            "Revisão barrou"
        } else {
            "Pronto p/ subir"
        };
        etapas.push(EtapaFluxo {
            chave: "entrega".to_owned(),
            rotulo: rotulo.to_owned(),
            estado: est_ent.to_owned(),
            detalhe: format!("{} · {}", ent.produto, ent.branch),
            em: Some(ent.atualizado_em),
        });
    } else {
        let det_parou = if motivo_parou == "usuario" {
            "parado por ti".to_owned()
        } else if parou_por_erro {
            let txt = lim_item
                .as_ref()
                .map(|l| l.texto.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("erro do agente");
            corta(txt, 70)
        } else if ret_item.is_some_and(|r| r.estado == "esgotada") {
            let r = ret_item
                .map(|x| (x.tentativas, x.max_tentativas))
                .unwrap_or((0, 0));
            format!("auto-retomada esgotada ({}/{})", r.0, r.1)
        } else if let Some(ref lim) = lim_item {
            if lim.tipo == "interrompido" {
                "turno caiu no meio".to_owned()
            } else {
                "parou no limite ou caiu".to_owned()
            }
        } else {
            "sem sinal de vida".to_owned()
        };
        etapas.push(EtapaFluxo {
            chave: "fim".to_owned(),
            rotulo: match fase {
                "cancelado" => "Parado",
                "esperando_voce" => "Por ti",
                "parou" => "Parou",
                _ => "Concluído",
            }
            .to_owned(),
            estado: if fase == "concluido" {
                "ok"
            } else if fase == "cancelado" {
                "pendente"
            } else if (parou_por_erro || ret_item.is_some_and(|r| r.estado == "esgotada"))
                && fase == "parou"
            {
                "erro"
            } else if fase == "esperando_voce" || fase == "parou" {
                "espera"
            } else {
                "pendente"
            }
            .to_owned(),
            detalhe: if fase == "cancelado" {
                "parado por ti".to_owned()
            } else if fase == "esperando_voce" {
                let d = conv
                    .filter(|c| !c.espera.is_empty())
                    .map(|c| c.espera.as_str())
                    .or_else(|| duv_aberta.map(|d| d.pergunta.as_str()))
                    .unwrap_or("aguardando decisão");
                corta(d, 70)
            } else if fase == "parou" {
                det_parou
            } else {
                String::new()
            },
            em: if matches!(fase, "concluido" | "parou" | "cancelado") {
                conv.and_then(|c| c.parou_em.or(c.ultima_atividade))
                    .or(i.entregue_em)
                    .or(i.decidido_em)
                    .or(Some(i.criado_em))
            } else {
                None
            },
        });
    }

    let problema = fase != "concluido"
        && fase != "cancelado"
        && motivo_parou != "usuario"
        && (fase == "erro"
            || fase == "parou"
            || entregando_travado
            || etapas.iter().any(|e| e.estado == "erro"));

    let retomada = ret_item.map(|r| RetomadaResumo {
        estado: r.estado.clone(),
        motivo: r.motivo.clone(),
        tentativas: r.tentativas,
        max_tentativas: r.max_tentativas,
        ultimo_erro: corta(&r.ultimo_erro, 180),
        ultima_tentativa_em: r.ultima_tentativa_em,
    });

    let trocas_out = trs
        .iter()
        .map(|tr| {
            let dest_func = ctx.func_por_id.get(&tr.destino_funcionario_id);
            TrocaFluxo {
                id: tr.id,
                tipo: tr.tipo.clone(),
                origem_slug: tr
                    .origem_funcionario_id
                    .and_then(|fid| ctx.func_por_id.get(&fid))
                    .map(|f| f.slug.clone())
                    .or_else(|| func_princ.map(|f| f.slug.clone())),
                destino_slug: dest_func.map(|f| f.slug.clone()),
                destino_nome: dest_func
                    .map(|f| f.nome.clone())
                    .unwrap_or_else(|| "Colega".to_owned()),
                assunto: tr.assunto.clone(),
                estado: tr.estado.clone(),
                superada: eh_superada(tr),
                parecer: tr.parecer.clone(),
                resposta: if tr.resposta.is_empty() {
                    String::new()
                } else {
                    corta(&tr.resposta, 220)
                },
                criado_em: tr.criado_em,
                fim_em: tr.fim_em,
                conversa_id: tr.destino_conversa_id,
            }
        })
        .collect();

    FluxoItem {
        fase: fase.to_owned(),
        adiado: roteamento_adiado,
        motivo_adiado: if roteamento_adiado {
            corta(&i.erro, 240)
        } else {
            String::new()
        },
        motivo_parou,
        problema,
        conferir: prox.is_none() && conv.is_some_and(|c| ctx.conferir_ids.contains(&c.id)),
        entregando_travado,
        retomada,
        etapas,
        ativos,
        modelo_atual: conv
            .map(|c| {
                if !c.modelo_atual.is_empty() {
                    format!("{}/{}", c.agente, c.modelo_atual)
                } else {
                    c.agente.clone()
                }
            })
            .unwrap_or_default(),
        situacao: conv.map(|c| c.situacao.clone()).unwrap_or_default(),
        espera: conv.map(|c| c.espera.clone()).unwrap_or_default(),
        ultima_resposta: conv
            .filter(|c| !c.ultima_resposta.is_empty())
            .map(|c| corta(&c.ultima_resposta, 260))
            .unwrap_or_default(),
        rodando: if fundo_vivo {
            conv.map_or(0, |c| c.rodando)
        } else {
            0
        },
        trocas: trocas_out,
        coordenacao: if matches!(i.estado.as_str(), "cancelado" | "concluido" | "arquivado") {
            None
        } else {
            calcular_coordenacao(
                conv,
                i.conversa_id
                    .filter(|_| origem_visivel)
                    .and_then(|cid| ctx.trocas_por_origem.get(&cid))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                ret_item,
                i.conversa_id
                    .and_then(|cid| ctx.recuperada_de.and_then(|m| m.get(&cid)).copied()),
            )
        },
    }
}

// ── Grafo de colisões de escopo em estado() (S12) ───────────────────────────────────────────

/// **S12 (otimização):** só calcula o grafo de colisões de escopo quando a projeção `?aba=`
/// realmente exibe cartões de conversa com escopo (`""`, `"conversas"`, `"caixa"`, `"desktop"`).
pub fn aba_precisa_colisoes_escopo(aba: &str) -> bool {
    matches!(aba.trim(), "" | "conversas" | "caixa" | "desktop")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColisaoEscopoTela {
    pub conversa: i64,
    pub titulo: String,
    pub onde: String,
    pub alheia: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscopoNaTela {
    pub arquivos: Vec<String>,
    pub recursos: Vec<String>,
    pub por: String,
    pub colisoes: Vec<ColisaoEscopoTela>,
}

/// Calcula colisões de escopo entre conversas ativas da mesma área pertencentes a `email_pessoa`
/// ou a `emails_autorizados`, ignorando ancestrais via BFS (teto 16 nós), limitando a 5 colisões
/// por conversa e redigindo título de conversas de outras pessoas como `"conversa de <nome>"`.
pub fn calcular_colisoes_escopo(
    email_pessoa: &str,
    area_casa: &str,
    emails_autorizados: &HashSet<String>,
    convs_com_escopo: &[ConversaDados],
    pais_grafo: &HashMap<i64, Vec<i64>>,
    nomes_alheios: &HashMap<String, String>,
    agora: i64,
) -> HashMap<i64, EscopoNaTela> {
    let mut validas: Vec<(&ConversaDados, EscopoGuardado)> = Vec::new();
    for c in convs_com_escopo {
        if c.email != email_pessoa && !emails_autorizados.contains(&c.email) {
            continue;
        }
        if let Some(esc) = escopo_que_vale(
            &ConversaEscopo {
                estado: &c.estado,
                situacao: &c.situacao,
                escopo: &c.escopo,
                ultima_atividade: c.ultima_atividade,
                atualizado_em: c.atualizado_em,
            },
            agora,
        ) {
            validas.push((c, esc));
        }
    }

    let mut anc_cache: HashMap<i64, HashSet<i64>> = HashMap::new();
    let mut ancestrais_de = |id: i64| -> HashSet<i64> {
        if let Some(s) = anc_cache.get(&id) {
            return s.clone();
        }
        let mut s = HashSet::new();
        let mut fila = VecDeque::new();
        if let Some(ps) = pais_grafo.get(&id) {
            for &p in ps {
                fila.push_back(p);
            }
        }
        while let Some(x) = fila.pop_front() {
            if s.len() >= MAX_ANCESTRAIS_ESCOPO {
                break;
            }
            if x == id || !s.insert(x) {
                continue;
            }
            if let Some(ps) = pais_grafo.get(&x) {
                for &p2 in ps {
                    if !s.contains(&p2) {
                        fila.push_back(p2);
                    }
                }
            }
        }
        anc_cache.insert(id, s.clone());
        s
    };

    fn area_de<'a>(c: &'a ConversaDados, padrao: &'a str) -> &'a str {
        if c.area_trabalho.is_empty() {
            padrao
        } else {
            &c.area_trabalho
        }
    }

    let mut colisoes_mapa: HashMap<i64, Vec<ColisaoEscopoTela>> = HashMap::new();
    for i in 0..validas.len() {
        for j in (i + 1)..validas.len() {
            let (ca, ea) = &validas[i];
            let (cb, eb) = &validas[j];
            if area_de(ca, area_casa) != area_de(cb, area_casa) {
                continue;
            }
            if ancestrais_de(ca.id).contains(&cb.id) || ancestrais_de(cb.id).contains(&ca.id) {
                continue;
            }
            let Some(col) = colisao_entre(&ea.como_escopo(), &eb.como_escopo()) else {
                continue;
            };
            let onde_ab = texto_da_colisao(&col);
            let mut col_ba = col.clone();
            col_ba.arquivos = col
                .arquivos
                .iter()
                .map(|(x, y)| (y.clone(), x.clone()))
                .collect();
            let onde_ba = texto_da_colisao(&col_ba);

            for (meu, dela, onde) in [(ca, cb, onde_ab), (cb, ca, onde_ba)] {
                if meu.email != email_pessoa {
                    continue;
                }
                let lista = colisoes_mapa.entry(meu.id).or_default();
                if lista.len() >= MAX_COLISOES_POR_CONVERSA {
                    continue;
                }
                let alheia = dela.email != email_pessoa;
                let titulo = if alheia {
                    let nome = nomes_alheios
                        .get(&dela.email)
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("outra pessoa do time");
                    format!("conversa de {nome}")
                } else {
                    let base = if !dela.titulo.is_empty() {
                        dela.titulo.clone()
                    } else if !dela.area.is_empty() {
                        dela.area.clone()
                    } else {
                        format!("conversa #{}", dela.id)
                    };
                    corta(&base, 80)
                };
                lista.push(ColisaoEscopoTela {
                    conversa: dela.id,
                    titulo,
                    onde: corta(&onde, 240),
                    alheia,
                });
            }
        }
    }

    let mut out = HashMap::with_capacity(validas.len());
    for (c, esc) in validas {
        if c.email != email_pessoa && !emails_autorizados.contains(&c.email) {
            continue;
        }
        let por_str = serde_json::to_value(esc.por)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "escopo".to_owned());
        out.insert(
            c.id,
            EscopoNaTela {
                arquivos: esc.arquivos,
                recursos: esc.recursos,
                por: por_str,
                colisoes: colisoes_mapa.remove(&c.id).unwrap_or_default(),
            },
        );
    }
    out
}

#[cfg(test)]
mod testes_caixa_paridade {
    use super::*;

    #[test]
    fn validar_modelo_roteador_aceita_jev_claude_e_agente_barra() {
        assert_eq!(validar_modelo_roteador("jev").as_deref(), Ok("jev"));
        assert_eq!(
            validar_modelo_roteador("claude-haiku-4-5").as_deref(),
            Ok("claude-haiku-4-5")
        );
        assert!(validar_modelo_roteador("codex/gpt-5.4").is_ok());
        assert_eq!(
            validar_modelo_roteador("antigravity/gemini-helium-low").as_deref(),
            Ok("antigravity/gemini-helium-low")
        );
        assert!(validar_modelo_roteador("antigravity/gemini-3-flash").is_ok());
        assert!(validar_modelo_roteador("").is_err());
        assert!(validar_modelo_roteador("desconhecido/foo").is_err());
        assert!(validar_modelo_roteador("codex/foo bar").is_err());
    }

    #[test]
    fn validar_campos_opcoes_item_caixa() {
        assert_eq!(
            validar_anexos_ids_item(&["anx_1".to_owned(), "anx_2".to_owned()]),
            Ok(vec!["anx_1".to_owned(), "anx_2".to_owned()])
        );
        assert!(validar_anexos_ids_item(&["anx_1".to_owned(), "anx_1".to_owned()]).is_err());
        assert!(validar_anexos_ids_item(&["anx/1".to_owned()]).is_err());
        let onze: Vec<String> = (0..11).map(|i| format!("anx_{i}")).collect();
        assert!(validar_anexos_ids_item(&onze).is_err());

        assert_eq!(validar_no_id_item("no-vps-1").as_deref(), Ok("no-vps-1"));
        assert_eq!(validar_no_id_item("pc:pc-leo").as_deref(), Ok("pc:pc-leo"));
        assert!(validar_no_id_item("pc:").is_err());
        assert!(validar_no_id_item("no/../x").is_err());

        assert_eq!(
            validar_pasta_item("projetos/app").as_deref(),
            Ok("projetos/app")
        );
        assert!(validar_pasta_item("../segredo").is_err());
        assert!(validar_pasta_item("a\0b").is_err());

        assert_eq!(
            validar_modo_item(&json!("automatico")),
            Ok(Some(json!({"classe": "automatico"})))
        );
        assert_eq!(
            validar_modo_item(&json!({"classe": "plano"})),
            Ok(Some(json!({"classe": "planejamento"})))
        );
        assert!(validar_modo_item(&json!("invalido")).is_err());
        assert!(validar_modo_item(&json!({"classe": "nao_existe"})).is_err());

        assert_eq!(
            validar_origem_entrada_item("ditado").as_deref(),
            Ok("ditado")
        );
        assert_eq!(
            validar_origem_entrada_item("compartilhar").as_deref(),
            Ok("compartilhar")
        );
        assert_eq!(
            validar_origem_entrada_item("fila_offline").as_deref(),
            Ok("fila_offline")
        );
        assert!(validar_origem_entrada_item("desconhecida").is_err());

        assert!(validar_contexto_tela_item(&json!({"rota": "/caixa"})).is_ok());
        assert!(validar_contexto_tela_item(&json!("texto")).is_err());
        let grande = json!({ "x": "a".repeat(MAX_CONTEXTO_TELA_BYTES + 64) });
        assert!(validar_contexto_tela_item(&grande).is_err());
    }

    #[test]
    fn opcoes_roteador_padrao_expoe_jev_modelos_com_barra_e_permissoes() {
        let ops = opcoes_roteador_padrao();
        assert_eq!(
            ops.modelos_roteador.first().map(|m| m.valor.as_str()),
            Some("jev")
        );
        assert!(
            ops.modelos_roteador
                .iter()
                .any(|m| m.valor == MODELO_ROTEADOR_PADRAO),
            "modelos_roteador deve listar o padrão Helium ({MODELO_ROTEADOR_PADRAO})"
        );
        assert!(
            ops.modelos_roteador
                .iter()
                .any(|m| m.valor.starts_with("codex/")),
            "modelos_roteador deve listar modelos codex/*"
        );
        assert!(!ops.modelos_tarefa.is_empty());
        for m in &ops.modelos_tarefa {
            assert!(
                ops.modelos_roteador.iter().any(|r| r.valor == m.valor),
                "modelos_roteador deve incluir todo modelo de modelos_tarefa: faltou {}",
                m.valor
            );
        }
        for m in &ops.modelos_roteador {
            assert!(
                validar_modelo_roteador(&m.valor).is_ok(),
                "validar_modelo_roteador deve aceitar {}",
                m.valor
            );
        }
        assert!(!ops.esforcos.is_empty());
        assert!(ops.esforcos_por_agente.contains_key("claude"));
        assert!(ops.esforcos_por_agente.contains_key("codex"));
        assert!(ops.permissoes.iter().any(|p| p.valor == "manual"));
        assert!(ops.permissoes.iter().any(|p| p.valor == "bypass"));
    }
}
