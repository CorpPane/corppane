//! Fila de tarefas da pasta de trabalho (`operacao/tarefas`), projeções e ciclo de pedidos.
//!
//! Portado de `lib/tarefas.ts` com leitura limitada (`Read::take` <= 4 MiB), validação anti-symlink,
//! gravação atômica `0o600`/`0o750`, fuso `America/Sao_Paulo` em `id_do_titulo` e desacoplamento
//! total de nomes legados da plataforma antiga.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::texto::{
    bytes_para_hex, cortar_chars, data_br, definir_permissao, dentro_de_raiz, dia_compacto_br,
    garantir_dir_seguro, hex_aleatorio, iso_utc_ms, ler_arquivo_limitado, parsear_dia_iso_utc_ms,
    sem_acento_minusculo, usuario_seguro,
};

pub const MAX_PENDENTES: usize = 20;
pub const GUARDA_PEDIDOS: usize = 80;
pub const PEDIDO_VELHO_MS: i64 = 10 * 60_000;
pub const ROTEADOR_LONGE_MS: i64 = 15 * 60_000;
pub const MAX_ARQUIVO_TAREFAS: usize = 4_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatusTarefa {
    #[serde(rename = "em-andamento")]
    EmAndamento,
    #[serde(rename = "retomar")]
    Retomar,
    #[serde(rename = "prontas")]
    Prontas,
    #[serde(rename = "bloqueadas")]
    Bloqueadas,
    #[serde(rename = "concluidas")]
    Concluidas,
}

impl StatusTarefa {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmAndamento => "em-andamento",
            Self::Retomar => "retomar",
            Self::Prontas => "prontas",
            Self::Bloqueadas => "bloqueadas",
            Self::Concluidas => "concluidas",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OndeTarefa {
    #[default]
    Vps,
    Pc,
}

impl<'de> Deserialize<'de> for OndeTarefa {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer).unwrap_or(None);
        Ok(match opt.as_deref() {
            Some("pc") => Self::Pc,
            _ => Self::Vps,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloqueioTarefa {
    pub motivo: Option<String>,
    pub condicao: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoHistoricoTarefa {
    pub quando: Option<i64>,
    pub evento: String,
    pub por: Option<String>,
    pub nota: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tarefa {
    pub id: String,
    pub titulo: String,
    pub status: StatusTarefa,
    #[serde(default)]
    pub prioridade: Option<i64>,
    #[serde(default)]
    pub espera: bool,
    #[serde(default)]
    pub pede: Option<String>,
    #[serde(default)]
    pub objetivo: Option<String>,
    #[serde(default)]
    pub escopo: Option<String>,
    #[serde(default)]
    pub autorizacao: Option<String>,
    #[serde(default)]
    pub nota: Option<String>,
    #[serde(default)]
    pub bloqueio: Option<BloqueioTarefa>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub agente: Option<String>,
    #[serde(default)]
    pub criada: Option<i64>,
    #[serde(default)]
    pub atualizada: Option<i64>,
    #[serde(default)]
    pub concluida: Option<i64>,
    #[serde(default)]
    pub evidencia: Option<String>,
    #[serde(default)]
    pub testes: Option<i64>,
    #[serde(default)]
    pub onde: OndeTarefa,
    #[serde(default)]
    pub historico: Vec<EventoHistoricoTarefa>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetratoTarefas {
    pub tipo: String,
    pub em: i64,
    pub area: Option<String>,
    #[serde(default)]
    pub erro: Option<String>,
    #[serde(default)]
    pub tarefas: Vec<Tarefa>,
    #[serde(default)]
    pub concluidas: Vec<Tarefa>,
    #[serde(default, rename = "concluidasTotal")]
    pub concluidas_total: i64,
    #[serde(default)]
    pub ilegiveis: i64,
    #[serde(default)]
    pub recebido: i64,
    #[serde(default)]
    pub de: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReciboTarefa {
    pub tipo: String,
    pub pedido: String,
    pub ok: bool,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub erro: Option<String>,
    #[serde(default)]
    pub aviso: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FazerPendente {
    pub texto: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoTarefa {
    pub id: String,
    pub acao: String,
    pub tarefa: String,
    pub titulo: String,
    pub estado: String,
    pub erro: String,
    pub aviso: String,
    #[serde(rename = "criadoEm")]
    pub criado_em: i64,
    #[serde(rename = "fimEm")]
    pub fim_em: Option<i64>,
    pub item: Option<i64>,
    pub resumo: String,
    #[serde(default)]
    pub fazer: Option<FazerPendente>,
    pub email: String,
    pub nome: String,
    #[serde(default)]
    pub via: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PessoaTarefa {
    pub email: String,
    pub nome: String,
    pub usuario: Option<String>,
    pub via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaTarefa {
    pub id: String,
    pub caminho: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaCriarTarefa {
    pub titulo: String,
    pub objetivo: String,
    pub proxima: Option<String>,
    pub escopo: Option<String>,
    pub autorizacao: Option<String>,
    pub prioridade: Option<i64>,
    pub id: Option<String>,
    pub fazer: bool,
    pub texto: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaAnotarTarefa {
    pub nota: Option<String>,
    pub prioridade: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoTarefas {
    pub ligada: bool,
    pub versao: String,
    pub erro: String,
    pub em: Option<i64>,
    pub abertas: usize,
    pub esperando: usize,
    pub pendentes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoTarefaTela {
    pub id: String,
    pub acao: String,
    pub tarefa: String,
    pub titulo: String,
    pub estado: String,
    pub erro: String,
    pub aviso: String,
    pub criado_em: i64,
    pub fim_em: Option<i64>,
    pub item: Option<i64>,
    pub resumo: String,
    pub fazer: bool,
    pub nome: String,
    pub minha: bool,
    pub item_estado: Option<String>,
    pub pode_cancelar: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListaTarefas {
    pub agora: i64,
    pub resumo: ResumoTarefas,
    pub area: Option<String>,
    pub area_id: String,
    pub recebido: Option<i64>,
    pub onde_aqui: OndeTarefa,
    pub velha: bool,
    pub tarefas: Vec<Tarefa>,
    pub concluidas: Vec<Tarefa>,
    pub concluidas_total: i64,
    pub pedidos: Vec<PedidoTarefaTela>,
}

/// Ações diretas da tela `/agenda` (N3-B: `POST /api/v1/agenda/tarefas/{id}/acao`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcaoTarefaTela {
    Concluir,
    Reabrir,
    Aprovar,
    Negar,
    Bloquear,
    Dono,
    Mover,
}

impl AcaoTarefaTela {
    pub fn parse(bruta: &str) -> Option<Self> {
        match bruta.trim() {
            "concluir" => Some(Self::Concluir),
            "reabrir" => Some(Self::Reabrir),
            "aprovar" => Some(Self::Aprovar),
            "negar" => Some(Self::Negar),
            "bloquear" => Some(Self::Bloquear),
            "dono" => Some(Self::Dono),
            "mover" => Some(Self::Mover),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Concluir => "concluir",
            Self::Reabrir => "reabrir",
            Self::Aprovar => "aprovar",
            Self::Negar => "negar",
            Self::Bloquear => "bloquear",
            Self::Dono => "dono",
            Self::Mover => "mover",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntradaAcaoTarefaTela {
    pub motivo: Option<String>,
    pub nota: Option<String>,
    pub condicao: Option<String>,
    pub evidencia: Option<String>,
    pub dono: Option<String>,
    pub para: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResultadoAcaoTarefaTela {
    pub pedido_id: String,
    pub acao: String,
    pub tarefa_id: String,
    pub status_anterior: StatusTarefa,
    pub status: StatusTarefa,
    pub owner: Option<String>,
}

/// Valida o formato de id de tarefa: `^[a-z0-9-]{3,64}$`.
pub fn id_tarefa_valido(id: &str) -> bool {
    let b = id.as_bytes();
    (3..=64).contains(&b.len())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Valida identificador de dono/funcionário (`^[a-z0-9][a-z0-9._:-]{0,79}$`, sem `@`).
pub fn dono_tarefa_valido(dono: &str) -> bool {
    let b = dono.as_bytes();
    if b.is_empty() || b.len() > 80 {
        return false;
    }
    let primeiro_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    primeiro_ok
        && b[1..].iter().all(|&c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, b'.' | b'_' | b':' | b'-')
        })
}

/// Valida o formato de id de pedido na fila: `^[a-z0-9]{6,32}$`.
pub fn id_pedido_valido(id: &str) -> bool {
    let b = id.as_bytes();
    (6..=32).contains(&b.len())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Valida id de área seguro para compor nome de arquivo local (`area-<id>.json`).
fn area_id_seguro(area: &str) -> Result<(), Recusa> {
    let ok = !area.is_empty()
        && area.len() <= 80
        && area
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !ok {
        return Err(Recusa::entrada_invalida("Identificador de área inválido."));
    }
    Ok(())
}

/// Evita que texto começando com `--` seja interpretado como opção de CLI (troca por travessão `—`).
pub fn sem_opcao(v: &str) -> String {
    let hifens = v.bytes().take_while(|&b| b == b'-').count();
    if hifens >= 2 {
        format!("—{}", &v[hifens..])
    } else {
        v.to_owned()
    }
}

/// Gera id de tarefa a partir do título (minúsculas sem acento, hífens, até 50 chars + data BR).
pub fn id_do_titulo(titulo: &str, agora_ms: i64) -> String {
    let limpo = sem_acento_minusculo(titulo);
    let mut slug = String::new();
    let mut prev_hifen = true;
    for c in limpo.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
            prev_hifen = false;
        } else if !prev_hifen {
            slug.push('-');
            prev_hifen = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    let mut base: String = slug.chars().take(50).collect();
    while base.ends_with('-') {
        base.pop();
    }
    let prefixo = if base.len() >= 3 {
        base.as_str()
    } else {
        "tarefa"
    };
    let dia = dia_compacto_br(agora_ms);
    format!("{prefixo}-{dia}")
}

/// Texto padrão gerado ao clicar em "Mandar fazer" numa tarefa da fila.
pub fn texto_fazer(id: &str, titulo: &str, status: &str, extra: Option<&str>) -> String {
    let mut linhas = vec![format!(
        "Toca a tarefa `{id}` da fila (operacao/tarefas, agora em {status}): {titulo}"
    )];
    if let Some(ex) = extra.filter(|s| !s.is_empty()) {
        linhas.push(String::new());
        linhas.push(ex.to_owned());
    }
    linhas.push(String::new());
    linhas.push(format!(
        "Lê ela inteira com `node scripts/tarefas.mjs mostrar --id {id}` e segue o ciclo da fila: `iniciar` com esta conversa como owner, \
         `checkpoint` a cada passo, `bloquear` com `espera-leo: sim` no motivo se o próximo passo depender de mim, \
         e `concluir` só com evidência que cite cada teste da tarefa."
    ));
    linhas.join("\n")
}

/// Extrai a primeira menção `@slug` (`[a-z0-9][a-z0-9-]{1,48}`) precedida por início ou espaço/`(`.
pub fn extrair_mencao_slug(texto: &str) -> Option<String> {
    let chars: Vec<char> = texto.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        if c != '@' {
            continue;
        }
        let prev_ok = idx == 0 || chars[idx - 1].is_whitespace() || chars[idx - 1] == '(';
        if !prev_ok {
            continue;
        }
        let mut slug = String::new();
        for &ch in chars.iter().skip(idx + 1) {
            let low = ch.to_ascii_lowercase();
            if slug.is_empty() {
                if low.is_ascii_lowercase() || low.is_ascii_digit() {
                    slug.push(low);
                } else {
                    break;
                }
            } else if (low.is_ascii_lowercase() || low.is_ascii_digit() || low == '-')
                && slug.len() < 49
            {
                slug.push(low);
            } else {
                break;
            }
        }
        let fim_idx = idx + 1 + slug.len();
        let fronteira_ok = fim_idx >= chars.len()
            || !(chars[fim_idx].is_ascii_alphanumeric() || chars[fim_idx] == '_');
        if slug.len() >= 2 && fronteira_ok {
            return Some(slug);
        }
    }
    None
}

fn primeiro_nome(p: &PessoaTarefa) -> String {
    let base = if !p.nome.trim().is_empty() {
        p.nome.trim()
    } else {
        p.email.split('@').next().unwrap_or("alguém")
    };
    base.split_whitespace()
        .next()
        .unwrap_or("alguém")
        .to_owned()
}

fn por_de(usuario: &str) -> String {
    let bruto = format!("orquestrador-{usuario}").to_lowercase();
    bruto
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, '_' | '.' | '@' | ':' | '-')
            {
                c
            } else {
                '-'
            }
        })
        .take(80)
        .collect()
}

fn validar_texto_obrigatorio(valor: &str, campo: &str, max: usize) -> Result<String, Recusa> {
    let t = valor.trim();
    if t.is_empty() || t.chars().count() > max {
        return Err(Recusa::entrada_invalida(format!(
            "Campo '{campo}' inválido (1..={max} caracteres)."
        )));
    }
    Ok(sem_opcao(t))
}

fn validar_texto_opcional(
    valor: Option<&str>,
    campo: &str,
    max: usize,
) -> Result<Option<String>, Recusa> {
    let Some(v) = valor else {
        return Ok(None);
    };
    let t = v.trim();
    if t.chars().count() > max {
        return Err(Recusa::entrada_invalida(format!(
            "Campo '{campo}' excede {max} caracteres."
        )));
    }
    if t.is_empty() {
        Ok(None)
    } else {
        Ok(Some(sem_opcao(t)))
    }
}

fn validar_prioridade(p: i64) -> Result<i64, Recusa> {
    if !(1..=9).contains(&p) {
        return Err(Recusa::entrada_invalida(
            "Prioridade deve estar entre 1 e 9.",
        ));
    }
    Ok(p)
}

fn gravar_json_atomico<T: Serialize>(arq: &Path, valor: &T) -> Result<(), Recusa> {
    let dir = arq
        .parent()
        .ok_or_else(|| Recusa::erro_interno("caminho de arquivo sem diretório pai"))?;
    garantir_dir_seguro(dir, 0o750)?;
    let sufixo = hex_aleatorio(6)?;
    let base_nome = arq
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("dados.json");
    let tmp = dir.join(format!(".tmp-{sufixo}-{base_nome}"));
    let bytes = serde_json::to_vec(valor)
        .map_err(|e| Recusa::erro_interno(format!("falha ao serializar JSON: {e}")))?;

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| Recusa::erro_interno(format!("falha ao criar temporário: {e}")))?;
    if let Err(e) = f.write_all(&bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Recusa::erro_interno(format!(
            "falha ao escrever temporário: {e}"
        )));
    }
    drop(f);
    if let Err(e) = definir_permissao(&tmp, 0o600) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, arq) {
        let _ = fs::remove_file(&tmp);
        return Err(Recusa::erro_interno(format!(
            "falha ao publicar {}: {e}",
            arq.display()
        )));
    }
    Ok(())
}

/// Impressão digital leve das 5 pastas de status (`(mtime, nlink)`), para detectar criação ou
/// movimento de tarefas pela CLI na hora sem reler os `task.json` quando nada mudou.
type MarcaPastasStatus = [Option<(std::time::SystemTime, u64)>; 5];

/// Gerenciador de tarefas operando em `$DADOS/tarefas/` + `nucleo.db` + `eventos.db`.
pub struct GerenciadorTarefas {
    dados: PathBuf,
    pasta_tarefas: PathBuf,
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    onde_aqui: OndeTarefa,
    /// Um executor de pedidos por vez neste processo (o claim por `rename` cobre os demais).
    executor: tokio::sync::Mutex<()>,
    /// Última impressão digital vista por `area_id` ao sincronizar `operacao/tarefas`.
    ultimas_marcas: std::sync::Mutex<HashMap<String, MarcaPastasStatus>>,
}

impl GerenciadorTarefas {
    pub fn novo(
        dados: &Path,
        pool_nucleo: SqlitePool,
        pool_eventos: SqlitePool,
        onde_aqui: OndeTarefa,
    ) -> Result<Self, Recusa> {
        let pasta_tarefas = dados.join("tarefas");
        garantir_dir_seguro(&pasta_tarefas, 0o750)?;
        Ok(Self {
            dados: dados.to_path_buf(),
            pasta_tarefas,
            pool_nucleo,
            pool_eventos,
            onde_aqui,
            executor: tokio::sync::Mutex::new(()),
            ultimas_marcas: std::sync::Mutex::new(HashMap::new()),
        })
    }

    pub fn onde_aqui(&self) -> OndeTarefa {
        self.onde_aqui
    }

    fn arq_retrato(&self, area_id: &str) -> PathBuf {
        self.pasta_tarefas.join(format!("area-{area_id}.json"))
    }

    fn arq_sem_fila(&self, usuario: &str) -> Result<PathBuf, Recusa> {
        if !usuario_seguro(usuario) {
            return Err(Recusa::entrada_invalida("Nome de usuário inválido."));
        }
        Ok(self.pasta_tarefas.join(format!("{usuario}.json")))
    }

    fn arq_pedidos(&self, area_id: &str) -> PathBuf {
        self.pasta_tarefas
            .join(format!("area-{area_id}-pedidos.json"))
    }

    fn arq_fila(&self, usuario: &str, pedido_id: &str) -> Result<PathBuf, Recusa> {
        if !usuario_seguro(usuario) {
            return Err(Recusa::entrada_invalida("Nome de usuário inválido."));
        }
        Ok(self
            .dados
            .join("fila")
            .join(usuario)
            .join(format!("tarefa-{pedido_id}.json")))
    }

    fn ler_retrato_arquivo(&self, arq: &Path) -> Option<(RetratoTarefas, String)> {
        ler_retrato_arquivo_em(arq)
    }

    fn retrato(&self, area_id: &str) -> Option<(RetratoTarefas, String)> {
        self.ler_retrato_arquivo(&self.arq_retrato(area_id))
    }

    fn sem_fila(&self, usuario: &str) -> Option<(RetratoTarefas, String)> {
        let arq = self.arq_sem_fila(usuario).ok()?;
        let (r, v) = self.ler_retrato_arquivo(&arq)?;
        if r.area.is_none() { Some((r, v)) } else { None }
    }

    fn ler_pedidos(&self, area_id: &str) -> Vec<PedidoTarefa> {
        let arq = self.arq_pedidos(area_id);
        let Ok(bytes) = ler_arquivo_limitado(&arq, "pedidos de tarefas", MAX_ARQUIVO_TAREFAS)
        else {
            return Vec::new();
        };
        serde_json::from_slice::<Vec<PedidoTarefa>>(&bytes).unwrap_or_default()
    }

    fn salvar_pedidos(&self, area_id: &str, mut pedidos: Vec<PedidoTarefa>) -> Result<(), Recusa> {
        if pedidos.len() > GUARDA_PEDIDOS {
            let cortar = pedidos.len() - GUARDA_PEDIDOS;
            pedidos.drain(..cortar);
        }
        gravar_json_atomico(&self.arq_pedidos(area_id), &pedidos)
    }

    fn exigir_usuario(p: &PessoaTarefa) -> Result<&str, Recusa> {
        let u = p.usuario.as_deref().filter(|u| !u.is_empty()).ok_or_else(|| {
            Recusa::conflito(
                "Tua conta não tem usuário Linux próprio configurado para operar a fila de tarefas.",
            )
        })?;
        if !usuario_seguro(u) {
            return Err(Recusa::entrada_invalida("Nome de usuário inválido."));
        }
        Ok(u)
    }

    fn uma_tarefa(&self, area_id: &str, id: &str) -> Result<Tarefa, Recusa> {
        if !id_tarefa_valido(id) {
            return Err(Recusa::entrada_invalida("Id de tarefa fora do formato."));
        }
        let ret = self.retrato(area_id);
        ret.and_then(|(r, _)| r.tarefas.into_iter().find(|t| t.id == id))
            .ok_or_else(|| {
                Recusa::nao_encontrado(
                    "Essa tarefa não está entre as abertas da fila (pode ter sido concluída ou mudado de id).",
                )
            })
    }

    fn conferir_teto(&self, area_id: &str, email: &str) -> Result<(), Recusa> {
        let pendentes = self
            .ler_pedidos(area_id)
            .into_iter()
            .filter(|x| x.estado == "pendente" && x.email == email)
            .count();
        if pendentes >= MAX_PENDENTES {
            return Err(Recusa::nova(
                429,
                format!(
                    "Já há {pendentes} mudanças esperando processamento. Espere concluir antes de pedir outra."
                ),
            ));
        }
        Ok(())
    }

    async fn anotar_registro(
        &self,
        email: &str,
        via: &str,
        acao: &str,
        alvo: &str,
        detalhe: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        sqlx::query(
            "INSERT INTO registro (email, via, acao, alvo, detalhe, em) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(email)
        .bind(via)
        .bind(acao)
        .bind(alvo)
        .bind(cortar_chars(detalhe, 300, true))
        .bind(agora_ms)
        .execute(&self.pool_eventos)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao gravar registro: {e}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn enfileirar_pedido(
        &self,
        p: &PessoaTarefa,
        usuario: &str,
        area: &AreaTarefa,
        acao_fila: &str,
        acao_registro: &str,
        tarefa_id: &str,
        titulo: &str,
        campos: serde_json::Value,
        resumo: String,
        fazer: Option<FazerPendente>,
        item: Option<i64>,
        agora_ms: i64,
    ) -> Result<PedidoTarefa, Recusa> {
        self.conferir_teto(&area.id, &p.email)?;
        let pedido_id = hex_aleatorio(8)?;
        let payload_fila = serde_json::json!({
            "pedido": pedido_id,
            "acao": acao_fila,
            "tarefa": tarefa_id,
            "campos": campos,
            "por": por_de(usuario),
            "area": area.caminho,
            "em": agora_ms,
        });
        let arq_f = self.arq_fila(usuario, &pedido_id)?;
        gravar_json_atomico(&arq_f, &payload_fila)?;
        let pedido = PedidoTarefa {
            id: pedido_id,
            acao: acao_registro.to_owned(),
            tarefa: tarefa_id.to_owned(),
            titulo: cortar_chars(titulo, 200, true),
            estado: "pendente".to_owned(),
            erro: String::new(),
            aviso: String::new(),
            criado_em: agora_ms,
            fim_em: None,
            item,
            resumo,
            fazer,
            email: p.email.clone(),
            nome: primeiro_nome(p),
            via: Some(p.via.clone()),
        };
        let mut pedidos = self.ler_pedidos(&area.id);
        pedidos.push(pedido.clone());
        self.salvar_pedidos(&area.id, pedidos)?;
        Ok(pedido)
    }

    /// Aplica um retrato recebido de uma área ou de um usuário sem fila.
    pub fn importar_retrato(
        &self,
        retrato: RetratoTarefas,
        area_id: Option<&str>,
        usuario: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        gravar_retrato_em_pasta(&self.pasta_tarefas, retrato, area_id, usuario, agora_ms)
    }

    pub async fn criar(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        entrada: EntradaCriarTarefa,
        agora_ms: i64,
    ) -> Result<(String, String), Recusa> {
        area_id_seguro(&area.id)?;
        let usuario = Self::exigir_usuario(p)?;
        let titulo = validar_texto_obrigatorio(&entrada.titulo, "titulo", 200)?;
        let objetivo = validar_texto_obrigatorio(&entrada.objetivo, "objetivo", 2000)?;
        let proxima = validar_texto_opcional(entrada.proxima.as_deref(), "proxima", 1000)?;
        let escopo = validar_texto_opcional(entrada.escopo.as_deref(), "escopo", 1000)?;
        let autorizacao_opt =
            validar_texto_opcional(entrada.autorizacao.as_deref(), "autorizacao", 400)?;
        let texto_extra = validar_texto_opcional(entrada.texto.as_deref(), "texto", 8000)?;
        let prioridade = validar_prioridade(entrada.prioridade.unwrap_or(5))?;

        let Some((ret, _)) = self.retrato(&area.id) else {
            return Err(Recusa::conflito(
                "Essa área ainda não tem fila de tarefas conhecida (operacao/tarefas com scripts/tarefas.mjs).",
            ));
        };

        let mut usados: HashSet<String> = ret
            .tarefas
            .iter()
            .chain(ret.concluidas.iter())
            .map(|t| t.id.clone())
            .collect();
        for x in self.ler_pedidos(&area.id) {
            if x.acao == "criar" && x.estado != "erro" && x.estado != "cancelado" {
                usados.insert(x.tarefa);
            }
        }

        let id = if let Some(ref manual) = entrada.id {
            let m = manual.trim();
            if !id_tarefa_valido(m) {
                return Err(Recusa::entrada_invalida("Id de tarefa fora do formato."));
            }
            if usados.contains(m) {
                return Err(Recusa::conflito(format!(
                    "Já existe a tarefa {m}. Escolha outro id."
                )));
            }
            m.to_owned()
        } else {
            let base_id = id_do_titulo(&titulo, agora_ms);
            if !usados.contains(&base_id) {
                base_id
            } else {
                let prefixo: String = base_id.chars().take(61).collect();
                let mut n = 2usize;
                let mut cand = format!("{prefixo}-{n}");
                while usados.contains(&cand) {
                    n += 1;
                    cand = format!("{prefixo}-{n}");
                }
                cand
            }
        };

        let nome = primeiro_nome(p);
        let autorizacao = autorizacao_opt
            .unwrap_or_else(|| format!("{nome}, {}, pela tela do Orquestrador", data_br(agora_ms)));
        let campos = serde_json::json!({
            "titulo": titulo,
            "objetivo": objetivo,
            "proxima": proxima,
            "escopo": escopo,
            "prioridade": prioridade,
            "autorizacao": autorizacao,
        });
        let fazer = if entrada.fazer {
            Some(FazerPendente {
                texto: texto_extra.unwrap_or_default(),
            })
        } else {
            None
        };
        let ped = self.enfileirar_pedido(
            p,
            usuario,
            area,
            "criar",
            "criar",
            &id,
            &titulo,
            campos,
            format!("prioridade {prioridade}"),
            fazer,
            None,
            agora_ms,
        )?;
        self.anotar_registro(
            &p.email,
            &p.via,
            "tarefa-criar",
            &id,
            if entrada.fazer { "e mandar fazer" } else { "" },
            agora_ms,
        )
        .await?;
        Ok((ped.id, id))
    }

    /// Prepara o texto de "Mandar fazer" (respeitando `onde`, status `em-andamento` e menção `@slug`),
    /// cria o item na Caixa via callback `criar_item` e enfileira a nota correspondente na tarefa.
    #[allow(clippy::too_many_arguments)]
    pub async fn fazer<F, Fut>(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        tarefa_id: &str,
        texto_extra: Option<&str>,
        funcionario_id: Option<i64>,
        agora_ms: i64,
        criar_item: F,
    ) -> Result<i64, Recusa>
    where
        F: FnOnce(String, Option<i64>) -> Fut,
        Fut: std::future::Future<Output = Result<i64, Recusa>>,
    {
        area_id_seguro(&area.id)?;
        let usuario = Self::exigir_usuario(p)?;
        let extra_limpo = validar_texto_opcional(texto_extra, "texto", 8000)?;
        let t = self.uma_tarefa(&area.id, tarefa_id)?;
        self.conferir_teto(&area.id, &p.email)?;

        if t.status == StatusTarefa::EmAndamento {
            let dono = t
                .owner
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|o| format!(" (com {o})"))
                .unwrap_or_default();
            return Err(Recusa::conflito(format!(
                "Essa tarefa já está em andamento{dono}. Pra falar com quem está nela, anote; pra trocar de mão, quem está com ela precisa soltar."
            )));
        }
        if t.onde == OndeTarefa::Pc && self.onde_aqui != OndeTarefa::Pc {
            return Err(Recusa::conflito(
                "Essa tarefa só anda no PC (Chrome logado, Docker, Agendador ou ferramenta local): o nó do PC pega com `node scripts/tarefas.mjs listar --onde pc`. Daqui dá pra anotar ou desbloquear.",
            ));
        }

        let texto_pedido = texto_fazer(&t.id, &t.titulo, t.status.as_str(), extra_limpo.as_deref());
        let texto_final = if funcionario_id.is_none() {
            let combinado = format!(
                "{} {} {}",
                extra_limpo.as_deref().unwrap_or(""),
                t.titulo,
                t.objetivo.as_deref().unwrap_or("")
            );
            if let Some(slug) = extrair_mencao_slug(&combinado) {
                format!("@{slug} {texto_pedido}")
            } else {
                texto_pedido
            }
        } else {
            texto_pedido
        };

        let item_id = criar_item(texto_final, funcionario_id).await?;
        let prefixo_espera = if t.espera {
            "espera-leo: não — "
        } else {
            ""
        };
        let sufixo_extra = match extra_limpo.as_deref() {
            Some(ex) if !ex.is_empty() => format!(": {ex}"),
            _ => ".".to_owned(),
        };
        let nota = format!(
            "{prefixo_espera}{} pelo Orquestrador mandou fazer (pedido #{item_id} da Caixa){sufixo_extra}",
            primeiro_nome(p)
        );
        self.enfileirar_pedido(
            p,
            usuario,
            area,
            "anotar",
            "fazer",
            &t.id,
            &t.titulo,
            serde_json::json!({ "nota": cortar_chars(&nota, 4000, true) }),
            extra_limpo
                .as_deref()
                .map(|s| cortar_chars(s, 200, true))
                .unwrap_or_default(),
            None,
            Some(item_id),
            agora_ms,
        )?;
        self.anotar_registro(
            &p.email,
            &p.via,
            "tarefa-fazer",
            &t.id,
            &format!("item {item_id}"),
            agora_ms,
        )
        .await?;
        Ok(item_id)
    }

    pub async fn anotar(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        tarefa_id: &str,
        entrada: EntradaAnotarTarefa,
        agora_ms: i64,
    ) -> Result<String, Recusa> {
        area_id_seguro(&area.id)?;
        let usuario = Self::exigir_usuario(p)?;
        let nota_opt = validar_texto_opcional(entrada.nota.as_deref(), "nota", 4000)?;
        let prio_opt = match entrada.prioridade {
            Some(pr) => Some(validar_prioridade(pr)?),
            None => None,
        };
        if nota_opt.is_none() && prio_opt.is_none() {
            return Err(Recusa::entrada_invalida(
                "Escreva a nota ou escolha a prioridade.",
            ));
        }
        let t = self.uma_tarefa(&area.id, tarefa_id)?;
        let nota_texto = if let Some(ref n) = nota_opt {
            format!("{} pelo Orquestrador: {n}", primeiro_nome(p))
        } else {
            let antes = t
                .prioridade
                .map(|x| x.to_string())
                .unwrap_or_else(|| "?".to_owned());
            let depois = prio_opt.unwrap_or(5);
            format!(
                "{} pelo Orquestrador: prioridade {antes} → {depois}.",
                primeiro_nome(p)
            )
        };
        let mut campos = serde_json::Map::new();
        campos.insert(
            "nota".to_owned(),
            serde_json::Value::String(cortar_chars(&nota_texto, 4000, true)),
        );
        if let Some(pr) = prio_opt {
            campos.insert(
                "prioridade".to_owned(),
                serde_json::Value::Number(pr.into()),
            );
        }
        let resumo = if let Some(ref n) = nota_opt {
            cortar_chars(n, 200, true)
        } else {
            format!("prioridade {}", prio_opt.unwrap_or(5))
        };
        let ped = self.enfileirar_pedido(
            p,
            usuario,
            area,
            "anotar",
            "anotar",
            &t.id,
            &t.titulo,
            serde_json::Value::Object(campos),
            resumo,
            None,
            None,
            agora_ms,
        )?;
        let det = prio_opt
            .map(|pr| format!("prioridade {pr}"))
            .unwrap_or_default();
        self.anotar_registro(&p.email, &p.via, "tarefa-anotar", &t.id, &det, agora_ms)
            .await?;
        Ok(ped.id)
    }

    pub async fn desbloquear(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        tarefa_id: &str,
        nota_crua: &str,
        agora_ms: i64,
    ) -> Result<String, Recusa> {
        area_id_seguro(&area.id)?;
        let usuario = Self::exigir_usuario(p)?;
        let nota_limpa = validar_texto_obrigatorio(nota_crua, "nota", 4000)?;
        let t = self.uma_tarefa(&area.id, tarefa_id)?;
        if t.status != StatusTarefa::Bloqueadas {
            return Err(Recusa::conflito("Essa tarefa não está bloqueada."));
        }
        let nota = format!("{} pelo Orquestrador: {nota_limpa}", primeiro_nome(p));
        let ped = self.enfileirar_pedido(
            p,
            usuario,
            area,
            "desbloquear",
            "desbloquear",
            &t.id,
            &t.titulo,
            serde_json::json!({ "nota": cortar_chars(&nota, 4000, true) }),
            cortar_chars(&nota_limpa, 200, true),
            None,
            None,
            agora_ms,
        )?;
        self.anotar_registro(&p.email, &p.via, "tarefa-desbloquear", &t.id, "", agora_ms)
            .await?;
        Ok(ped.id)
    }

    /// Executa diretamente em `<área>/operacao/tarefas` uma ação da Agenda N3-B
    /// (`concluir`, `reabrir`, `aprovar`, `negar`, `bloquear`, `dono` ou `mover`), respeitando o
    /// mutex `.locks/<id>.lock`, `.journal/<id>.json`, confinamento anti-symlink, preservação de
    /// todos os campos de `task.json` (como `testes` e `onde`) e a ordem "mover pasta antes de
    /// salvar". Após gravar, atualiza o retrato da área e grava auditoria em `registro`.
    pub async fn executar_acao_tela(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        tarefa_id: &str,
        acao: AcaoTarefaTela,
        entrada: EntradaAcaoTarefaTela,
        agora_ms: i64,
    ) -> Result<ResultadoAcaoTarefaTela, Recusa> {
        area_id_seguro(&area.id)?;
        if !id_tarefa_valido(tarefa_id) {
            return Err(Recusa::entrada_invalida("Identificador de tarefa inválido."));
        }
        let motivo = validar_texto_opcional(entrada.motivo.as_deref(), "motivo", 4000)?;
        let nota = validar_texto_opcional(entrada.nota.as_deref(), "nota", 4000)?;
        let condicao = validar_texto_opcional(entrada.condicao.as_deref(), "condicao", 1000)?;
        let evidencia = validar_texto_opcional(entrada.evidencia.as_deref(), "evidencia", 4000)?;

        let mut dono_limpo: Option<String> = None;
        let mut destino_mover: Option<StatusTarefa> = None;
        match acao {
            AcaoTarefaTela::Bloquear => {
                if motivo.is_none() && nota.is_none() {
                    return Err(Recusa::entrada_invalida("Informe o motivo do bloqueio."));
                }
            }
            AcaoTarefaTela::Dono => {
                let bruto = entrada
                    .dono
                    .as_deref()
                    .map(str::trim)
                    .map(|s| s.trim_start_matches('@').trim())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !dono_tarefa_valido(&bruto) {
                    return Err(Recusa::entrada_invalida(
                        "Identificador de dono inválido (use letras, números, '-', '_' ou '.').",
                    ));
                }
                dono_limpo = Some(bruto);
            }
            AcaoTarefaTela::Mover => {
                let para = entrada
                    .para
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                destino_mover = Some(match para.as_str() {
                    "prontas" => StatusTarefa::Prontas,
                    "bloqueadas" => StatusTarefa::Bloqueadas,
                    "concluidas" => StatusTarefa::Concluidas,
                    _ => {
                        return Err(Recusa::entrada_invalida(
                            "Coluna de destino inválida (use prontas, bloqueadas ou concluidas).",
                        ));
                    }
                });
            }
            AcaoTarefaTela::Concluir
            | AcaoTarefaTela::Reabrir
            | AcaoTarefaTela::Aprovar
            | AcaoTarefaTela::Negar => {}
        }

        let Some(raiz) = fila_da_area(Path::new(&area.caminho)) else {
            return Err(Recusa::conflito(
                "Essa área ainda não tem fila de tarefas em disco (operacao/tarefas).",
            ));
        };
        let usuario_por = p
            .usuario
            .as_deref()
            .filter(|u| usuario_seguro(u))
            .or_else(|| p.email.split('@').next().filter(|s| !s.is_empty()))
            .unwrap_or("tela");
        let por = por_de(usuario_por);
        let usuario_ret = p
            .usuario
            .as_deref()
            .filter(|u| usuario_seguro(u))
            .unwrap_or("servidor")
            .to_owned();
        let nome_curto = primeiro_nome(p);
        let tid = tarefa_id.to_owned();
        let params = ParamsMutacaoDisco {
            acao,
            por,
            nome_curto,
            motivo,
            nota,
            condicao,
            evidencia,
            dono: dono_limpo,
            destino_mover,
            agora_ms,
        };
        let pasta_tarefas = self.pasta_tarefas.clone();
        let area_sync = area.clone();
        let usuario_sync = usuario_ret.clone();
        let (res_disco, marca_sync) = tokio::task::spawn_blocking(move || {
            let res = executar_acao_tela_em_disco(&raiz, &tid, params)?;
            let marca =
                sincronizar_area_em_pasta(&pasta_tarefas, &area_sync, &usuario_sync, agora_ms)
                    .ok()
                    .flatten();
            Ok::<_, Recusa>((res, marca))
        })
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao executar ação na tarefa: {e}")))??;

        let pedido_id = hex_aleatorio(8)?;
        if let Some(marca) = marca_sync {
            self.ultimas_marcas
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(area.id.clone(), marca);
        }
        let detalhe = match acao {
            AcaoTarefaTela::Dono => res_disco
                .owner
                .as_deref()
                .map(|o| format!("dono @{o}"))
                .unwrap_or_default(),
            AcaoTarefaTela::Mover => format!(
                "{} -> {}",
                res_disco.status_anterior.as_str(),
                res_disco.status.as_str()
            ),
            _ => res_disco.status.as_str().to_owned(),
        };
        self.anotar_registro(
            &p.email,
            &p.via,
            &format!("tarefa-{}", acao.as_str()),
            tarefa_id,
            &detalhe,
            agora_ms,
        )
        .await?;
        Ok(ResultadoAcaoTarefaTela {
            pedido_id,
            acao: acao.as_str().to_owned(),
            tarefa_id: tarefa_id.to_owned(),
            status_anterior: res_disco.status_anterior,
            status: res_disco.status,
            owner: res_disco.owner,
        })
    }

    pub fn cancelar(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        pedido_id: &str,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        area_id_seguro(&area.id)?;
        let usuario = Self::exigir_usuario(p)?;
        if !id_pedido_valido(pedido_id) {
            return Err(Recusa::nao_encontrado(
                "Pedido não encontrado (só quem pediu cancela).",
            ));
        }
        let mut pedidos = self.ler_pedidos(&area.id);
        let Some(pos) = pedidos
            .iter()
            .position(|y| y.id == pedido_id && y.email == p.email)
        else {
            return Err(Recusa::nao_encontrado(
                "Pedido não encontrado (só quem pediu cancela).",
            ));
        };
        if pedidos[pos].estado == "pendente" {
            if agora_ms - pedidos[pos].criado_em < PEDIDO_VELHO_MS {
                return Err(Recusa::conflito(
                    "O executor ainda pode pegar esse pedido. Espere uns minutos antes de cancelar.",
                ));
            }
            let arq_f = self.arq_fila(usuario, pedido_id)?;
            if fs::remove_file(&arq_f).is_err() {
                return Err(Recusa::conflito(
                    "O executor acabou de pegar esse pedido: espere o recibo.",
                ));
            }
            pedidos[pos].estado = "cancelado".to_owned();
            pedidos[pos].fim_em = Some(agora_ms);
        } else {
            pedidos.remove(pos);
        }
        self.salvar_pedidos(&area.id, pedidos)
    }

    /// Aplica um recibo de execução de pedido. Se era "criar e mandar fazer", aciona o callback
    /// `criar_item_caixa` passando a autoridade preservada (`pessoa` somente se `via == "tela"`).
    pub async fn aplicar_recibo<F, Fut>(
        &self,
        rec: &ReciboTarefa,
        agora_ms: i64,
        criar_item_caixa: F,
    ) -> Result<bool, Recusa>
    where
        F: FnOnce(String, String, String, bool) -> Fut,
        Fut: std::future::Future<Output = Result<i64, Recusa>>,
    {
        if rec.tipo != "recibo-tarefa" || !id_pedido_valido(&rec.pedido) {
            return Err(Recusa::entrada_invalida("Recibo de tarefa inválido."));
        }
        let Some(area_id) = self.area_do_pedido(&rec.pedido) else {
            return Ok(false);
        };
        let mut pedidos = self.ler_pedidos(&area_id);
        let Some(idx) = pedidos.iter().position(|y| y.id == rec.pedido) else {
            return Ok(false);
        };
        if pedidos[idx].estado == "feito" || pedidos[idx].estado == "erro" {
            return Ok(false);
        }
        pedidos[idx].estado = if rec.ok { "feito" } else { "erro" }.to_owned();
        pedidos[idx].erro = if rec.ok {
            String::new()
        } else {
            rec.erro
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "A ponte da fila recusou, sem dizer por quê.".to_owned())
        };
        pedidos[idx].aviso = rec.aviso.clone().unwrap_or_default();
        pedidos[idx].fim_em = Some(agora_ms);
        let snapshot_ped = pedidos[idx].clone();
        self.salvar_pedidos(&area_id, pedidos)?;

        if rec.ok
            && snapshot_ped.acao == "criar"
            && let Some(ref fazer) = snapshot_ped.fazer
        {
            let status_ini = rec.status.as_deref().unwrap_or("prontas");
            let texto = texto_fazer(
                &snapshot_ped.tarefa,
                &snapshot_ped.titulo,
                status_ini,
                if fazer.texto.is_empty() {
                    None
                } else {
                    Some(fazer.texto.as_str())
                },
            );
            let como_pessoa = snapshot_ped.via.as_deref() == Some("tela");
            let res_item = criar_item_caixa(
                snapshot_ped.email.clone(),
                area_id.clone(),
                texto,
                como_pessoa,
            )
            .await;
            let mut pedidos2 = self.ler_pedidos(&area_id);
            if let Some(p2) = pedidos2.iter_mut().find(|y| y.id == snapshot_ped.id) {
                match res_item {
                    Ok(item_id) => p2.item = Some(item_id),
                    Err(err) => {
                        p2.aviso = format!("criada, mas não foi pra Caixa: {}", err.mensagem);
                    }
                }
                self.salvar_pedidos(&area_id, pedidos2)?;
            }
        }
        // O registro vai por último: o estado "feito" já está gravado, e um reenvio do recibo
        // vira no-op. Se o registro falhasse antes, o item da Caixa nunca seria criado.
        let detalhe = if rec.ok {
            match rec.status.as_deref() {
                Some(st) if !st.is_empty() => format!("{} → {st}", snapshot_ped.acao),
                _ => snapshot_ped.acao.clone(),
            }
        } else {
            rec.erro.clone().unwrap_or_default()
        };
        self.anotar_registro(
            &snapshot_ped.email,
            "executor",
            if rec.ok {
                "tarefa-feito"
            } else {
                "tarefa-erro"
            },
            &snapshot_ped.tarefa,
            &detalhe,
            agora_ms,
        )
        .await?;
        Ok(true)
    }

    fn area_do_pedido(&self, pedido_id: &str) -> Option<String> {
        let entries = fs::read_dir(&self.pasta_tarefas).ok()?;
        for ent in entries.flatten() {
            let nome = ent.file_name();
            let Some(s) = nome.to_str() else { continue };
            if let Some(aid) = s
                .strip_prefix("area-")
                .and_then(|r| r.strip_suffix("-pedidos.json"))
                && self.ler_pedidos(aid).iter().any(|y| y.id == pedido_id)
            {
                return Some(aid.to_owned());
            }
        }
        None
    }

    pub fn resumo(&self, p: &PessoaTarefa, area_id: &str) -> ResumoTarefas {
        let Some(usuario) = p.usuario.as_deref().filter(|u| usuario_seguro(u)) else {
            return ResumoTarefas {
                ligada: false,
                versao: String::new(),
                erro: String::new(),
                em: None,
                abertas: 0,
                esperando: 0,
                pendentes: 0,
            };
        };
        let ret = self.retrato(area_id).or_else(|| self.sem_fila(usuario));
        let pedidos = self.ler_pedidos(area_id);
        let pendentes = pedidos.iter().filter(|x| x.estado == "pendente").count();
        let pares: Vec<(&str, &str)> = pedidos
            .iter()
            .map(|x| (x.id.as_str(), x.estado.as_str()))
            .collect();
        let bytes_pares = serde_json::to_vec(&pares).unwrap_or_default();
        let versao_pedidos: String = bytes_para_hex(&Sha256::digest(&bytes_pares))
            .chars()
            .take(8)
            .collect();
        let (ligada, erro, em, abertas, esperando, versao_ret) = match ret {
            Some((r, v)) => (
                r.area.is_some(),
                r.erro.unwrap_or_default(),
                Some(r.em),
                r.tarefas.len(),
                r.tarefas.iter().filter(|t| t.espera).count(),
                v,
            ),
            None => (false, String::new(), None, 0, 0, "-".to_owned()),
        };
        ResumoTarefas {
            ligada,
            versao: format!("{versao_ret}.{versao_pedidos}"),
            erro,
            em,
            abertas,
            esperando,
            pendentes,
        }
    }

    pub async fn lista(
        &self,
        p: &PessoaTarefa,
        area: &AreaTarefa,
        agora_ms: i64,
    ) -> Result<ListaTarefas, Recusa> {
        area_id_seguro(&area.id)?;
        let usuario = Self::exigir_usuario(p)?;
        let ret = self.retrato(&area.id).or_else(|| self.sem_fila(usuario));
        let mut pedidos_vivos: Vec<PedidoTarefa> = self
            .ler_pedidos(&area.id)
            .into_iter()
            .filter(|x| x.estado != "cancelado")
            .collect();
        if pedidos_vivos.len() > 40 {
            let cortar = pedidos_vivos.len() - 40;
            pedidos_vivos.drain(..cortar);
        }

        let mut estados_itens: HashMap<i64, String> = HashMap::new();
        for ped in &pedidos_vivos {
            if let Some(iid) = ped.item
                && !estados_itens.contains_key(&iid)
                && let Ok(Some(row)) = sqlx::query("SELECT estado FROM itens WHERE id = ?")
                    .bind(iid)
                    .fetch_optional(&self.pool_nucleo)
                    .await
                && let Ok(est) = row.try_get::<String, _>("estado")
            {
                estados_itens.insert(iid, est);
            }
        }

        pedidos_vivos.reverse();
        let pedidos_tela = pedidos_vivos
            .into_iter()
            .map(|x| {
                let minha = x.email == p.email;
                let pode_cancelar = minha
                    && (x.estado == "erro"
                        || (x.estado == "pendente" && agora_ms - x.criado_em >= PEDIDO_VELHO_MS));
                let item_estado = x.item.and_then(|iid| estados_itens.get(&iid).cloned());
                PedidoTarefaTela {
                    id: x.id,
                    acao: x.acao,
                    tarefa: x.tarefa,
                    titulo: x.titulo,
                    estado: x.estado,
                    erro: x.erro,
                    aviso: x.aviso,
                    criado_em: x.criado_em,
                    fim_em: x.fim_em,
                    item: x.item,
                    resumo: x.resumo,
                    fazer: x.fazer.is_some(),
                    nome: x.nome,
                    minha,
                    item_estado,
                    pode_cancelar,
                }
            })
            .collect();

        let resumo = self.resumo(p, &area.id);
        let (area_path, recebido, velha, tarefas, concluidas, concluidas_total) = match ret {
            Some((r, _)) => (
                r.area,
                Some(r.recebido),
                agora_ms - r.recebido > ROTEADOR_LONGE_MS,
                r.tarefas,
                r.concluidas,
                r.concluidas_total,
            ),
            None => (None, None, false, Vec::new(), Vec::new(), 0),
        };

        Ok(ListaTarefas {
            agora: agora_ms,
            resumo,
            area: area_path,
            area_id: area.id.clone(),
            recebido,
            onde_aqui: self.onde_aqui,
            velha,
            tarefas,
            concluidas,
            concluidas_total,
            pedidos: pedidos_tela,
        })
    }
}

// ------------------------------------------------------------------ Retrato direto da área
//
// A fila mora em `<área>/operacao/tarefas/<status>/<id>/task.json` (CLI `scripts/tarefas.mjs`).
// O servidor tem a pasta da área montada com escrita: em vez de depender de um empurrador
// externo (o antigo `scripts/quadro-tarefas.mjs`, 1×/min), lê a fila direto e grava o retrato
// pelo mesmo `importar_retrato` de sempre.

/// Pasta da fila dentro da área.
pub const PASTA_FILA_AREA: [&str; 2] = ["operacao", "tarefas"];
/// Concluídas que entram no retrato (as mais recentes); o total vai em `concluidas_total`.
pub const MAX_CONCLUIDAS_RETRATO: usize = 20;
/// Abertas que cabem no retrato (o teto de `importar_retrato`).
pub const MAX_ABERTAS_RETRATO: usize = 3000;
/// Retrato mais novo que isto não é relido quando as pastas de status não mudaram.
pub const IDADE_RETRATO_MS: i64 = 30_000;
const MAX_HISTORICO_RETRATO: usize = 12;
const MAX_TASK_JSON: usize = 1_000_000;
const ORDEM_STATUS: [StatusTarefa; 5] = [
    StatusTarefa::EmAndamento,
    StatusTarefa::Retomar,
    StatusTarefa::Prontas,
    StatusTarefa::Bloqueadas,
    StatusTarefa::Concluidas,
];

/// Converte ISO-8601 UTC (`2026-12-10T18:19:57.542Z`, como o `toISOString` grava) em ms.
pub fn iso_para_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    let dia = parsear_dia_iso_utc_ms(s.get(0..10)?)?;
    let resto = s.get(10..)?;
    let resto = resto
        .strip_prefix('T')
        .or_else(|| resto.strip_prefix(' '))?;
    let resto = resto
        .strip_suffix('Z')
        .or_else(|| resto.strip_suffix("+00:00"))?;
    let (hms, frac) = match resto.split_once('.') {
        Some((a, b)) => (a, b),
        None => (resto, ""),
    };
    let mut partes = hms.split(':');
    let h: i64 = partes.next()?.parse().ok()?;
    let m: i64 = partes.next()?.parse().ok()?;
    let sec: i64 = partes.next()?.parse().ok()?;
    if partes.next().is_some()
        || !(0..24).contains(&h)
        || !(0..60).contains(&m)
        || !(0..61).contains(&sec)
    {
        return None;
    }
    let mut ms = 0i64;
    if !frac.is_empty() {
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let tres: String = frac.chars().chain("000".chars()).take(3).collect();
        ms = tres.parse().ok()?;
    }
    Some(dia + ((h * 60 + m) * 60 + sec) * 1000 + ms)
}

fn texto_de(v: &serde_json::Value, max: usize) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| cortar_chars(s, max, true))
}

/// `espera-leo: sim|não` no começo do texto (regra de `scripts/orca-ponte.mjs::esperaLeo`).
fn marca_espera(texto: &str) -> Option<bool> {
    let t = texto.trim_start().to_lowercase();
    let resto = t.strip_prefix("espera-leo:")?.trim_start();
    let (valor, depois) = if let Some(r) = resto.strip_prefix("sim") {
        (true, r)
    } else if let Some(r) = resto
        .strip_prefix("não")
        .or_else(|| resto.strip_prefix("nao"))
    {
        (false, r)
    } else {
        return None;
    };
    match depois.chars().next() {
        Some(c) if c.is_alphanumeric() || c == '_' => None,
        _ => Some(valor),
    }
}

fn historico_tem_espera_leo(v: &serde_json::Value) -> bool {
    let mut espera = false;
    for h in v["historico"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        if matches!(h["evento"].as_str(), Some("iniciada" | "desbloqueada")) {
            espera = false;
        }
        for campo in ["nota", "condicao", "proxima_acao"] {
            if let Some(m) = h[campo].as_str().and_then(marca_espera) {
                espera = m;
            }
        }
    }
    espera
}

fn encerrar_espera_na_nota(v: &serde_json::Value, texto: &str) -> String {
    if historico_tem_espera_leo(v) && marca_espera(texto).is_none() {
        cortar_chars(&format!("espera-leo: não — {texto}"), 4000, true)
    } else {
        texto.to_owned()
    }
}

fn espera_leo(v: &serde_json::Value, status: StatusTarefa) -> bool {
    matches!(
        status,
        StatusTarefa::Prontas | StatusTarefa::Bloqueadas | StatusTarefa::Retomar
    ) && historico_tem_espera_leo(v)
}

fn ler_retrato_arquivo_em(arq: &Path) -> Option<(RetratoTarefas, String)> {
    let bytes = ler_arquivo_limitado(arq, "retrato de tarefas", MAX_ARQUIVO_TAREFAS).ok()?;
    let r: RetratoTarefas = serde_json::from_slice(&bytes).ok()?;
    let versao = bytes_para_hex(&Sha256::digest(&bytes))
        .chars()
        .take(12)
        .collect();
    Some((r, versao))
}

fn gravar_retrato_em_pasta(
    pasta_tarefas: &Path,
    mut retrato: RetratoTarefas,
    area_id: Option<&str>,
    usuario: &str,
    agora_ms: i64,
) -> Result<(), Recusa> {
    if !usuario_seguro(usuario) {
        return Err(Recusa::entrada_invalida("Nome de usuário inválido."));
    }
    if retrato.tipo != "tarefas" || retrato.em <= 0 {
        return Err(Recusa::entrada_invalida("Retrato de tarefas inválido."));
    }
    if retrato.tarefas.len() > 3000 || retrato.concluidas.len() > 300 {
        return Err(Recusa::entrada_invalida(
            "Retrato de tarefas excede o limite permitido.",
        ));
    }
    for t in retrato.tarefas.iter().chain(retrato.concluidas.iter()) {
        if !id_tarefa_valido(&t.id) {
            return Err(Recusa::entrada_invalida(format!(
                "Id de tarefa inválido no retrato: {}",
                t.id
            )));
        }
    }
    retrato.recebido = agora_ms;
    retrato.de = Some(usuario.to_owned());

    let arq_sf = pasta_tarefas.join(format!("{usuario}.json"));
    if let Some(aid) = area_id {
        area_id_seguro(aid)?;
        gravar_json_atomico(&pasta_tarefas.join(format!("area-{aid}.json")), &retrato)?;
        let _ = fs::remove_file(arq_sf);
    } else if retrato.area.is_none() {
        gravar_json_atomico(&arq_sf, &retrato)?;
        if let Ok(entries) = fs::read_dir(pasta_tarefas) {
            for ent in entries.flatten() {
                let nome = ent.file_name();
                let Some(s) = nome.to_str() else { continue };
                if s.starts_with("area-")
                    && s.ends_with(".json")
                    && !s.ends_with("-pedidos.json")
                    && let Some((r, _)) = ler_retrato_arquivo_em(&ent.path())
                    && r.de.as_deref() == Some(usuario)
                {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
    }
    Ok(())
}

fn sincronizar_area_em_pasta(
    pasta_tarefas: &Path,
    area: &AreaTarefa,
    usuario: &str,
    agora_ms: i64,
) -> Result<Option<MarcaPastasStatus>, Recusa> {
    area_id_seguro(&area.id)?;
    let Some(raiz) = fila_da_area(Path::new(&area.caminho)) else {
        return Ok(None);
    };
    let marca_agora = marca_pastas_status(&raiz);
    let Some(ret) = coletar_retrato_area(Path::new(&area.caminho), agora_ms)? else {
        return Ok(None);
    };
    gravar_retrato_em_pasta(pasta_tarefas, ret, Some(&area.id), usuario, agora_ms)?;
    Ok(Some(marca_agora))
}

/// Projeta um `task.json` da CLI no formato `Tarefa` do retrato. `None` = ilegível/divergente.
pub fn tarefa_do_disco(v: &serde_json::Value, id: &str, status: StatusTarefa) -> Option<Tarefa> {
    if v["id"].as_str() != Some(id) {
        return None;
    }
    if let Some(st_json) = v["status"].as_str()
        && st_json != status.as_str()
    {
        return None;
    }
    let titulo = texto_de(&v["titulo"], 200)?;
    let ms = |campo: &str| v[campo].as_str().and_then(iso_para_ms);
    let bloqueio = v["bloqueio"].as_object().map(|b| BloqueioTarefa {
        motivo: b.get("motivo").and_then(|x| texto_de(x, 800)),
        condicao: b.get("condicao").and_then(|x| texto_de(x, 500)),
    });
    let evidencia = v["evidencias"].as_array().and_then(|evs| {
        evs.iter().rev().find_map(|e| {
            texto_de(e, 800).or_else(|| {
                ["evidencia", "texto", "nota", "prova"]
                    .iter()
                    .find_map(|k| texto_de(&e[*k], 800))
            })
        })
    });
    let historico_todo = v["historico"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let pular = historico_todo.len().saturating_sub(MAX_HISTORICO_RETRATO);
    let historico = historico_todo
        .iter()
        .skip(pular)
        .filter_map(|h| {
            Some(EventoHistoricoTarefa {
                quando: h["quando"].as_str().and_then(iso_para_ms),
                evento: texto_de(&h["evento"], 40)?,
                por: texto_de(&h["por"], 80),
                nota: texto_de(&h["nota"], 500),
            })
        })
        .collect();
    let espera = espera_leo(v, status);
    let pede = texto_de(&v["checkpoint"]["proxima_acao"], 800).or_else(|| {
        espera.then(|| {
            bloqueio
                .as_ref()
                .and_then(|b| b.motivo.clone().or_else(|| b.condicao.clone()))
        })?
    });
    let testes = v["testes"]
        .as_array()
        .and_then(|a| i64::try_from(a.len()).ok())
        .filter(|&n| n > 0);
    Some(Tarefa {
        id: id.to_owned(),
        titulo,
        status,
        prioridade: v["prioridade"].as_i64().filter(|p| (1..=9).contains(p)),
        espera,
        pede,
        objetivo: texto_de(&v["objetivo"], 1500),
        escopo: texto_de(&v["escopo"], 1000),
        autorizacao: texto_de(&v["autorizacao"], 400),
        nota: texto_de(&v["checkpoint"]["nota"], 1500),
        bloqueio,
        owner: texto_de(&v["owner"], 120),
        agente: texto_de(&v["agente"], 40),
        criada: ms("created_at"),
        atualizada: ms("updated_at"),
        concluida: ms("completed_at"),
        evidencia,
        testes,
        onde: if v["onde"].as_str() == Some("pc") {
            OndeTarefa::Pc
        } else {
            OndeTarefa::Vps
        },
        historico,
    })
}

/// Pasta real (não symlink) da fila da área, se a área tem fila de verdade: precisa das pastas
/// de status que a CLI cria (`prontas`). Só `operacao/tarefas` vazio não liga nada.
pub fn fila_da_area(caminho_area: &Path) -> Option<PathBuf> {
    let raiz = PASTA_FILA_AREA
        .iter()
        .fold(caminho_area.to_path_buf(), |p, c| p.join(c));
    let eh_dir_real = |p: &Path| {
        fs::symlink_metadata(p)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
    };
    (eh_dir_real(&raiz) && eh_dir_real(&raiz.join(StatusTarefa::Prontas.as_str()))).then_some(raiz)
}

fn marca_pastas_status(raiz: &Path) -> MarcaPastasStatus {
    std::array::from_fn(|i| {
        let dir = raiz.join(ORDEM_STATUS[i].as_str());
        let meta = fs::symlink_metadata(&dir).ok()?;
        if !meta.file_type().is_dir() {
            return None;
        }
        let mod_em = meta.modified().ok()?;
        #[cfg(unix)]
        let links = {
            use std::os::unix::fs::MetadataExt;
            meta.nlink()
        };
        #[cfg(not(unix))]
        let links = 0u64;
        Some((mod_em, links))
    })
}

/// Git não versiona pasta vazia: ao mover tarefa de status, sobra pasta sem arquivos (`pendencias.mjs`).
fn pasta_sem_arquivos(dir: &Path, prof: usize) -> bool {
    if prof > 4 {
        return false;
    }
    let Ok(entradas) = fs::read_dir(dir) else {
        return false;
    };
    for ent in entradas {
        let Ok(ent) = ent else { return false };
        let Ok(ft) = ent.file_type() else {
            return false;
        };
        if !ft.is_dir() || ft.is_symlink() || !pasta_sem_arquivos(&ent.path(), prof + 1) {
            return false;
        }
    }
    true
}

/// Lê a fila da área e monta o retrato. `Ok(None)` = a área não tem fila (nada a gravar).
pub fn coletar_retrato_area(
    caminho_area: &Path,
    agora_ms: i64,
) -> Result<Option<RetratoTarefas>, Recusa> {
    let Some(raiz) = fila_da_area(caminho_area) else {
        return Ok(None);
    };
    let mut abertas_raw: Vec<(StatusTarefa, String, PathBuf)> = Vec::new();
    let mut feitas_raw: Vec<(std::time::SystemTime, String)> = Vec::new();
    let mut contagem_ids: HashMap<String, usize> = HashMap::new();
    let mut ilegiveis = 0i64;
    for status in ORDEM_STATUS {
        let dir = raiz.join(status.as_str());
        let real = fs::symlink_metadata(&dir)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        if !real {
            continue;
        }
        let entradas = fs::read_dir(&dir)
            .map_err(|e| Recusa::erro_interno(format!("falha ao ler {}: {e}", dir.display())))?;
        for ent in entradas.flatten() {
            let nome = ent.file_name();
            let Some(id) = nome.to_str() else { continue };
            if !id_tarefa_valido(id) || !ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let pasta = ent.path();
            let arq = pasta.join("task.json");
            let meta_arq = match fs::symlink_metadata(&arq) {
                Ok(m) if m.file_type().is_file() => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && pasta_sem_arquivos(&pasta, 0) => {
                    continue;
                }
                _ => {
                    ilegiveis += 1;
                    continue;
                }
            };
            *contagem_ids.entry(id.to_owned()).or_insert(0) += 1;
            if status == StatusTarefa::Concluidas {
                // Concluídas são muitas: só a data do arquivo agora; lê as mais novas depois.
                match meta_arq.modified() {
                    Ok(quando) => feitas_raw.push((quando, id.to_owned())),
                    Err(_) => ilegiveis += 1,
                }
            } else {
                abertas_raw.push((status, id.to_owned(), arq));
            }
        }
    }
    let duplicados: HashSet<&str> = contagem_ids
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(id, n)| {
            ilegiveis += i64::try_from(*n).unwrap_or(1);
            id.as_str()
        })
        .collect();

    let mut abertas: Vec<Tarefa> = Vec::new();
    for (status, id, arq) in abertas_raw {
        if duplicados.contains(id.as_str()) {
            continue;
        }
        match ler_task_json(&arq).and_then(|v| tarefa_do_disco(&v, &id, status)) {
            Some(t) => abertas.push(t),
            None => ilegiveis += 1,
        }
    }
    let pos = |s: StatusTarefa| ORDEM_STATUS.iter().position(|x| *x == s).unwrap_or(9);
    abertas.sort_by(|a, b| {
        pos(a.status)
            .cmp(&pos(b.status))
            .then(a.prioridade.unwrap_or(9).cmp(&b.prioridade.unwrap_or(9)))
            .then(a.criada.unwrap_or(0).cmp(&b.criada.unwrap_or(0)))
            .then(a.id.cmp(&b.id))
    });
    let mut erro = None;
    if abertas.len() > MAX_ABERTAS_RETRATO {
        erro = Some(format!(
            "{} tarefas abertas; a tela mostra as {MAX_ABERTAS_RETRATO} primeiras.",
            abertas.len()
        ));
        abertas.truncate(MAX_ABERTAS_RETRATO);
    }

    let mut feitas: Vec<(std::time::SystemTime, String)> = feitas_raw
        .into_iter()
        .filter(|(_, id)| !duplicados.contains(id.as_str()))
        .collect();
    let concluidas_total = i64::try_from(feitas.len()).unwrap_or(i64::MAX);
    feitas.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut concluidas = Vec::new();
    for (_, id) in feitas.iter().take(MAX_CONCLUIDAS_RETRATO) {
        let arq = raiz
            .join(StatusTarefa::Concluidas.as_str())
            .join(id)
            .join("task.json");
        match ler_task_json(&arq).and_then(|v| tarefa_do_disco(&v, id, StatusTarefa::Concluidas)) {
            Some(t) => concluidas.push(t),
            None => ilegiveis += 1,
        }
    }
    concluidas.sort_by(|a, b| b.atualizada.unwrap_or(0).cmp(&a.atualizada.unwrap_or(0)));
    Ok(Some(RetratoTarefas {
        tipo: "tarefas".to_owned(),
        em: agora_ms,
        area: Some(caminho_area.to_string_lossy().into_owned()),
        erro,
        tarefas: abertas,
        concluidas,
        concluidas_total,
        ilegiveis,
        recebido: agora_ms,
        de: None,
    }))
}

fn ler_task_json(arq: &Path) -> Option<serde_json::Value> {
    let bytes = ler_arquivo_limitado(arq, "task.json", MAX_TASK_JSON).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Acha a tarefa na fila da área: `(status, task.json)`.
fn achar_tarefa_disco(raiz: &Path, id: &str) -> Option<(StatusTarefa, serde_json::Value)> {
    if !id_tarefa_valido(id) {
        return None;
    }
    ORDEM_STATUS.iter().find_map(|st| {
        ler_task_json(&raiz.join(st.as_str()).join(id).join("task.json")).map(|v| (*st, v))
    })
}

// ------------------------------------------------------------------ Executor de pedidos
//
// `enfileirar_pedido` grava `<dados>/fila/<usuario>/tarefa-<pedido>.json`. O executor:
//   1. pega o pedido com `rename` para `tarefa-<pedido>.rodando` (só um pega; o `cancelar` da
//      tela passa a responder "o executor acabou de pegar");
//   2. roda `scripts/tarefas.mjs` com lista fechada de ações (`criar`, `anotar`, `desbloquear`),
//      argumentos validados de novo e `--op-id orq-<pedido>`;
//   3. grava o recibo em `tarefa-<pedido>.recibo.json` antes de aplicar (`aplicar_recibo`), e só
//      depois apaga os dois arquivos.
// Queda entre 1 e 3 deixa o `.rodando`: a próxima volta confere no `task.json` se a mutação já
// entrou (criada pelo mesmo `por`, ou nota igual do mesmo `por` após o pedido) antes de rodar de
// novo. Queda depois de 3 reaplica o recibo, que é no-op quando o pedido já está `feito`.

/// Ações que o executor roda. Qualquer outra vira recibo de erro, sem chamar a CLI.
pub const ACOES_EXECUTOR: [&str; 3] = ["criar", "anotar", "desbloquear"];
/// Tentativas de resultado incerto antes de desistir com erro.
pub const MAX_TENTATIVAS_INCERTAS: i64 = 3;

// ------------------------------------------------------------------ Mutação direta em disco (N3-B)
//
// Compatível com `scripts/tarefas.mjs` e `scripts/pendencias.mjs`:
// - serializa por `<raiz>/.locks/<id>.lock` (`create_new`, espera até 5 s, sem apagar lock órfão);
// - recusa se `<raiz>/.journal/<id>.json` existir (transação pendente da CLI);
// - rejeita symlinks, caminhos fora de `raiz`, IDs duplicados e `task.json` divergente;
// - preserva todas as chaves desconhecidas (`testes`, `onde`, `run_id`, etc.);
// - move a pasta ANTES de salvar `task.json`;
// - grava `task.json` atomicamente SEM `chmod 0o600`, preservando as ACLs POSIX da área.

const ESPERA_LOCK_TAREFA_MS: u64 = 5_000;
const MAX_CLAIM_LOCK: usize = 64 * 1024;

struct ParamsMutacaoDisco {
    acao: AcaoTarefaTela,
    por: String,
    nome_curto: String,
    motivo: Option<String>,
    nota: Option<String>,
    condicao: Option<String>,
    evidencia: Option<String>,
    dono: Option<String>,
    destino_mover: Option<StatusTarefa>,
    agora_ms: i64,
}

struct ResMutacaoDisco {
    status_anterior: StatusTarefa,
    status: StatusTarefa,
    owner: Option<String>,
}

struct MutexTarefaDisco {
    caminho: PathBuf,
}

impl Drop for MutexTarefaDisco {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.caminho);
    }
}

fn pid_morto_em_linux(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let proc_dir = Path::new("/proc");
        proc_dir.is_dir() && !proc_dir.join(pid.to_string()).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

fn exigir_dir_real_sob_raiz(raiz_real: &Path, dir: &Path) -> Result<PathBuf, Recusa> {
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Recusa::erro_interno(format!("falha ao inspecionar {}: {e}", dir.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Recusa::conflito(format!(
            "Pasta da fila recusada (symlink ou não-diretório): {}",
            dir.display()
        )));
    }
    let real = fs::canonicalize(dir).map_err(|e| {
        Recusa::erro_interno(format!("falha ao resolver {}: {e}", dir.display()))
    })?;
    if !dentro_de_raiz(&real, raiz_real) {
        return Err(Recusa::conflito(
            "Pasta da fila resolve para fora da raiz de tarefas.",
        ));
    }
    Ok(real)
}

fn garantir_subdir_fila(raiz_real: &Path, nome: &str) -> Result<PathBuf, Recusa> {
    let dir = raiz_real.join(nome);
    match fs::symlink_metadata(&dir) {
        Ok(_) => exigir_dir_real_sob_raiz(raiz_real, &dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(Recusa::erro_interno(format!(
                        "falha ao criar pasta da fila {}: {err}",
                        dir.display()
                    )));
                }
            }
            exigir_dir_real_sob_raiz(raiz_real, &dir)
        }
        Err(e) => Err(Recusa::erro_interno(format!(
            "falha ao inspecionar pasta da fila {}: {e}",
            dir.display()
        ))),
    }
}

impl MutexTarefaDisco {
    fn adquirir(raiz_real: &Path, id: &str, agora_ms: i64) -> Result<Self, Recusa> {
        let dir_locks = garantir_subdir_fila(raiz_real, ".locks")?;
        let lock = dir_locks.join(format!("{id}.lock"));
        let inicio = std::time::Instant::now();
        let pid_proprio = std::process::id();
        let corpo = serde_json::json!({
            "pid": pid_proprio,
            "quando": iso_utc_ms(agora_ms),
        })
        .to_string();
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&lock) {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(corpo.as_bytes()) {
                        drop(f);
                        let _ = fs::remove_file(&lock);
                        return Err(Recusa::erro_interno(format!(
                            "falha ao gravar lock da tarefa: {e}"
                        )));
                    }
                    return Ok(Self { caminho: lock });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let obs = fs::read_to_string(&lock).ok();
                    let dono_pid = obs
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
                        .and_then(|v| v["pid"].as_u64())
                        .and_then(|p| u32::try_from(p).ok());
                    if let (Some(pid), Some(obs_antes)) = (dono_pid, obs.as_deref())
                        && pid != pid_proprio
                        && pid_morto_em_linux(pid)
                    {
                        if fs::read_to_string(&lock).ok().as_deref() != Some(obs_antes) {
                            continue;
                        }
                        return Err(Recusa::conflito(format!(
                            "Mutex órfão do processo {pid} nesta tarefa; confira antes de remover o lock."
                        )));
                    }
                    if inicio.elapsed() >= std::time::Duration::from_millis(ESPERA_LOCK_TAREFA_MS) {
                        return Err(Recusa::conflito(
                            "Essa tarefa está travada por outro processo agora; tente de novo em instantes.",
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(Recusa::erro_interno(format!(
                        "falha ao adquirir lock da tarefa: {e}"
                    )));
                }
            }
        }
    }
}

fn gravar_task_json_atomico(arq: &Path, valor: &serde_json::Value) -> Result<(), Recusa> {
    let dir = arq
        .parent()
        .ok_or_else(|| Recusa::erro_interno("caminho de task.json sem diretório pai"))?;
    let sufixo = hex_aleatorio(4)?;
    let tmp = dir.join(format!("task.json.tmp-{}-{sufixo}", std::process::id()));
    let mut bytes = serde_json::to_vec_pretty(valor)
        .map_err(|e| Recusa::erro_interno(format!("falha ao serializar task.json: {e}")))?;
    bytes.push(b'\n');
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| Recusa::erro_interno(format!("falha ao criar task.json temporário: {e}")))?;
    if let Err(e) = f.write_all(&bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Recusa::erro_interno(format!(
            "falha ao gravar task.json temporário: {e}"
        )));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, arq) {
        let _ = fs::remove_file(&tmp);
        return Err(Recusa::erro_interno(format!(
            "falha ao substituir task.json: {e}"
        )));
    }
    Ok(())
}

fn localizar_tarefa_em_disco(
    raiz_real: &Path,
    id: &str,
) -> Result<(StatusTarefa, PathBuf, serde_json::Value), Recusa> {
    let journal = raiz_real.join(".journal").join(format!("{id}.json"));
    match fs::symlink_metadata(&journal) {
        Ok(_) => {
            return Err(Recusa::conflito(
                "Há uma transação pendente nesta tarefa; aguarde concluir e tente de novo.",
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "falha ao conferir transação pendente: {e}"
            )));
        }
    }

    let mut achadas: Vec<(StatusTarefa, PathBuf, serde_json::Value)> = Vec::new();
    for st in ORDEM_STATUS {
        let dir_st = raiz_real.join(st.as_str());
        let meta_st = match fs::symlink_metadata(&dir_st) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(Recusa::erro_interno(format!(
                    "falha ao inspecionar {}: {e}",
                    dir_st.display()
                )));
            }
        };
        if meta_st.file_type().is_symlink() || !meta_st.is_dir() {
            return Err(Recusa::conflito("Pasta de status inválida na fila."));
        }
        let pasta = dir_st.join(id);
        let meta_p = match fs::symlink_metadata(&pasta) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(Recusa::erro_interno(format!(
                    "falha ao inspecionar pasta da tarefa: {e}"
                )));
            }
        };
        if meta_p.file_type().is_symlink() || !meta_p.is_dir() {
            return Err(Recusa::conflito(
                "Pasta da tarefa recusada (symlink ou não-diretório).",
            ));
        }
        let pasta_real = exigir_dir_real_sob_raiz(raiz_real, &pasta)?;
        let arq = pasta_real.join("task.json");
        match fs::symlink_metadata(&arq) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && pasta_sem_arquivos(&pasta_real, 0) => {
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Recusa::conflito(
                    "Pasta da tarefa está incompleta (sem task.json).",
                ));
            }
            _ => {
                return Err(Recusa::conflito(
                    "Arquivo task.json recusado (symlink ou não-arquivo).",
                ));
            }
        }
        let bytes = ler_arquivo_limitado(&arq, "task.json", MAX_TASK_JSON)?;
        let v: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| Recusa::conflito("O arquivo task.json desta tarefa está corrompido."))?;
        if !v.is_object() {
            return Err(Recusa::conflito("O arquivo task.json desta tarefa é inválido."));
        }
        if v["id"].as_str() != Some(id) {
            return Err(Recusa::conflito(
                "O id dentro do task.json diverge do nome da pasta.",
            ));
        }
        if let Some(st_json) = v["status"].as_str()
            && st_json != st.as_str()
        {
            return Err(Recusa::conflito(
                "O status dentro do task.json diverge da pasta onde a tarefa está.",
            ));
        }
        achadas.push((st, pasta_real, v));
    }

    if achadas.len() > 1 {
        let onde: Vec<&str> = achadas.iter().map(|(s, _, _)| s.as_str()).collect();
        return Err(Recusa::conflito(format!(
            "ID duplicado em mais de uma pasta ({}); resolva a duplicata antes de alterar.",
            onde.join(", ")
        )));
    }
    achadas.into_iter().next().ok_or_else(|| {
        Recusa::nao_encontrado("Tarefa não encontrada na fila desta área.")
    })
}

fn ler_claim_dono(dir: &Path) -> Option<String> {
    let lock = dir.join("claim.lock");
    let meta = fs::symlink_metadata(&lock).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let bytes = ler_arquivo_limitado(&lock, "claim.lock", MAX_CLAIM_LOCK).ok()?;
    let dono = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v["owner"].as_str().map(str::to_owned))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "?".to_owned());
    Some(dono)
}

fn soltar_claim_disco(dir: &Path, agora_ms: i64) {
    let lock = dir.join("claim.lock");
    let Ok(meta) = fs::symlink_metadata(&lock) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    let mut dest = dir.join(format!("claim.{agora_ms}.encerrado"));
    if fs::symlink_metadata(&dest).is_ok()
        && let Ok(suf) = hex_aleatorio(4)
    {
        dest = dir.join(format!("claim.{agora_ms}.{suf}.encerrado"));
    }
    let _ = fs::rename(&lock, &dest);
}

fn mover_pasta_tarefa(
    raiz_real: &Path,
    de_dir: &Path,
    destino: StatusTarefa,
    id: &str,
) -> Result<PathBuf, Recusa> {
    let dir_dest_st = garantir_subdir_fila(raiz_real, destino.as_str())?;
    let para_dir = dir_dest_st.join(id);
    if para_dir == de_dir {
        return Ok(para_dir);
    }
    match fs::symlink_metadata(&para_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.is_dir() || !pasta_sem_arquivos(&para_dir, 0) {
                return Err(Recusa::conflito(format!(
                    "Já existe outra pasta de tarefa em {}/{id}; nada foi sobrescrito.",
                    destino.as_str()
                )));
            }
            fs::remove_dir_all(&para_dir).map_err(|e| {
                Recusa::erro_interno(format!("falha ao limpar pasta vazia no destino: {e}"))
            })?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "falha ao inspecionar destino da tarefa: {e}"
            )));
        }
    }
    fs::rename(de_dir, &para_dir)
        .map_err(|e| Recusa::erro_interno(format!("falha ao mover pasta da tarefa: {e}")))?;
    Ok(para_dir)
}

fn tem_progresso_task_json(v: &serde_json::Value) -> bool {
    let tem_tent = v["tentativas"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    let tem_chk = v["checkpoint"]["nota"]
        .as_str()
        .is_some_and(|s| !s.trim().is_empty());
    tem_tent || tem_chk
}

fn fechar_tentativa_aberta(
    v: &mut serde_json::Value,
    iso: &str,
    resultado: &str,
    prova: Option<&str>,
) {
    if let Some(tentativas) = v.get_mut("tentativas").and_then(serde_json::Value::as_array_mut)
        && let Some(ultima) = tentativas.last_mut().and_then(serde_json::Value::as_object_mut)
    {
        let aberta = ultima
            .get("ended_at")
            .is_none_or(serde_json::Value::is_null);
        if aberta {
            ultima.insert("ended_at".to_owned(), serde_json::json!(iso));
            ultima.insert("resultado".to_owned(), serde_json::json!(resultado));
            if let Some(pr) = prova {
                ultima.insert("prova".to_owned(), serde_json::json!(pr));
            }
        }
    }
}

fn anexar_historico_task(
    v: &mut serde_json::Value,
    iso: &str,
    evento: &str,
    por: &str,
    nota: Option<&str>,
    extras: &[(&str, serde_json::Value)],
) {
    let mut item = serde_json::Map::new();
    item.insert("quando".to_owned(), serde_json::json!(iso));
    item.insert("evento".to_owned(), serde_json::json!(evento));
    item.insert("por".to_owned(), serde_json::json!(por));
    item.insert(
        "nota".to_owned(),
        nota.map(|s| serde_json::json!(s))
            .unwrap_or(serde_json::Value::Null),
    );
    for (k, val) in extras {
        item.insert((*k).to_owned(), val.clone());
    }
    if let Some(obj) = v.as_object_mut() {
        let hist = obj
            .entry("historico".to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if !hist.is_array() {
            *hist = serde_json::Value::Array(Vec::new());
        }
        if let Some(arr) = hist.as_array_mut() {
            arr.push(serde_json::Value::Object(item));
        }
        obj.insert("updated_at".to_owned(), serde_json::json!(iso));
    }
}

fn anexar_evidencia_task(v: &mut serde_json::Value, iso: &str, por: &str, texto: &str) {
    if let Some(obj) = v.as_object_mut() {
        let evs = obj
            .entry("evidencias".to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if !evs.is_array() {
            *evs = serde_json::Value::Array(Vec::new());
        }
        if let Some(arr) = evs.as_array_mut() {
            arr.push(serde_json::json!({
                "quando": iso,
                "por": por,
                "texto": texto,
            }));
        }
    }
}

fn aplicar_concluir_em_json(
    v: &mut serde_json::Value,
    iso: &str,
    por: &str,
    ev: &str,
) {
    let nota_hist = encerrar_espera_na_nota(v, ev);
    anexar_evidencia_task(v, iso, por, ev);
    fechar_tentativa_aberta(v, iso, "concluida", Some(ev));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("completed_at".to_owned(), serde_json::json!(iso));
        obj.insert("status".to_owned(), serde_json::json!("concluidas"));
        obj.insert("owner".to_owned(), serde_json::Value::Null);
        obj.insert("bloqueio".to_owned(), serde_json::Value::Null);
    }
    anexar_historico_task(v, iso, "concluida", por, Some(&nota_hist), &[]);
}

fn aplicar_bloquear_em_json(
    v: &mut serde_json::Value,
    iso: &str,
    por: &str,
    motivo: &str,
    condicao: Option<&str>,
    extras_hist: &[(&str, serde_json::Value)],
) {
    let nota_hist = if condicao.and_then(marca_espera).is_some() {
        motivo.to_owned()
    } else {
        encerrar_espera_na_nota(v, motivo)
    };
    let cond_val = condicao
        .map(|s| serde_json::json!(s))
        .unwrap_or(serde_json::Value::Null);
    fechar_tentativa_aberta(v, iso, "bloqueada", Some(motivo));
    if let Some(obj) = v.as_object_mut() {
        obj.insert(
            "bloqueio".to_owned(),
            serde_json::json!({
                "motivo": motivo,
                "condicao": cond_val.clone(),
                "desde": iso,
                "por": por,
            }),
        );
        obj.insert("status".to_owned(), serde_json::json!("bloqueadas"));
        obj.insert("owner".to_owned(), serde_json::Value::Null);
    }
    let mut extras = Vec::with_capacity(extras_hist.len() + 1);
    extras.push(("condicao", cond_val));
    extras.extend_from_slice(extras_hist);
    anexar_historico_task(v, iso, "bloqueada", por, Some(&nota_hist), &extras);
}

fn executar_acao_tela_em_disco(
    raiz: &Path,
    tarefa_id: &str,
    params: ParamsMutacaoDisco,
) -> Result<ResMutacaoDisco, Recusa> {
    let meta_raiz = fs::symlink_metadata(raiz).map_err(|e| {
        Recusa::erro_interno(format!("falha ao inspecionar raiz de tarefas: {e}"))
    })?;
    if meta_raiz.file_type().is_symlink() || !meta_raiz.is_dir() {
        return Err(Recusa::conflito("Raiz de tarefas inválida."));
    }
    let raiz_real = fs::canonicalize(raiz)
        .map_err(|e| Recusa::erro_interno(format!("falha ao resolver raiz de tarefas: {e}")))?;

    let _guard = MutexTarefaDisco::adquirir(&raiz_real, tarefa_id, params.agora_ms)?;
    let (status_anterior, pasta_atual, mut v) = localizar_tarefa_em_disco(&raiz_real, tarefa_id)?;
    let espera_atual = espera_leo(&v, status_anterior);
    let iso = iso_utc_ms(params.agora_ms);
    let por = &params.por;
    let nome_curto = &params.nome_curto;

    let (destino, soltar_claim) = match params.acao {
        AcaoTarefaTela::Concluir => {
            if status_anterior == StatusTarefa::Concluidas {
                return Err(Recusa::conflito("Essa tarefa já está concluída."));
            }
            let ev = params
                .evidencia
                .or(params.nota)
                .or(params.motivo)
                .unwrap_or_else(|| format!("Concluída por {nome_curto} pelo Orquestrador."));
            aplicar_concluir_em_json(&mut v, &iso, por, &ev);
            (StatusTarefa::Concluidas, true)
        }
        AcaoTarefaTela::Reabrir => {
            if status_anterior != StatusTarefa::Concluidas {
                return Err(Recusa::conflito("Essa tarefa já está aberta."));
            }
            let tx = params
                .nota
                .or(params.motivo)
                .unwrap_or_else(|| format!("Reaberta por {nome_curto} pelo Orquestrador."));
            let nota_hist = encerrar_espera_na_nota(&v, &tx);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("status".to_owned(), serde_json::json!("prontas"));
                obj.insert("completed_at".to_owned(), serde_json::Value::Null);
                obj.insert("bloqueio".to_owned(), serde_json::Value::Null);
                obj.insert("owner".to_owned(), serde_json::Value::Null);
            }
            anexar_historico_task(&mut v, &iso, "reaberta", por, Some(&nota_hist), &[]);
            (StatusTarefa::Prontas, false)
        }
        AcaoTarefaTela::Aprovar => {
            if status_anterior == StatusTarefa::Concluidas {
                return Err(Recusa::conflito("Essa tarefa já está concluída."));
            }
            if !espera_atual {
                return Err(Recusa::conflito(
                    "Essa tarefa não está esperando aprovação.",
                ));
            }
            let bruto = match params.nota.or(params.motivo) {
                Some(ex) => {
                    format!("espera-leo: não — {nome_curto} aprovou pelo Orquestrador: {ex}")
                }
                None => format!("espera-leo: não — {nome_curto} aprovou pelo Orquestrador."),
            };
            let tx = cortar_chars(&bruto, 4000, true);
            if status_anterior == StatusTarefa::Bloqueadas {
                let dest = if tem_progresso_task_json(&v) {
                    StatusTarefa::Retomar
                } else {
                    StatusTarefa::Prontas
                };
                let bloq_ant = v
                    .get("bloqueio")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("bloqueio".to_owned(), serde_json::Value::Null);
                    obj.insert("status".to_owned(), serde_json::json!(dest.as_str()));
                }
                anexar_historico_task(
                    &mut v,
                    &iso,
                    "desbloqueada",
                    por,
                    Some(&tx),
                    &[
                        ("decisao", serde_json::json!("aprovada")),
                        ("bloqueio_anterior", bloq_ant),
                    ],
                );
                (dest, false)
            } else {
                anexar_historico_task(
                    &mut v,
                    &iso,
                    "nota",
                    por,
                    Some(&tx),
                    &[("decisao", serde_json::json!("aprovada"))],
                );
                (status_anterior, false)
            }
        }
        AcaoTarefaTela::Negar => {
            if status_anterior == StatusTarefa::Concluidas {
                return Err(Recusa::conflito("Essa tarefa já está concluída."));
            }
            if !espera_atual {
                return Err(Recusa::conflito(
                    "Essa tarefa não está esperando decisão.",
                ));
            }
            let bruto = match params.motivo.or(params.nota) {
                Some(ex) => {
                    format!("espera-leo: não — {nome_curto} negou pelo Orquestrador: {ex}")
                }
                None => format!("espera-leo: não — {nome_curto} negou pelo Orquestrador."),
            };
            let tx = cortar_chars(&bruto, 4000, true);
            aplicar_bloquear_em_json(
                &mut v,
                &iso,
                por,
                &tx,
                None,
                &[("decisao", serde_json::json!("negada"))],
            );
            (StatusTarefa::Bloqueadas, true)
        }
        AcaoTarefaTela::Bloquear => {
            if status_anterior == StatusTarefa::Concluidas {
                return Err(Recusa::conflito(
                    "Não dá pra bloquear tarefa concluída.",
                ));
            }
            if status_anterior == StatusTarefa::Bloqueadas {
                return Err(Recusa::conflito("Essa tarefa já está bloqueada."));
            }
            let mot = params
                .motivo
                .or(params.nota)
                .ok_or_else(|| Recusa::entrada_invalida("Informe o motivo do bloqueio."))?;
            aplicar_bloquear_em_json(&mut v, &iso, por, &mot, params.condicao.as_deref(), &[]);
            (StatusTarefa::Bloqueadas, true)
        }
        AcaoTarefaTela::Dono => {
            if status_anterior == StatusTarefa::Concluidas {
                return Err(Recusa::conflito(
                    "Não dá pra mudar o dono de tarefa concluída.",
                ));
            }
            let novo_dono = params
                .dono
                .ok_or_else(|| Recusa::entrada_invalida("Informe o novo dono."))?;
            if status_anterior == StatusTarefa::EmAndamento
                && let Some(dono_claim) = ler_claim_dono(&pasta_atual)
                && dono_claim != novo_dono
            {
                return Err(Recusa::conflito(format!(
                    "Essa tarefa está em andamento com {dono_claim} (claim ativo). Mova ou solte antes de trocar o dono."
                )));
            }
            let owner_ant = v
                .get("owner")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("owner".to_owned(), serde_json::json!(&novo_dono));
            }
            let tx = params.nota.or(params.motivo).unwrap_or_else(|| {
                format!("Dono alterado para @{novo_dono} por {nome_curto} pelo Orquestrador.")
            });
            anexar_historico_task(
                &mut v,
                &iso,
                "dono",
                por,
                Some(&tx),
                &[
                    ("owner", serde_json::json!(&novo_dono)),
                    (
                        "owner_anterior",
                        owner_ant
                            .as_deref()
                            .map(|s| serde_json::json!(s))
                            .unwrap_or(serde_json::Value::Null),
                    ),
                ],
            );
            (status_anterior, false)
        }
        AcaoTarefaTela::Mover => {
            let dest = params
                .destino_mover
                .ok_or_else(|| Recusa::entrada_invalida("Informe a coluna de destino."))?;
            if status_anterior == dest {
                return Err(Recusa::conflito(format!(
                    "Essa tarefa já está em {}.",
                    dest.as_str()
                )));
            }
            match dest {
                StatusTarefa::Concluidas => {
                    let ev = params
                        .evidencia
                        .or(params.nota)
                        .or(params.motivo)
                        .unwrap_or_else(|| {
                            format!("Concluída por {nome_curto} pelo Orquestrador.")
                        });
                    aplicar_concluir_em_json(&mut v, &iso, por, &ev);
                    (StatusTarefa::Concluidas, true)
                }
                StatusTarefa::Bloqueadas => {
                    let mot = params.motivo.or(params.nota).unwrap_or_else(|| {
                        format!("Movida para bloqueadas por {nome_curto} pelo Orquestrador.")
                    });
                    aplicar_bloquear_em_json(
                        &mut v,
                        &iso,
                        por,
                        &mot,
                        params.condicao.as_deref(),
                        &[("status_anterior", serde_json::json!(status_anterior.as_str()))],
                    );
                    (StatusTarefa::Bloqueadas, true)
                }
                StatusTarefa::Prontas => {
                    let tx = params.nota.or(params.motivo).unwrap_or_else(|| {
                        format!("Movida para prontas por {nome_curto} pelo Orquestrador.")
                    });
                    let nota_hist = encerrar_espera_na_nota(&v, &tx);
                    fechar_tentativa_aberta(&mut v, &iso, "parado", Some(&tx));
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("status".to_owned(), serde_json::json!("prontas"));
                        obj.insert("completed_at".to_owned(), serde_json::Value::Null);
                        obj.insert("bloqueio".to_owned(), serde_json::Value::Null);
                        obj.insert("owner".to_owned(), serde_json::Value::Null);
                    }
                    let ev_nome = match status_anterior {
                        StatusTarefa::Concluidas => "reaberta",
                        StatusTarefa::Bloqueadas => "desbloqueada",
                        _ => "movida",
                    };
                    anexar_historico_task(
                        &mut v,
                        &iso,
                        ev_nome,
                        por,
                        Some(&nota_hist),
                        &[("status_anterior", serde_json::json!(status_anterior.as_str()))],
                    );
                    (StatusTarefa::Prontas, true)
                }
                StatusTarefa::EmAndamento | StatusTarefa::Retomar => {
                    return Err(Recusa::entrada_invalida(
                        "Coluna de destino inválida (use prontas, bloqueadas ou concluidas).",
                    ));
                }
            }
        }
    };

    let pasta_destino = if destino != status_anterior {
        mover_pasta_tarefa(&raiz_real, &pasta_atual, destino, tarefa_id)?
    } else {
        pasta_atual
    };
    gravar_task_json_atomico(&pasta_destino.join("task.json"), &v)?;
    if soltar_claim {
        soltar_claim_disco(&pasta_destino, params.agora_ms);
    }
    let owner_final = v
        .get("owner")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Ok(ResMutacaoDisco {
        status_anterior,
        status: destino,
        owner: owner_final,
    })
}

/// Um comando fechado para `node scripts/tarefas.mjs` (rodado na pasta da área).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComandoCliTarefa {
    pub area: PathBuf,
    pub tarefa: String,
    pub args: Vec<String>,
}

/// Como a CLI terminou.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoCli {
    /// Recibo `ok: true` da tarefa pedida (com o status em que ela ficou, se veio).
    Feito { status: Option<String> },
    /// A CLI recusou (regra da fila): vira recibo de erro, não se repete.
    Recusado(String),
    /// Não dá pra saber se aplicou (prazo, sinal, saída sem recibo): repete com conferência.
    Incerto(String),
}

/// Quem pediu, para criar o item da Caixa no "criar e mandar fazer" preservando a autoridade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PessoaDoPedido {
    pub email: String,
    pub nome: String,
    pub usuario: String,
    pub via: String,
    pub como_pessoa: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RelatorioExecutor {
    /// Outro executor já estava rodando neste processo.
    pub ocupado: bool,
    /// A área não tem fila (`operacao/tarefas/prontas`): nada roda.
    pub sem_fila: bool,
    pub feitos: usize,
    pub erros: usize,
    pub adiados: usize,
}

/// Interpreta a saída de `node scripts/tarefas.mjs <mutação> ... --json`.
pub fn interpretar_saida_cli(
    codigo: Option<i32>,
    stdout: &str,
    stderr: &str,
    tarefa: &str,
) -> ResultadoCli {
    let json_da_saida = || -> Option<serde_json::Value> {
        serde_json::from_str::<serde_json::Value>(stdout.trim())
            .ok()
            .or_else(|| {
                let ini = stdout
                    .rfind("\n{")
                    .map(|i| i + 1)
                    .or_else(|| stdout.find('{'))?;
                serde_json::from_str(stdout.get(ini..)?.trim()).ok()
            })
    };
    match codigo {
        Some(0) => match json_da_saida() {
            Some(v)
                if v["ok"] == serde_json::Value::Bool(true) && v["id"].as_str() == Some(tarefa) =>
            {
                ResultadoCli::Feito {
                    status: v["status"].as_str().map(str::to_owned),
                }
            }
            _ => ResultadoCli::Incerto("a CLI saiu sem recibo que confirme a tarefa".to_owned()),
        },
        Some(_) => {
            if let Some(v) = json_da_saida()
                && v["ok"] == serde_json::Value::Bool(false)
                && let Some(e) = v["erro"].as_str()
            {
                return ResultadoCli::Recusado(cortar_chars(e, 600, true));
            }
            if let Some(i) = stderr.find("recusado:") {
                let msg = stderr.get(i + "recusado:".len()..).unwrap_or("").trim();
                return ResultadoCli::Recusado(cortar_chars(msg, 600, true));
            }
            let fim = stderr.trim();
            ResultadoCli::Incerto(cortar_chars(
                if fim.is_empty() {
                    "a CLI falhou sem dizer por quê"
                } else {
                    fim
                },
                600,
                true,
            ))
        }
        None => ResultadoCli::Incerto("a CLI foi interrompida antes do recibo".to_owned()),
    }
}

fn por_valido(por: &str) -> bool {
    !por.is_empty()
        && por.len() <= 80
        && por.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'_' | b'.' | b'@' | b':' | b'-')
        })
}

/// Monta os argumentos da CLI a partir do payload da fila, com a lista fechada de ações.
pub fn argumentos_cli(payload: &serde_json::Value) -> Result<Vec<String>, String> {
    let pedido = payload["pedido"].as_str().unwrap_or_default();
    if !id_pedido_valido(pedido) {
        return Err("pedido sem id válido".to_owned());
    }
    let acao = payload["acao"].as_str().unwrap_or_default();
    if !ACOES_EXECUTOR.contains(&acao) {
        return Err(format!(
            "ação fora da lista fechada: {}",
            cortar_chars(acao, 40, true)
        ));
    }
    let tarefa = payload["tarefa"].as_str().unwrap_or_default();
    if !id_tarefa_valido(tarefa) {
        return Err("id de tarefa fora do formato".to_owned());
    }
    let por = payload["por"].as_str().unwrap_or_default();
    if !por_valido(por) {
        return Err("autor do pedido fora do formato".to_owned());
    }
    let campos = &payload["campos"];
    let texto = |k: &str, max: usize, obrigatorio: bool| -> Result<Option<String>, String> {
        match campos[k].as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) if v.chars().count() <= max => Ok(Some(sem_opcao(v))),
            Some(_) => Err(format!("campo {k} grande demais")),
            None if obrigatorio => Err(format!("falta o campo {k}")),
            None => Ok(None),
        }
    };
    let prioridade = match &campos["prioridade"] {
        serde_json::Value::Null => None,
        v => Some(
            v.as_i64()
                .filter(|p| (1..=9).contains(p))
                .ok_or_else(|| "prioridade fora de 1..9".to_owned())?,
        ),
    };
    let mut a: Vec<String> = vec![acao.to_owned(), "--id".into(), tarefa.to_owned()];
    let mut par = |k: &str, v: String| {
        a.push(format!("--{k}"));
        a.push(v);
    };
    match acao {
        "criar" => {
            par("titulo", texto("titulo", 200, true)?.unwrap_or_default());
            par(
                "objetivo",
                texto("objetivo", 2000, true)?.unwrap_or_default(),
            );
            if let Some(v) = texto("proxima", 1000, false)? {
                par("proxima", v);
            }
            if let Some(v) = texto("escopo", 1000, false)? {
                par("escopo", v);
            }
            if let Some(v) = texto("autorizacao", 400, false)? {
                par("autorizacao", v);
            }
            par("prioridade", prioridade.unwrap_or(5).to_string());
            par("por", por.to_owned());
        }
        "anotar" => {
            par("por", por.to_owned());
            par("nota", texto("nota", 4000, true)?.unwrap_or_default());
            if let Some(p) = prioridade {
                par("prioridade", p.to_string());
            }
        }
        _ => {
            par("por", por.to_owned());
            par("nota", texto("nota", 4000, true)?.unwrap_or_default());
        }
    }
    par("op-id", format!("orq-{pedido}"));
    a.push("--json".to_owned());
    Ok(a)
}

/// Conferência depois de queda: a mutação deste pedido já está no `task.json`?
/// Devolve o status em que a tarefa está, se já entrou.
fn mutacao_ja_aplicada(raiz: &Path, payload: &serde_json::Value) -> Option<String> {
    let tarefa = payload["tarefa"].as_str()?;
    let por = payload["por"].as_str()?;
    let em_min = payload["em"].as_i64().map(|t| t.saturating_sub(5_000));
    let (status, v) = achar_tarefa_disco(raiz, tarefa)?;
    let historico = v["historico"].as_array()?;
    let aplicada = match payload["acao"].as_str()? {
        "criar" => historico
            .first()
            .is_some_and(|h| h["evento"] == "criada" && h["por"].as_str() == Some(por)),
        acao => {
            let nota = sem_opcao(payload["campos"]["nota"].as_str()?.trim());
            let evento = if acao == "desbloquear" {
                "desbloqueada"
            } else {
                "nota"
            };
            let prio_ok = payload["campos"]["prioridade"]
                .as_i64()
                .is_none_or(|pr| v["prioridade"].as_i64() == Some(pr));
            prio_ok
                && historico.iter().any(|h| {
                    let quando_ok = match (em_min, h["quando"].as_str().and_then(iso_para_ms)) {
                        (Some(min), Some(q)) => q >= min,
                        _ => true,
                    };
                    quando_ok
                        && h["evento"].as_str() == Some(evento)
                        && h["por"].as_str() == Some(por)
                        && h["nota"].as_str() == Some(nota.as_str())
                })
        }
    };
    aplicada.then(|| status.as_str().to_owned())
}

fn ler_json_pequeno(arq: &Path) -> Option<serde_json::Value> {
    let bytes = ler_arquivo_limitado(arq, "pedido da fila", 256 * 1024).ok()?;
    serde_json::from_slice(&bytes).ok()
}

impl GerenciadorTarefas {
    /// Lê a fila da área e grava o retrato, se o gravado tem mais de `idade_max_ms` ou se alguma
    /// pasta de status mudou desde a última varredura.
    /// `Ok(true)` = gravou retrato novo; `Ok(false)` = já estava fresco ou a área não tem fila
    /// (o retrato existente, se houver, fica como está).
    pub fn sincronizar_area(
        &self,
        area: &AreaTarefa,
        usuario: &str,
        agora_ms: i64,
        idade_max_ms: i64,
    ) -> Result<bool, Recusa> {
        area_id_seguro(&area.id)?;
        let Some(raiz) = fila_da_area(Path::new(&area.caminho)) else {
            return Ok(false);
        };
        let marca_agora = marca_pastas_status(&raiz);
        if idade_max_ms > 0
            && let Some((r, _)) = self.retrato(&area.id)
            && r.recebido > 0
            && r.recebido <= agora_ms
            && agora_ms - r.recebido < idade_max_ms
        {
            let igual = self
                .ultimas_marcas
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&area.id)
                .is_some_and(|m| *m == marca_agora);
            if igual {
                return Ok(false);
            }
        }
        let Some(ret) = coletar_retrato_area(Path::new(&area.caminho), agora_ms)? else {
            return Ok(false);
        };
        self.importar_retrato(ret, Some(&area.id), usuario, agora_ms)?;
        self.ultimas_marcas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(area.id.clone(), marca_agora);
        Ok(true)
    }

    /// Arquivos da fila deste pedido em algum `<dados>/fila/<usuario>/`.
    fn achar_na_fila(&self, pedido_id: &str) -> Option<(String, PathBuf)> {
        let base = self.dados.join("fila");
        for ent in fs::read_dir(&base).ok()?.flatten() {
            let nome = ent.file_name();
            let Some(u) = nome.to_str() else { continue };
            if !usuario_seguro(u) || !ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let dir = ent.path();
            let tem = ["json", "rodando", "recibo.json"]
                .iter()
                .any(|ext| dir.join(format!("tarefa-{pedido_id}.{ext}")).exists());
            if tem {
                return Some((u.to_owned(), dir));
            }
        }
        None
    }

    /// Roda os pedidos pendentes da área, um de cada vez, na ordem em que foram feitos.
    /// `rodar` executa a CLI; `criar_item` cria o item da Caixa do "criar e mandar fazer".
    pub async fn executar_pedidos<R, FutR, F, FutF>(
        &self,
        area: &AreaTarefa,
        agora_ms: i64,
        rodar: R,
        criar_item: F,
    ) -> Result<RelatorioExecutor, Recusa>
    where
        R: Fn(ComandoCliTarefa) -> FutR,
        FutR: std::future::Future<Output = ResultadoCli>,
        F: Fn(PessoaDoPedido, String, String) -> FutF,
        FutF: std::future::Future<Output = Result<i64, Recusa>>,
    {
        area_id_seguro(&area.id)?;
        let mut rel = RelatorioExecutor::default();
        let Ok(_vez) = self.executor.try_lock() else {
            rel.ocupado = true;
            return Ok(rel);
        };
        let Some(raiz) = fila_da_area(Path::new(&area.caminho)) else {
            rel.sem_fila = true;
            return Ok(rel);
        };
        let mut pendentes: Vec<PedidoTarefa> = self
            .ler_pedidos(&area.id)
            .into_iter()
            .filter(|p| p.estado == "pendente")
            .collect();
        pendentes.sort_by_key(|p| p.criado_em);
        for ped in pendentes {
            let Some((usuario, dir)) = self.achar_na_fila(&ped.id) else {
                continue;
            };
            let arq_json = dir.join(format!("tarefa-{}.json", ped.id));
            let arq_rodando = dir.join(format!("tarefa-{}.rodando", ped.id));
            let arq_recibo = dir.join(format!("tarefa-{}.recibo.json", ped.id));

            let recibo = if let Some(rec) = ler_json_pequeno(&arq_recibo)
                .and_then(|v| serde_json::from_value::<ReciboTarefa>(v).ok())
                .filter(|r| r.pedido == ped.id)
            {
                // Queda depois do recibo gravado: só reaplica.
                rec
            } else {
                let retomada = if arq_rodando.exists() {
                    true
                } else {
                    match fs::rename(&arq_json, &arq_rodando) {
                        Ok(()) => false,
                        // Cancelado pela tela no meio do caminho.
                        Err(_) => continue,
                    }
                };
                let Some(mut payload) = ler_json_pequeno(&arq_rodando) else {
                    rel.adiados += 1;
                    continue;
                };
                match self
                    .rodar_um(
                        &raiz,
                        &area.caminho,
                        &ped,
                        &mut payload,
                        retomada,
                        &arq_rodando,
                        &rodar,
                    )
                    .await
                {
                    Some(r) => r,
                    None => {
                        rel.adiados += 1;
                        continue;
                    }
                }
            };
            gravar_json_atomico(&arq_recibo, &recibo)?;
            let ped_email = ped.email.clone();
            let ped_nome = ped.nome.clone();
            let ped_via = ped.via.clone().unwrap_or_else(|| "app".to_owned());
            self.aplicar_recibo(&recibo, agora_ms, |_email, area_id, texto, como_pessoa| {
                let pessoa = PessoaDoPedido {
                    email: ped_email,
                    nome: ped_nome,
                    usuario,
                    via: ped_via,
                    como_pessoa,
                };
                criar_item(pessoa, area_id, texto)
            })
            .await?;
            let _ = fs::remove_file(&arq_recibo);
            let _ = fs::remove_file(&arq_rodando);
            if recibo.ok {
                rel.feitos += 1;
            } else {
                rel.erros += 1;
            }
        }
        Ok(rel)
    }

    /// Roda (ou confere) um pedido já pego. `None` = incerto, tenta de novo na próxima volta.
    #[allow(clippy::too_many_arguments)]
    async fn rodar_um<R, FutR>(
        &self,
        raiz: &Path,
        caminho_area: &str,
        ped: &PedidoTarefa,
        payload: &mut serde_json::Value,
        retomada: bool,
        arq_rodando: &Path,
        rodar: &R,
    ) -> Option<ReciboTarefa>
    where
        R: Fn(ComandoCliTarefa) -> FutR,
        FutR: std::future::Future<Output = ResultadoCli>,
    {
        let recibo = |ok: bool, status: Option<String>, erro: Option<String>| ReciboTarefa {
            tipo: "recibo-tarefa".to_owned(),
            pedido: ped.id.clone(),
            ok,
            status,
            erro,
            aviso: None,
        };
        if payload["pedido"].as_str() != Some(ped.id.as_str())
            || payload["tarefa"].as_str() != Some(ped.tarefa.as_str())
        {
            return Some(recibo(
                false,
                None,
                Some("Pedido da fila não confere com o da tela.".to_owned()),
            ));
        }
        if payload["area"].as_str() != Some(caminho_area) {
            return Some(recibo(
                false,
                None,
                Some("Pedido feito para outra pasta de área.".to_owned()),
            ));
        }
        let args = match argumentos_cli(payload) {
            Ok(a) => a,
            Err(e) => {
                return Some(recibo(
                    false,
                    None,
                    Some(format!("Pedido recusado pelo executor: {e}.")),
                ));
            }
        };
        if retomada && let Some(status) = mutacao_ja_aplicada(raiz, payload) {
            return Some(recibo(true, Some(status), None));
        }
        let tentativas = payload["tentativas"].as_i64().unwrap_or(0) + 1;
        payload["tentativas"] = serde_json::Value::from(tentativas);
        if gravar_json_atomico(arq_rodando, payload).is_err() {
            return None;
        }
        let cmd = ComandoCliTarefa {
            area: PathBuf::from(caminho_area),
            tarefa: ped.tarefa.clone(),
            args,
        };
        match rodar(cmd).await {
            ResultadoCli::Feito { status } => Some(recibo(true, status, None)),
            ResultadoCli::Recusado(e) => Some(recibo(false, None, Some(e))),
            ResultadoCli::Incerto(e) => {
                // Antes de desistir, confere se entrou mesmo assim.
                if let Some(status) = mutacao_ja_aplicada(raiz, payload) {
                    return Some(recibo(true, Some(status), None));
                }
                (tentativas >= MAX_TENTATIVAS_INCERTAS).then(|| {
                    recibo(
                        false,
                        None,
                        Some(format!(
                            "Resultado incerto depois de {tentativas} tentativas ({e}); confira a tarefa antes de pedir de novo."
                        )),
                    )
                })
            }
        }
    }
}

#[cfg(test)]
mod testes_retrato_executor {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nucleo_fundacao::esquema::abrir_conjunto_bancos;
    use serde_json::{Value, json};

    use super::*;

    type Res = Result<(), Box<dyn std::error::Error>>;

    const AGORA: i64 = 1_798_000_000_000; // 2026-12-23

    fn pessoa() -> PessoaTarefa {
        PessoaTarefa {
            email: "ana@empresa.local".to_owned(),
            nome: "Ana Souza".to_owned(),
            usuario: Some("ana".to_owned()),
            via: "tela".to_owned(),
        }
    }

    fn criar_area(raiz: &Path) -> Result<AreaTarefa, Box<dyn std::error::Error>> {
        let area = raiz.join("area");
        for st in ORDEM_STATUS {
            fs::create_dir_all(area.join("operacao/tarefas").join(st.as_str()))?;
        }
        Ok(AreaTarefa {
            id: "trabalho".to_owned(),
            caminho: area.to_string_lossy().into_owned(),
        })
    }

    fn fila(area: &AreaTarefa) -> PathBuf {
        Path::new(&area.caminho).join("operacao/tarefas")
    }

    /// O que `tarefas.mjs criar` grava (formato de `task.json`).
    fn escrever_task(area: &AreaTarefa, status: &str, id: &str, extra: Value) -> Res {
        let dir = fila(area).join(status).join(id);
        fs::create_dir_all(&dir)?;
        let mut t = json!({
            "id": id, "titulo": format!("Tarefa {id}"), "objetivo": "o", "status": status,
            "prioridade": 3, "created_at": "2026-12-23T10:00:00.000Z",
            "updated_at": "2026-12-23T10:00:00.000Z", "completed_at": null, "owner": null,
            "checkpoint": { "quando": null, "nota": null, "proxima_acao": "começar" },
            "bloqueio": null, "tentativas": [],
            "historico": [{ "quando": "2026-12-23T10:00:00.000Z", "evento": "criada", "por": "cli-teste", "nota": null }],
            "evidencias": []
        });
        if let (Some(o), Some(e)) = (t.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                o.insert(k.clone(), v.clone());
            }
        }
        fs::write(dir.join("task.json"), serde_json::to_vec_pretty(&t)?)?;
        Ok(())
    }

    /// CLI falsa com o mesmo efeito da `scripts/tarefas.mjs` nas três ações do executor.
    fn cli_falsa(cmd: &ComandoCliTarefa) -> ResultadoCli {
        let arg = |k: &str| {
            cmd.args
                .iter()
                .position(|a| a == k)
                .and_then(|i| cmd.args.get(i + 1))
                .cloned()
        };
        let raiz = Path::new(&cmd.area).join("operacao/tarefas");
        let id = arg("--id").unwrap_or_default();
        let por = arg("--por").unwrap_or_default();
        let acao = cmd.args.first().cloned().unwrap_or_default();
        if acao == "criar" {
            let dir = raiz.join("prontas").join(&id);
            if fs::create_dir(&dir).is_err() {
                return ResultadoCli::Recusado(format!("tarefa \"{id}\" já existe"));
            }
            let t = json!({
                "id": id, "titulo": arg("--titulo"), "objetivo": arg("--objetivo"), "status": "prontas",
                "prioridade": arg("--prioridade").and_then(|p| p.parse::<i64>().ok()),
                "created_at": "2026-12-23T12:00:00.000Z", "updated_at": "2026-12-23T12:00:00.000Z",
                "checkpoint": { "quando": null, "nota": null, "proxima_acao": arg("--proxima") },
                "historico": [{ "quando": "2026-12-23T12:00:00.000Z", "evento": "criada", "por": por, "nota": null }],
                "tentativas": [], "evidencias": []
            });
            return match fs::write(dir.join("task.json"), t.to_string()) {
                Ok(()) => ResultadoCli::Feito {
                    status: Some("prontas".to_owned()),
                },
                Err(e) => ResultadoCli::Incerto(e.to_string()),
            };
        }
        let Some((status, mut t)) = achar_tarefa_disco(&raiz, &id) else {
            return ResultadoCli::Recusado(format!("tarefa \"{id}\" não encontrada"));
        };
        let evento = if acao == "desbloquear" {
            "desbloqueada"
        } else {
            "nota"
        };
        if let Some(p) = arg("--prioridade").and_then(|s| s.parse::<i64>().ok()) {
            t["prioridade"] = json!(p);
        }
        if let Some(h) = t["historico"].as_array_mut() {
            h.push(json!({ "quando": "2026-12-23T12:00:01.000Z", "evento": evento, "por": por, "nota": arg("--nota") }));
        }
        let mut destino = status;
        if acao == "desbloquear" {
            destino = StatusTarefa::Prontas;
            t["status"] = json!("prontas");
            t["bloqueio"] = Value::Null;
        }
        let de = raiz.join(status.as_str()).join(&id);
        let para = raiz.join(destino.as_str()).join(&id);
        if de != para && fs::rename(&de, &para).is_err() {
            return ResultadoCli::Incerto("mover falhou".to_owned());
        }
        match fs::write(para.join("task.json"), t.to_string()) {
            Ok(()) => ResultadoCli::Feito {
                status: Some(destino.as_str().to_owned()),
            },
            Err(e) => ResultadoCli::Incerto(e.to_string()),
        }
    }

    async fn gerente(dir: &Path) -> Result<GerenciadorTarefas, Box<dyn std::error::Error>> {
        fs::create_dir_all(dir.join("bancos"))?;
        fs::create_dir_all(dir.join("dados"))?;
        let bancos = abrir_conjunto_bancos(&dir.join("bancos")).await?;
        Ok(GerenciadorTarefas::novo(
            &dir.join("dados"),
            bancos.nucleo.pool.clone(),
            bancos.eventos.pool.clone(),
            OndeTarefa::Vps,
        )?)
    }

    #[tokio::test]
    async fn tarefa_da_cli_aparece_na_lista_com_retrato_fresco() -> Res {
        let tmp = tempfile::tempdir()?;
        let ger = gerente(tmp.path()).await?;
        let area = criar_area(tmp.path())?;

        // Retrato velho, de antes da tarefa existir (como em produção hoje: nada o renova).
        let velho = RetratoTarefas {
            tipo: "tarefas".to_owned(),
            em: AGORA - 3_600_000,
            area: Some(area.caminho.clone()),
            erro: None,
            tarefas: Vec::new(),
            concluidas: Vec::new(),
            concluidas_total: 0,
            ilegiveis: 0,
            recebido: 0,
            de: None,
        };
        ger.importar_retrato(velho, Some(&area.id), "ana", AGORA - 3_600_000)?;
        let antes = ger.lista(&pessoa(), &area, AGORA).await?;
        assert!(antes.velha && antes.tarefas.is_empty());

        // A CLI cria a tarefa (mesmo formato de `tarefas.mjs criar`), mais uma bloqueada
        // esperando o Leo sem `proxima_acao`, uma concluída, pasta vazia do git e uma duplicada.
        escrever_task(
            &area,
            "prontas",
            "tarefa-da-cli-20261223",
            json!({ "testes": [{ "nome": "t1", "como": "c", "criterio": "ok" }] }),
        )?;
        escrever_task(
            &area,
            "bloqueadas",
            "bloqueada-leo-20261223",
            json!({
                "checkpoint": { "quando": null, "nota": null, "proxima_acao": null },
                "bloqueio": { "motivo": "espera-leo: sim — aprovar", "condicao": "ordem" },
                "historico": [{
                    "quando": "2026-12-23T10:00:00.000Z", "evento": "bloqueada", "por": "s1",
                    "nota": "espera-leo: sim — aprovar", "condicao": "ordem"
                }]
            }),
        )?;
        escrever_task(
            &area,
            "concluidas",
            "feita-20261222",
            json!({ "completed_at": "2026-12-22T09:00:00Z" }),
        )?;
        // Pasta vazia deixada pelo git após mover tarefa: ignorada sem virar ilegível.
        fs::create_dir_all(fila(&area).join("prontas/sobra-vazia-20261223/evidencias"))?;
        // ID duplicado em dois status: nenhuma cópia escolhida.
        escrever_task(&area, "prontas", "duplicada-20261223", json!({}))?;
        escrever_task(&area, "retomar", "duplicada-20261223", json!({}))?;
        // Arquivo corrompido: contabilizado em ilegiveis.
        fs::create_dir_all(fila(&area).join("prontas/ilegivel-20261223"))?;
        fs::write(
            fila(&area).join("prontas/ilegivel-20261223/task.json"),
            "{ nao e json",
        )?;

        // Volta do coletor (a `GET /tarefas` chama com idade de 30 s): grava retrato novo.
        let t = AGORA + 60_000;
        assert!(ger.sincronizar_area(&area, "ana", t, IDADE_RETRATO_MS)?);
        let lista = ger.lista(&pessoa(), &area, t).await?;
        assert!(!lista.velha, "retrato tem que estar fresco");
        assert_eq!(lista.recebido, Some(t));
        let nova = lista
            .tarefas
            .iter()
            .find(|x| x.id == "tarefa-da-cli-20261223")
            .ok_or("a tarefa da CLI não veio na lista")?;
        assert_eq!(nova.status, StatusTarefa::Prontas);
        assert_eq!(nova.prioridade, Some(3));
        assert_eq!(nova.pede.as_deref(), Some("começar"));
        assert_eq!(nova.testes, Some(1));
        assert_eq!(nova.criada, iso_para_ms("2026-12-23T10:00:00.000Z"));
        let bloq = lista
            .tarefas
            .iter()
            .find(|x| x.id == "bloqueada-leo-20261223")
            .ok_or("bloqueada ausente")?;
        assert!(bloq.espera, "espera-leo: sim marca a espera");
        assert_eq!(bloq.pede.as_deref(), Some("espera-leo: sim — aprovar"));
        assert!(
            !lista.tarefas.iter().any(|x| x.id == "duplicada-20261223"),
            "ID duplicado não pode ser escolhido"
        );
        assert_eq!(lista.concluidas.len(), 1);
        assert_eq!(lista.concluidas_total, 1);
        assert!(lista.resumo.ligada);
        assert_eq!(lista.resumo.abertas, 2);

        // Dentro dos 30 s sem mudança nas pastas de status não relê; com nova tarefa relê na hora;
        // depois de 30 s relê mesmo sem mudança de pasta.
        assert!(!ger.sincronizar_area(&area, "ana", t + 10_000, IDADE_RETRATO_MS)?);
        escrever_task(&area, "prontas", "instantanea-20261223", json!({}))?;
        assert!(
            ger.sincronizar_area(&area, "ana", t + 11_000, IDADE_RETRATO_MS)?,
            "nova pasta em prontas deve invalidar o cache imediatamente"
        );
        assert_eq!(
            ger.lista(&pessoa(), &area, t + 11_000)
                .await?
                .tarefas
                .len(),
            3
        );
        assert!(ger.sincronizar_area(&area, "ana", t + 45_000, IDADE_RETRATO_MS)?);

        // Área sem fila de verdade (só `operacao/tarefas` vazio) não mexe no retrato que há.
        let tmp2 = tempfile::tempdir()?;
        fs::create_dir_all(tmp2.path().join("operacao/tarefas"))?;
        let sem = AreaTarefa {
            id: "trabalho".to_owned(),
            caminho: tmp2.path().to_string_lossy().into_owned(),
        };
        assert!(!ger.sincronizar_area(&sem, "ana", t + 120_000, IDADE_RETRATO_MS)?);
        assert_eq!(
            ger.lista(&pessoa(), &area, t + 120_000)
                .await?
                .tarefas
                .len(),
            3
        );
        Ok(())
    }

    #[tokio::test]
    async fn fazer_pela_tela_roda_uma_vez() -> Res {
        let tmp = tempfile::tempdir()?;
        let ger = gerente(tmp.path()).await?;
        let area = criar_area(tmp.path())?;
        escrever_task(&area, "prontas", "alvo-20261223", json!({}))?;
        ger.sincronizar_area(&area, "ana", AGORA, IDADE_RETRATO_MS)?;

        let itens = Arc::new(AtomicUsize::new(0));
        let i2 = Arc::clone(&itens);
        let item = ger
            .fazer(
                &pessoa(),
                &area,
                "alvo-20261223",
                Some("vai"),
                None,
                AGORA,
                move |_t, _f| {
                    let n = i2.fetch_add(1, Ordering::SeqCst);
                    async move { Ok::<i64, Recusa>(500 + i64::try_from(n).unwrap_or(0)) }
                },
            )
            .await?;
        assert_eq!(item, 500);

        let rodadas = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::clone(&rodadas);
        let rodar = move |cmd: ComandoCliTarefa| {
            r2.fetch_add(1, Ordering::SeqCst);
            let res = cli_falsa(&cmd);
            async move { res }
        };
        let i3 = Arc::clone(&itens);
        let criar = move |_p: PessoaDoPedido, _a: String, _t: String| {
            i3.fetch_add(1, Ordering::SeqCst);
            async { Ok::<i64, Recusa>(999) }
        };
        let r1 = ger
            .executar_pedidos(&area, AGORA + 1_000, &rodar, &criar)
            .await?;
        let r2b = ger
            .executar_pedidos(&area, AGORA + 2_000, &rodar, &criar)
            .await?;
        assert_eq!((r1.feitos, r1.erros), (1, 0));
        assert_eq!((r2b.feitos, r2b.erros), (0, 0));
        assert_eq!(rodadas.load(Ordering::SeqCst), 1, "a CLI roda uma vez só");
        assert_eq!(
            itens.load(Ordering::SeqCst),
            1,
            "exatamente 1 item na Caixa"
        );

        ger.sincronizar_area(&area, "ana", AGORA + 3_000, 0)?;
        let lista = ger.lista(&pessoa(), &area, AGORA + 3_000).await?;
        let ped = lista.pedidos.first().ok_or("pedido sumiu")?;
        assert_eq!(
            (ped.acao.as_str(), ped.estado.as_str(), ped.item),
            ("fazer", "feito", Some(500))
        );
        let (_, t) = achar_tarefa_disco(&fila(&area), "alvo-20261223").ok_or("tarefa sumiu")?;
        let notas = t["historico"]
            .as_array()
            .map(|h| h.iter().filter(|x| x["evento"] == "nota").count())
            .unwrap_or(0);
        assert_eq!(notas, 1, "a nota do Fazer entra uma vez");
        assert!(
            fs::read_dir(tmp.path().join("dados/fila/ana"))?
                .next()
                .is_none(),
            "fila limpa"
        );
        Ok(())
    }

    #[tokio::test]
    async fn criar_e_mandar_fazer_desbloquear_e_queda_no_meio() -> Res {
        let tmp = tempfile::tempdir()?;
        let ger = gerente(tmp.path()).await?;
        let area = criar_area(tmp.path())?;
        escrever_task(
            &area,
            "bloqueadas",
            "parada-20261223",
            json!({ "bloqueio": { "motivo": "m", "condicao": "c" } }),
        )?;
        ger.sincronizar_area(&area, "ana", AGORA, IDADE_RETRATO_MS)?;
        let (ped_criar, id_nova) = ger
            .criar(
                &pessoa(),
                &area,
                EntradaCriarTarefa {
                    titulo: "Nova pela tela".to_owned(),
                    objetivo: "Testar o executor".to_owned(),
                    proxima: None,
                    escopo: None,
                    autorizacao: None,
                    prioridade: Some(2),
                    id: None,
                    fazer: true,
                    texto: None,
                },
                AGORA,
            )
            .await?;
        let ped_desb = ger
            .desbloquear(
                &pessoa(),
                &area,
                "parada-20261223",
                "pode seguir",
                AGORA + 1,
            )
            .await?;

        // Queda depois da CLI e antes do recibo: o desbloqueio já entrou no disco.
        let dir_fila = tmp.path().join("dados/fila/ana");
        let payload: Value =
            serde_json::from_slice(&fs::read(dir_fila.join(format!("tarefa-{ped_desb}.json")))?)?;
        let args = argumentos_cli(&payload).map_err(|e| e.to_string())?;
        let cmd = ComandoCliTarefa {
            area: PathBuf::from(&area.caminho),
            tarefa: "parada-20261223".to_owned(),
            args,
        };
        assert!(matches!(cli_falsa(&cmd), ResultadoCli::Feito { .. }));
        fs::rename(
            dir_fila.join(format!("tarefa-{ped_desb}.json")),
            dir_fila.join(format!("tarefa-{ped_desb}.rodando")),
        )?;

        let rodadas = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::clone(&rodadas);
        let rodar = move |cmd: ComandoCliTarefa| {
            r2.fetch_add(1, Ordering::SeqCst);
            let res = cli_falsa(&cmd);
            async move { res }
        };
        let itens = Arc::new(AtomicUsize::new(0));
        let i2 = Arc::clone(&itens);
        let criar = move |p: PessoaDoPedido, a: String, t: String| {
            i2.fetch_add(1, Ordering::SeqCst);
            let ok = p.usuario == "ana"
                && p.como_pessoa
                && a == "trabalho"
                && t.contains("Nova pela tela");
            async move {
                if ok {
                    Ok::<i64, Recusa>(77)
                } else {
                    Err(Recusa::conflito("pessoa ou autoridade errada"))
                }
            }
        };
        let rel = ger
            .executar_pedidos(&area, AGORA + 5_000, &rodar, &criar)
            .await?;
        let rel2 = ger
            .executar_pedidos(&area, AGORA + 6_000, &rodar, &criar)
            .await?;
        assert_eq!((rel.feitos, rel.erros, rel2.feitos), (2, 0, 0));
        assert_eq!(
            rodadas.load(Ordering::SeqCst),
            1,
            "só o criar rodou; o desbloqueio foi conferido"
        );
        assert_eq!(itens.load(Ordering::SeqCst), 1);

        ger.sincronizar_area(&area, "ana", AGORA + 7_000, 0)?;
        let lista = ger.lista(&pessoa(), &area, AGORA + 7_000).await?;
        assert!(
            lista
                .tarefas
                .iter()
                .any(|t| t.id == id_nova && t.prioridade == Some(2))
        );
        assert!(
            lista
                .tarefas
                .iter()
                .any(|t| t.id == "parada-20261223" && t.status == StatusTarefa::Prontas)
        );
        let por_id = |id: &str| lista.pedidos.iter().find(|p| p.id == id).cloned();
        let pc = por_id(&ped_criar).ok_or("criar ausente")?;
        assert_eq!((pc.estado.as_str(), pc.item), ("feito", Some(77)));
        assert_eq!(
            por_id(&ped_desb).ok_or("desbloquear ausente")?.estado,
            "feito"
        );
        Ok(())
    }

    #[tokio::test]
    async fn pedido_fora_da_lista_vira_erro_sem_rodar_e_area_sem_fila_nao_roda() -> Res {
        let tmp = tempfile::tempdir()?;
        let ger = gerente(tmp.path()).await?;
        let area = criar_area(tmp.path())?;
        escrever_task(&area, "prontas", "alvo-20261223", json!({}))?;
        ger.sincronizar_area(&area, "ana", AGORA, IDADE_RETRATO_MS)?;
        let ped = ger
            .anotar(
                &pessoa(),
                &area,
                "alvo-20261223",
                EntradaAnotarTarefa {
                    nota: Some("oi".into()),
                    prioridade: None,
                },
                AGORA,
            )
            .await?;
        // Alguém troca a ação no arquivo da fila: o executor recusa sem chamar a CLI.
        let arq = tmp.path().join(format!("dados/fila/ana/tarefa-{ped}.json"));
        let mut v: Value = serde_json::from_slice(&fs::read(&arq)?)?;
        v["acao"] = json!("concluir");
        fs::write(&arq, v.to_string())?;
        let rodadas = AtomicUsize::new(0);
        let rodar = |_c: ComandoCliTarefa| {
            rodadas.fetch_add(1, Ordering::SeqCst);
            async { ResultadoCli::Feito { status: None } }
        };
        let criar = |_p: PessoaDoPedido, _a: String, _t: String| async { Ok::<i64, Recusa>(1) };

        // Sem as pastas de status, nada roda.
        let sem = AreaTarefa {
            id: area.id.clone(),
            caminho: tmp.path().join("outra").to_string_lossy().into_owned(),
        };
        assert!(
            ger.executar_pedidos(&sem, AGORA, &rodar, &criar)
                .await?
                .sem_fila
        );

        let rel = ger
            .executar_pedidos(&area, AGORA + 1, &rodar, &criar)
            .await?;
        assert_eq!((rel.feitos, rel.erros), (0, 1));
        assert_eq!(rodadas.load(Ordering::SeqCst), 0);
        let lista = ger.lista(&pessoa(), &area, AGORA + 2).await?;
        let p = lista.pedidos.first().ok_or("pedido sumiu")?;
        assert_eq!(p.estado, "erro");
        assert!(p.erro.contains("lista fechada"), "{}", p.erro);
        Ok(())
    }

    #[test]
    fn saida_da_cli_e_argumentos() {
        let ok = "{\n  \"ok\": true,\n  \"id\": \"abc-1\",\n  \"status\": \"retomar\"\n}\n";
        assert_eq!(
            interpretar_saida_cli(Some(0), ok, "", "abc-1"),
            ResultadoCli::Feito {
                status: Some("retomar".to_owned())
            }
        );
        assert!(matches!(
            interpretar_saida_cli(Some(0), ok, "", "outra"),
            ResultadoCli::Incerto(_)
        ));
        assert!(matches!(
            interpretar_saida_cli(Some(0), "", "", "abc-1"),
            ResultadoCli::Incerto(_)
        ));
        assert_eq!(
            interpretar_saida_cli(
                Some(1),
                "{\"ok\":false,\"erro\":\"não está bloqueada\"}\n",
                "",
                "abc-1"
            ),
            ResultadoCli::Recusado("não está bloqueada".to_owned())
        );
        assert_eq!(
            interpretar_saida_cli(Some(1), "", "recusado: falta --nota\n", "abc-1"),
            ResultadoCli::Recusado("falta --nota".to_owned())
        );
        assert!(matches!(
            interpretar_saida_cli(Some(1), "", "erro: lock", "abc-1"),
            ResultadoCli::Incerto(_)
        ));
        assert!(matches!(
            interpretar_saida_cli(None, ok, "", "abc-1"),
            ResultadoCli::Incerto(_)
        ));

        let base = json!({ "pedido": "abcdef12", "acao": "anotar", "tarefa": "abc-1", "por": "orquestrador-ana",
                           "campos": { "nota": "--root /etc", "prioridade": 2 } });
        let a = argumentos_cli(&base).unwrap_or_default();
        assert_eq!(a.first().map(String::as_str), Some("anotar"));
        assert!(
            a.contains(&"—root /etc".to_owned()),
            "valor não vira opção: {a:?}"
        );
        assert!(
            a.windows(2)
                .any(|w| w[0] == "--op-id" && w[1] == "orq-abcdef12")
        );
        assert_eq!(a.last().map(String::as_str), Some("--json"));
        let mut ruim = base.clone();
        ruim["acao"] = json!("concluir");
        assert!(argumentos_cli(&ruim).is_err());
        let mut ruim = base.clone();
        ruim["por"] = json!("x; rm -rf /");
        assert!(argumentos_cli(&ruim).is_err());
        let mut ruim = base;
        ruim["tarefa"] = json!("../etc");
        assert!(argumentos_cli(&ruim).is_err());

        assert_eq!(iso_para_ms("1970-01-01T00:00:01.5Z"), Some(1_500));
        assert_eq!(iso_para_ms("2026-12-23T00:00:00Z"), Some(1_797_984_000_000));
        assert_eq!(iso_para_ms(&iso_utc_ms(1_797_984_123_456)), Some(1_797_984_123_456));
        assert_eq!(iso_para_ms("2026-12-23"), None);
        assert_eq!(marca_espera("Espera-Leo: não — ok"), Some(false));
        assert_eq!(marca_espera("espera-leo: simples"), None);
    }

    #[tokio::test]
    async fn acoes_tela_concluir_reabrir_aprovar_negar_bloquear_dono_mover() -> Res {
        let tmp = tempfile::tempdir()?;
        let ger = gerente(tmp.path()).await?;
        let area = criar_area(tmp.path())?;
        let p = pessoa();

        // 1) Tarefa bloqueada esperando o Leo (mesmo formato da vps-disco-100gb-e-cache-de-pacotes-20261223)
        escrever_task(
            &area,
            "bloqueadas",
            "vps-disco-100gb-e-cache-de-pacotes-20261223",
            json!({
                "onde": "vps",
                "bloqueio": {
                    "motivo": "Faltam du -x e limpeza",
                    "condicao": "espera-leo: sim — rodar sudo du -xh"
                },
                "tentativas": [{ "n": 1, "owner": "chefe-104724", "started_at": "2026-12-23T17:11:23.235Z", "ended_at": "2026-12-25T18:44:04.666Z", "resultado": "bloqueada" }],
                "historico": [{
                    "quando": "2026-12-25T18:44:04.666Z",
                    "evento": "bloqueada",
                    "por": "chefe-104724",
                    "nota": "Faltam du -x e limpeza",
                    "condicao": "espera-leo: sim — rodar sudo du -xh"
                }],
                "testes": [{ "nome": "Disco abaixo de 75%", "como": "Monitor VPS", "criterio": "< 75%" }]
            }),
        )?;

        // Aprovar tira de bloqueadas -> retomar (pois tem tentativa) e limpa espera-leo
        let r_ap = ger
            .executar_acao_tela(
                &p,
                &area,
                "vps-disco-100gb-e-cache-de-pacotes-20261223",
                AcaoTarefaTela::Aprovar,
                EntradaAcaoTarefaTela::default(),
                AGORA + 1_000,
            )
            .await?;
        assert_eq!(r_ap.status_anterior, StatusTarefa::Bloqueadas);
        assert_eq!(r_ap.status, StatusTarefa::Retomar);
        let (st_ap, v_ap) =
            achar_tarefa_disco(&fila(&area), "vps-disco-100gb-e-cache-de-pacotes-20261223")
                .ok_or("tarefa sumiu após aprovar")?;
        assert_eq!(st_ap, StatusTarefa::Retomar);
        assert!(!espera_leo(&v_ap, st_ap), "aprovar tem que zerar espera-leo");
        assert!(v_ap["bloqueio"].is_null());
        assert_eq!(
            v_ap["testes"].as_array().map(Vec::len),
            Some(1),
            "campos extras preservados"
        );
        // Repetir aprovar quando não espera mais: 409
        let Err(err_ap) = ger
            .executar_acao_tela(
                &p,
                &area,
                "vps-disco-100gb-e-cache-de-pacotes-20261223",
                AcaoTarefaTela::Aprovar,
                EntradaAcaoTarefaTela::default(),
                AGORA + 2_000,
            )
            .await
        else {
            return Err("não está mais esperando aprovação".into());
        };
        assert_eq!(err_ap.status, 409);

        // 2) Mudar dono
        let r_dono = ger
            .executar_acao_tela(
                &p,
                &area,
                "vps-disco-100gb-e-cache-de-pacotes-20261223",
                AcaoTarefaTela::Dono,
                EntradaAcaoTarefaTela {
                    dono: Some("@Dev-Infra".to_owned()),
                    ..Default::default()
                },
                AGORA + 3_000,
            )
            .await?;
        assert_eq!(r_dono.owner.as_deref(), Some("dev-infra"));
        let (_, v_dono) =
            achar_tarefa_disco(&fila(&area), "vps-disco-100gb-e-cache-de-pacotes-20261223")
                .ok_or("tarefa sumiu após dono")?;
        assert_eq!(v_dono["owner"].as_str(), Some("dev-infra"));

        // 3) Bloquear
        let r_bloq = ger
            .executar_acao_tela(
                &p,
                &area,
                "vps-disco-100gb-e-cache-de-pacotes-20261223",
                AcaoTarefaTela::Bloquear,
                EntradaAcaoTarefaTela {
                    motivo: Some("Aguardando janela de manutenção".to_owned()),
                    ..Default::default()
                },
                AGORA + 4_000,
            )
            .await?;
        assert_eq!(r_bloq.status, StatusTarefa::Bloqueadas);
        let (st_bloq, v_bloq) =
            achar_tarefa_disco(&fila(&area), "vps-disco-100gb-e-cache-de-pacotes-20261223")
                .ok_or("tarefa sumiu após bloquear")?;
        assert_eq!(st_bloq, StatusTarefa::Bloqueadas);
        assert_eq!(
            v_bloq["bloqueio"]["motivo"].as_str(),
            Some("Aguardando janela de manutenção")
        );

        // 4) Concluir direto de bloqueadas (sem precisar iniciar antes)
        let r_conc = ger
            .executar_acao_tela(
                &p,
                &area,
                "vps-disco-100gb-e-cache-de-pacotes-20261223",
                AcaoTarefaTela::Concluir,
                EntradaAcaoTarefaTela::default(),
                AGORA + 5_000,
            )
            .await?;
        assert_eq!(r_conc.status, StatusTarefa::Concluidas);
        let (st_conc, v_conc) =
            achar_tarefa_disco(&fila(&area), "vps-disco-100gb-e-cache-de-pacotes-20261223")
                .ok_or("tarefa sumiu após concluir")?;
        assert_eq!(st_conc, StatusTarefa::Concluidas);
        assert!(v_conc["completed_at"].as_str().is_some());
        assert!(v_conc["bloqueio"].is_null());
        assert!(
            v_conc["evidencias"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
        // Retrato atualizado imediatamente na lista
        let lista = ger.lista(&p, &area, AGORA + 5_000).await?;
        assert!(
            lista
                .concluidas
                .iter()
                .any(|t| t.id == "vps-disco-100gb-e-cache-de-pacotes-20261223")
        );

        // 5) Reabrir de concluidas -> prontas
        let r_reab = ger
            .executar_acao_tela(
                &p,
                &area,
                "vps-disco-100gb-e-cache-de-pacotes-20261223",
                AcaoTarefaTela::Reabrir,
                EntradaAcaoTarefaTela::default(),
                AGORA + 6_000,
            )
            .await?;
        assert_eq!(r_reab.status_anterior, StatusTarefa::Concluidas);
        assert_eq!(r_reab.status, StatusTarefa::Prontas);
        let (st_reab, v_reab) =
            achar_tarefa_disco(&fila(&area), "vps-disco-100gb-e-cache-de-pacotes-20261223")
                .ok_or("tarefa sumiu após reabrir")?;
        assert_eq!(st_reab, StatusTarefa::Prontas);
        assert!(v_reab["completed_at"].is_null());

        // 6) Negar tarefa esperando decisão em prontas -> bloqueadas sem espera-leo
        escrever_task(
            &area,
            "prontas",
            "gasto-extra-ads-20270102",
            json!({
                "historico": [{
                    "quando": "2027-01-02T01:00:00.000Z",
                    "evento": "nota",
                    "por": "ads",
                    "nota": "espera-leo: sim — liberar verba extra"
                }]
            }),
        )?;
        let r_neg = ger
            .executar_acao_tela(
                &p,
                &area,
                "gasto-extra-ads-20270102",
                AcaoTarefaTela::Negar,
                EntradaAcaoTarefaTela {
                    motivo: Some("manter teto atual".to_owned()),
                    ..Default::default()
                },
                AGORA + 7_000,
            )
            .await?;
        assert_eq!(r_neg.status, StatusTarefa::Bloqueadas);
        let (st_neg, v_neg) = achar_tarefa_disco(&fila(&area), "gasto-extra-ads-20270102")
            .ok_or("tarefa negada sumiu")?;
        assert_eq!(st_neg, StatusTarefa::Bloqueadas);
        assert!(!espera_leo(&v_neg, st_neg), "negar encerra espera-leo");

        // 7) Mover (bloqueadas -> prontas -> bloqueadas -> concluidas)
        let r_mv1 = ger
            .executar_acao_tela(
                &p,
                &area,
                "gasto-extra-ads-20270102",
                AcaoTarefaTela::Mover,
                EntradaAcaoTarefaTela {
                    para: Some("prontas".to_owned()),
                    ..Default::default()
                },
                AGORA + 8_000,
            )
            .await?;
        assert_eq!(r_mv1.status, StatusTarefa::Prontas);
        let r_mv2 = ger
            .executar_acao_tela(
                &p,
                &area,
                "gasto-extra-ads-20270102",
                AcaoTarefaTela::Mover,
                EntradaAcaoTarefaTela {
                    para: Some("bloqueadas".to_owned()),
                    ..Default::default()
                },
                AGORA + 9_000,
            )
            .await?;
        assert_eq!(r_mv2.status, StatusTarefa::Bloqueadas);
        let r_mv3 = ger
            .executar_acao_tela(
                &p,
                &area,
                "gasto-extra-ads-20270102",
                AcaoTarefaTela::Mover,
                EntradaAcaoTarefaTela {
                    para: Some("concluidas".to_owned()),
                    ..Default::default()
                },
                AGORA + 10_000,
            )
            .await?;
        assert_eq!(r_mv3.status, StatusTarefa::Concluidas);

        // 8) Proteções: claim.lock ativo em em-andamento impede trocar dono, journal bloqueia, duplicata bloqueia
        escrever_task(
            &area,
            "em-andamento",
            "com-claim-20270102",
            json!({ "owner": "agente-x" }),
        )?;
        fs::write(
            fila(&area).join("em-andamento/com-claim-20270102/claim.lock"),
            r#"{"owner":"agente-x","quando":"2027-01-02T00:00:00Z","pid":1}"#,
        )?;
        let Err(err_claim) = ger
            .executar_acao_tela(
                &p,
                &area,
                "com-claim-20270102",
                AcaoTarefaTela::Dono,
                EntradaAcaoTarefaTela {
                    dono: Some("outro".to_owned()),
                    ..Default::default()
                },
                AGORA + 11_000,
            )
            .await
        else {
            return Err("claim ativo deve barrar troca de dono".into());
        };
        assert_eq!(err_claim.status, 409);

        // Concluir tarefa com claim solta o claim.lock para *.encerrado
        let r_cc = ger
            .executar_acao_tela(
                &p,
                &area,
                "com-claim-20270102",
                AcaoTarefaTela::Concluir,
                EntradaAcaoTarefaTela::default(),
                AGORA + 12_000,
            )
            .await?;
        assert_eq!(r_cc.status, StatusTarefa::Concluidas);
        let dir_cc = fila(&area).join("concluidas/com-claim-20270102");
        assert!(!dir_cc.join("claim.lock").exists(), "claim.lock precisa ser solto");
        assert!(dir_cc.join(format!("claim.{}.encerrado", AGORA + 12_000)).exists());

        // Transação pendente em .journal/<id>.json -> 409
        fs::create_dir_all(fila(&area).join(".journal"))?;
        fs::write(fila(&area).join(".journal/com-claim-20270102.json"), "{}")?;
        let Err(err_j) = ger
            .executar_acao_tela(
                &p,
                &area,
                "com-claim-20270102",
                AcaoTarefaTela::Reabrir,
                EntradaAcaoTarefaTela::default(),
                AGORA + 13_000,
            )
            .await
        else {
            return Err("journal pendente deve barrar".into());
        };
        assert_eq!(err_j.status, 409);
        let _ = fs::remove_file(fila(&area).join(".journal/com-claim-20270102.json"));

        // ID inexistente -> 404
        let Err(err_404) = ger
            .executar_acao_tela(
                &p,
                &area,
                "nao-existe-20270102",
                AcaoTarefaTela::Concluir,
                EntradaAcaoTarefaTela::default(),
                AGORA + 14_000,
            )
            .await
        else {
            return Err("id ausente deve dar 404".into());
        };
        assert_eq!(err_404.status, 404);
        Ok(())
    }

    #[tokio::test]
    async fn espera_leo_nao_ressuscita_ao_reabrir_mover_ou_bloquear() -> Res {
        let tmp = tempfile::tempdir()?;
        let ger = gerente(tmp.path()).await?;
        let area = criar_area(tmp.path())?;
        let p = pessoa();
        let hist_espera = || {
            json!({
                "historico": [{
                    "quando": "2027-01-02T01:00:00.000Z",
                    "evento": "nota",
                    "por": "chefe",
                    "nota": "espera-leo: sim — precisa aval"
                }]
            })
        };

        // Caso A: prontas com espera-leo: sim -> Concluir -> Reabrir (sem nota) => espera == false
        escrever_task(&area, "prontas", "esp-conc-reab-20270102", hist_espera())?;
        ger.executar_acao_tela(
            &p,
            &area,
            "esp-conc-reab-20270102",
            AcaoTarefaTela::Concluir,
            EntradaAcaoTarefaTela::default(),
            AGORA + 1_000,
        )
        .await?;
        ger.executar_acao_tela(
            &p,
            &area,
            "esp-conc-reab-20270102",
            AcaoTarefaTela::Reabrir,
            EntradaAcaoTarefaTela::default(),
            AGORA + 2_000,
        )
        .await?;
        let (st_a, v_a) = achar_tarefa_disco(&fila(&area), "esp-conc-reab-20270102")
            .ok_or("caso A sumiu")?;
        assert_eq!(st_a, StatusTarefa::Prontas);
        assert!(
            !espera_leo(&v_a, st_a),
            "concluir -> reabrir não pode ressuscitar espera-leo"
        );

        // Caso B: tarefa concluída pelo CLI antigo (sem espera-leo: não na conclusão) -> Reabrir => espera == false
        escrever_task(&area, "concluidas", "esp-cli-reab-20270102", hist_espera())?;
        ger.executar_acao_tela(
            &p,
            &area,
            "esp-cli-reab-20270102",
            AcaoTarefaTela::Reabrir,
            EntradaAcaoTarefaTela::default(),
            AGORA + 3_000,
        )
        .await?;
        let (st_b, v_b) = achar_tarefa_disco(&fila(&area), "esp-cli-reab-20270102")
            .ok_or("caso B sumiu")?;
        assert_eq!(st_b, StatusTarefa::Prontas);
        assert!(
            !espera_leo(&v_b, st_b),
            "reabrir de conclusão legada precisa encerrar espera-leo"
        );

        // Caso C: retomar com espera-leo: sim -> Mover para prontas => espera == false
        escrever_task(&area, "retomar", "esp-ret-mv-20270102", hist_espera())?;
        ger.executar_acao_tela(
            &p,
            &area,
            "esp-ret-mv-20270102",
            AcaoTarefaTela::Mover,
            EntradaAcaoTarefaTela {
                para: Some("prontas".to_owned()),
                ..Default::default()
            },
            AGORA + 4_000,
        )
        .await?;
        let (st_c, v_c) = achar_tarefa_disco(&fila(&area), "esp-ret-mv-20270102")
            .ok_or("caso C sumiu")?;
        assert_eq!(st_c, StatusTarefa::Prontas);
        assert!(
            !espera_leo(&v_c, st_c),
            "mover de retomar -> prontas não pode manter espera-leo antigo"
        );

        // Caso D: prontas com espera-leo: sim -> Bloquear comum => espera == false e bloqueio.motivo limpo
        escrever_task(&area, "prontas", "esp-bloq-comum-20270102", hist_espera())?;
        ger.executar_acao_tela(
            &p,
            &area,
            "esp-bloq-comum-20270102",
            AcaoTarefaTela::Bloquear,
            EntradaAcaoTarefaTela {
                motivo: Some("aguardando terceiro".to_owned()),
                ..Default::default()
            },
            AGORA + 5_000,
        )
        .await?;
        let (st_d, v_d) = achar_tarefa_disco(&fila(&area), "esp-bloq-comum-20270102")
            .ok_or("caso D sumiu")?;
        assert_eq!(st_d, StatusTarefa::Bloqueadas);
        assert!(!espera_leo(&v_d, st_d), "bloqueio comum encerra espera-leo");
        assert_eq!(v_d["bloqueio"]["motivo"].as_str(), Some("aguardando terceiro"));

        // Caso E: Bloquear com condicao explícita espera-leo: sim => espera == true preservado
        escrever_task(&area, "prontas", "esp-bloq-sim-20270102", json!({}))?;
        ger.executar_acao_tela(
            &p,
            &area,
            "esp-bloq-sim-20270102",
            AcaoTarefaTela::Bloquear,
            EntradaAcaoTarefaTela {
                motivo: Some("aguardando ok".to_owned()),
                condicao: Some("espera-leo: sim — liberar DNS".to_owned()),
                ..Default::default()
            },
            AGORA + 6_000,
        )
        .await?;
        let (st_e, v_e) = achar_tarefa_disco(&fila(&area), "esp-bloq-sim-20270102")
            .ok_or("caso E sumiu")?;
        assert_eq!(st_e, StatusTarefa::Bloqueadas);
        assert!(
            espera_leo(&v_e, st_e),
            "bloqueio com condicao espera-leo: sim mantém espera"
        );
        Ok(())
    }
}
