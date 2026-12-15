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
    bytes_para_hex, cortar_chars, data_br, definir_permissao, dia_compacto_br, garantir_dir_seguro,
    hex_aleatorio, ler_arquivo_limitado, sem_acento_minusculo, usuario_seguro,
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

/// Valida o formato de id de tarefa: `^[a-z0-9-]{3,64}$`.
pub fn id_tarefa_valido(id: &str) -> bool {
    let b = id.as_bytes();
    (3..=64).contains(&b.len())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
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

/// Gerenciador de tarefas operando em `$DADOS/tarefas/` + `nucleo.db` + `eventos.db`.
pub struct GerenciadorTarefas {
    dados: PathBuf,
    pasta_tarefas: PathBuf,
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    onde_aqui: OndeTarefa,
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
        let bytes = ler_arquivo_limitado(arq, "retrato de tarefas", MAX_ARQUIVO_TAREFAS).ok()?;
        let r: RetratoTarefas = serde_json::from_slice(&bytes).ok()?;
        let versao = bytes_para_hex(&Sha256::digest(&bytes))
            .chars()
            .take(12)
            .collect();
        Some((r, versao))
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

        if let Some(aid) = area_id {
            area_id_seguro(aid)?;
            gravar_json_atomico(&self.arq_retrato(aid), &retrato)?;
            let arq_sf = self.arq_sem_fila(usuario)?;
            let _ = fs::remove_file(arq_sf);
        } else if retrato.area.is_none() {
            let arq_sf = self.arq_sem_fila(usuario)?;
            gravar_json_atomico(&arq_sf, &retrato)?;
            if let Ok(entries) = fs::read_dir(&self.pasta_tarefas) {
                for ent in entries.flatten() {
                    let nome = ent.file_name();
                    let Some(s) = nome.to_str() else { continue };
                    if s.starts_with("area-")
                        && s.ends_with(".json")
                        && !s.ends_with("-pedidos.json")
                        && let Some((r, _)) = self.ler_retrato_arquivo(&ent.path())
                        && r.de.as_deref() == Some(usuario)
                    {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
        }
        Ok(())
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
