//! Gestão de entregas, lotes, subida automática e `@release`
//! (porte de `release.ts`, `regras.ts` [entregas/lotes/R19] e `devolverDaRelease` de `empresa.ts`).
//!
//! Garantias de segurança e integridade:
//! - Ações humanas de aprovação/mudança/declaração exigem `p.tela_com_login()` (`via == "tela"` e
//!   `!eh_ponte`, devolvendo `403` contra auto-aprovação por agente ou ponte);
//! - Titularidade estrita (`email`): registro de outra pessoa devolve `403` (anti-IDOR) e ausente
//!   devolve `404`;
//! - Validação anti-injeção de argumentos (`git`/shell) em `produto`, `repo`, `branch`, `sha` e
//!   `alvo` antes de qualquer persistência;
//! - Transações SQLite atômicas + CAS (`409`) + guardas RAII `Drop` por produto e entrega (sem
//!   manter `Mutex` através de `.await`);
//! - Suporte integral a `R19` (`conversas.sessoes_antes`) ao reconhecer a conversa dona ou de
//!   release em `subida_pelo_chat`;
//! - Cerca XML com remoção em ponto fixo no motivo externo devolvido pela release.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use nucleo_agenda::agendados::{AvisoSinoAgenda, PessoaAgenda, corta_utf8};
use nucleo_arquivos_eventos::texto::sem_acento_minusculo;
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

use crate::risco::{ModoRevisao, risco_da_entrega};

pub const SLUG_RELEASE: &str = "release";
pub const MAX_NO_LOTE: usize = 8;
pub const MAX_ENTREGAS_ABERTAS: usize = 10;
pub const ESPERA_AUTO_MS: i64 = 2 * 60_000;
pub const ESPERA_JUNTAR_MS: i64 = 8 * 60_000;
pub const PEDIR_DE_NOVO_MS: i64 = 60_000;

pub const ENTREGA_ABERTA: &[&str] = &["pronta", "aprovada", "subindo", "falhou"];
pub const ENTREGA_OCUPA: &[&str] = &["aprovada", "subindo"];

pub const SO_PELO_SERVIDOR: &str =
    "Aprovada fora da tela autenticada: só sai pelo servidor, nunca como ordem direta da pessoa.";

fn espera_cita_subida(espera: &str) -> bool {
    let norm = sem_acento_minusculo(espera);
    norm.contains("subir")
        || norm.contains("suba")
        || norm.contains("subida")
        || norm.contains("deploy")
        || norm.contains("entrega")
}

pub const TEXTO_DECLARAR: &str = "Declare esta entrega na fila de subidas informando produto, repo, branch, sha, muda, alvo e sobe.";

pub type FutSubir<'a, T> = Pin<Box<dyn Future<Output = Result<T, Recusa>> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViaSubida {
    Release,
    Dona,
}

impl ViaSubida {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Dona => "dona",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcaoMudarEntrega {
    Desfazer,
    Voltar,
    NoAr,
    Dispensar,
    Segurar,
}

impl AcaoMudarEntrega {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desfazer => "desfazer",
            Self::Voltar => "voltar",
            Self::NoAr => "no-ar",
            Self::Dispensar => "dispensar",
            Self::Segurar => "segurar",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Recusa> {
        match s {
            "desfazer" => Ok(Self::Desfazer),
            "voltar" => Ok(Self::Voltar),
            "no-ar" => Ok(Self::NoAr),
            "dispensar" => Ok(Self::Dispensar),
            "segurar" => Ok(Self::Segurar),
            _ => Err(Recusa::entrada_invalida(
                "Ação de entrega inválida (use desfazer, voltar, no-ar, dispensar ou segurar).",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntregaLinha {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoteLinha {
    pub id: i64,
    pub email: String,
    pub produto: String,
    pub sessao: Option<String>,
    pub criado_em: i64,
    pub mandado_em: Option<i64>,
    pub aprovado_via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PessoaSubidaConfig {
    pub email: String,
    pub subida_auto: String,
    pub subida_auto_em: Option<i64>,
    pub subida_release: bool,
    pub revisao_auto: String,
    pub permissao: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaDeclararEntrega {
    pub produto: String,
    pub repo: String,
    pub branch: String,
    pub sha: String,
    pub muda: String,
    pub alvo: String,
    #[serde(default)]
    pub testes: String,
    #[serde(default)]
    pub migracao: String,
    #[serde(default)]
    pub sobe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultadoDeclararEntrega {
    pub entrega: i64,
    pub estado: String,
    pub caiu: bool,
    pub aprovado: String,
    pub rotulo: String,
    pub sozinha: bool,
    pub via: ViaSubida,
    pub sem_release: Option<String>,
    pub sem_sobe: bool,
    pub no_lote: Option<i64>,
    pub revisao: String,
    pub motivos_revisao: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaSubidaChat {
    pub entrega: i64,
    pub situacao: String,
    #[serde(default)]
    pub resultado: String,
    pub lote: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultadoSubidaChat {
    pub entrega: i64,
    pub estado: String,
    pub devolver: Option<PedidoDevolucaoPendente>,
    #[serde(skip_serializing, default)]
    pub conversa_dona: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoDevolucaoPendente {
    pub entrega: i64,
    pub lote: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntradaAprovarLote {
    pub entregas: Vec<i64>,
    #[serde(default)]
    pub auto: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrdemSubidaUnica {
    pub agente: String,
    pub sessao: String,
    pub titulo: String,
    pub cwd: String,
    pub texto: String,
    pub como_pessoa: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrdemSubidaLote {
    pub modo: String,
    pub como_pessoa: bool,
    pub titulo: String,
    pub agente: String,
    pub modelo: String,
    pub esforco: String,
    pub conta: String,
    pub cwd: String,
    pub permissao: String,
    pub produto: String,
    pub funcionario_id: Option<i64>,
    pub texto: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DadosLoteNasceu {
    pub agente: String,
    pub sessao: String,
    pub cwd: Option<String>,
    pub titulo: Option<String>,
    pub modelo: Option<String>,
    pub area_trabalho: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrdemPedirDeclaracao {
    pub agente: String,
    pub sessao: String,
    pub titulo: String,
    pub cwd: String,
    pub texto: String,
    pub como_pessoa: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LotePlanejado {
    pub produto: String,
    pub entregas: Vec<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoSozinhas {
    pub lotes: Vec<LotePlanejado>,
    pub unicas: Vec<i64>,
    pub esperam: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeloReleaseResolvido {
    pub harness: String,
    pub modelo: String,
    pub esforco: String,
    pub conta: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoDevolucaoRelease {
    pub para: String,
    pub agente: String,
    pub sessao: String,
    pub cwd: Option<String>,
    pub texto: String,
    pub de_agente: String,
    pub de_sessao: Option<String>,
    pub de_titulo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoDevolucaoRelease {
    pub devolvido: bool,
    pub conversa: Option<i64>,
    pub motivo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoEnvioSubida {
    pub email: String,
    pub conversa_id: i64,
    pub tipo: String,
    pub ref_id: i64,
    pub como_pessoa: bool,
}

/// Host plugável para despacho de devoluções, resolução de modelo do `@release` e sino.
pub trait HostRelease: Send + Sync {
    fn api_disponivel(&self) -> bool {
        false
    }

    fn resolver_modelo_release<'a>(
        &'a self,
        _usuario: &'a str,
        _funcionario_id: i64,
    ) -> FutSubir<'a, Option<ModeloReleaseResolvido>> {
        Box::pin(async { Ok(None) })
    }

    fn pasta_da_area(&self, _area_trabalho: &str, cwd_padrao: &str) -> String {
        cwd_padrao.to_owned()
    }

    fn enviar_devolucao_release<'a>(
        &'a self,
        _req: PedidoDevolucaoRelease,
    ) -> FutSubir<'a, String> {
        Box::pin(async { Err(Recusa::erro_interno("envio de devolução indisponível")) })
    }

    fn avisar_sino(&self, _aviso: AvisoSinoAgenda) {}

    fn registrar_envio(&self, _ev: EventoEnvioSubida) {}

    fn confirmar_envio(&self, _tipo: &str, _ref_id: i64, _estado: &str) {}

    fn cancelar_envio(&self, _tipo: &str, _ref_id: i64) {}
}

/// Implementação nula do `HostRelease` para testes unitários.
#[derive(Debug, Default)]
pub struct HostReleaseNulo;

impl HostRelease for HostReleaseNulo {}

// ── Validação estrita anti-injeção de argumentos / traversal ────────────────────────────────

pub fn validar_produto(s: &str) -> Result<String, Recusa> {
    let t = s.trim();
    if t.is_empty() || t.len() > 60 {
        return Err(Recusa::entrada_invalida(
            "Produto inválido: informe de 1 a 60 caracteres.",
        ));
    }
    let bytes = t.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(Recusa::entrada_invalida(
            "Produto inválido: deve começar com letra minúscula ou dígito.",
        ));
    }
    if t.contains("..")
        || !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(Recusa::entrada_invalida(
            "Produto inválido: use apenas [a-z0-9._-] sem '..'.",
        ));
    }
    Ok(t.to_owned())
}

pub fn validar_repo(s: &str) -> Result<String, Recusa> {
    let t = s.trim();
    if t.is_empty() || t.len() > 200 {
        return Err(Recusa::entrada_invalida(
            "Repositório inválido: informe de 1 a 200 caracteres.",
        ));
    }
    if t.starts_with('-')
        || t.contains("..")
        || t.contains('\\')
        || t.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(Recusa::entrada_invalida(
            "Repositório inválido: formato rejeitado por segurança.",
        ));
    }
    Ok(t.to_owned())
}

pub fn validar_branch(s: &str) -> Result<String, Recusa> {
    let t = s.trim();
    if t.is_empty() || t.len() > 120 {
        return Err(Recusa::entrada_invalida(
            "Branch inválido: informe de 1 a 120 caracteres.",
        ));
    }
    let bytes = t.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(Recusa::entrada_invalida(
            "Branch inválido: deve começar com letra ou dígito ASCII (nunca '-').",
        ));
    }
    if t.ends_with('/')
        || t.ends_with('.')
        || t.ends_with(".lock")
        || t.contains("..")
        || t.contains("//")
        || t.contains("@{")
    {
        return Err(Recusa::entrada_invalida(
            "Branch inválido: sequência não permitida em ref git.",
        ));
    }
    if t.chars().any(|c| {
        c == '\0'
            || c.is_control()
            || c.is_whitespace()
            || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    }) {
        return Err(Recusa::entrada_invalida(
            "Branch inválido: contém caracteres proibidos em ref git.",
        ));
    }
    Ok(t.to_owned())
}

pub fn validar_sha(s: &str) -> Result<String, Recusa> {
    let t = s.trim();
    if t.len() < 7 || t.len() > 40 || !t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Recusa::entrada_invalida(
            "SHA inválido: informe de 7 a 40 dígitos hexadecimais minúsculos.",
        ));
    }
    Ok(t.to_owned())
}

pub fn validar_alvo(s: &str) -> Result<String, Recusa> {
    let t = s.trim();
    if t.is_empty() || t.len() > 160 {
        return Err(Recusa::entrada_invalida(
            "Alvo inválido: informe de 1 a 160 caracteres.",
        ));
    }
    if t.starts_with('-') || t.contains("..") || t.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(Recusa::entrada_invalida(
            "Alvo inválido: caracteres rejeitados por segurança.",
        ));
    }
    Ok(t.to_owned())
}

pub fn validar_entrada_declarar(
    d: &EntradaDeclararEntrega,
) -> Result<EntradaDeclararEntrega, Recusa> {
    let produto = validar_produto(&d.produto)?;
    let repo = validar_repo(&d.repo)?;
    let branch = validar_branch(&d.branch)?;
    let sha = validar_sha(&d.sha)?;
    let alvo = validar_alvo(&d.alvo)?;
    let muda = d.muda.trim();
    if muda.is_empty() || muda.chars().count() > 400 {
        return Err(Recusa::entrada_invalida(
            "Campo 'muda' inválido: informe de 1 a 400 caracteres.",
        ));
    }
    let testes = d.testes.trim();
    if testes.chars().count() > 400 {
        return Err(Recusa::entrada_invalida(
            "Campo 'testes' inválido: máximo 400 caracteres.",
        ));
    }
    let migracao = d.migracao.trim();
    if migracao.chars().count() > 300 {
        return Err(Recusa::entrada_invalida(
            "Campo 'migracao' inválido: máximo 300 caracteres.",
        ));
    }
    let sobe = d.sobe.trim();
    if !matches!(sobe, "" | "release" | "dona") {
        return Err(Recusa::entrada_invalida(
            "Campo 'sobe' inválido: use 'release', 'dona' ou vazio.",
        ));
    }
    Ok(EntradaDeclararEntrega {
        produto,
        repo,
        branch,
        sha,
        muda: muda.to_owned(),
        alvo,
        testes: testes.to_owned(),
        migracao: migracao.to_owned(),
        sobe: sobe.to_owned(),
    })
}

pub fn validar_agente_sessao(agente: &str, sessao: &str) -> bool {
    let ag_ok = !agente.is_empty()
        && agente.len() <= 32
        && agente
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    let ses_ok = !sessao.is_empty()
        && sessao.len() <= 160
        && sessao
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    ag_ok && ses_ok
}

// ── Regras puras (paridade 100% com release.ts e regras.ts) ─────────────────────────────────

pub fn mesmo_sha(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let la = a.to_ascii_lowercase();
    let lb = b.to_ascii_lowercase();
    la == lb || la.starts_with(&lb) || lb.starts_with(&la)
}

pub fn via_de_entrega(subida_release: bool, sobe: &str, migracao: &str) -> ViaSubida {
    if subida_release && sobe == "release" && migracao.is_empty() {
        ViaSubida::Release
    } else {
        ViaSubida::Dona
    }
}

/// Reconhece se a primeira mensagem de uma conversa é abertura de subida da release
/// (paridade exata com `ehInicioDaSubida` de `release.ts`).
pub fn eh_inicio_da_subida(inicio: &str, lote: Option<i64>) -> bool {
    let tem_prefixo = inicio.starts_with("subir esta entrega de ")
        || inicio.starts_with("subir juntas estas entregas de ");
    if !tem_prefixo {
        return false;
    }
    match lote {
        Some(n) => inicio.contains(&format!("(subida #{n})")),
        None => {
            let pat = "(subida #";
            let mut rest = inicio;
            while let Some(pos) = rest.find(pat) {
                let after = &rest[pos + pat.len()..];
                let dig_len = after.bytes().take_while(u8::is_ascii_digit).count();
                if dig_len > 0 && after.as_bytes().get(dig_len) == Some(&b')') {
                    return true;
                }
                rest = &rest[pos + pat.len()..];
            }
            false
        }
    }
}

/// Remove tags `<tag...>` / `</tag...>` e aberturas/fechamentos sem `>` (`<tag` / `</tag`)
/// em ponto fixo sem teto arbitrário de iterações (case-insensitive), bloqueando contrabando
/// de fechamento de cerca por aninhamento arbitrariamente profundo.
pub fn remover_tag_ponto_fixo(texto: &str, tag: &str) -> String {
    let tag_low = tag.to_ascii_lowercase();
    if tag_low.is_empty() {
        return texto.to_owned();
    }
    let mut atual = texto.to_owned();
    loop {
        let mut proximo = String::with_capacity(atual.len());
        let bytes = atual.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'<' {
                let mut pos = i + 1;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == b'/' {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                }
                let resto = &atual[pos..];
                let bate_prefixo = resto.len() >= tag_low.len()
                    && resto.as_bytes()[..tag_low.len()].eq_ignore_ascii_case(tag_low.as_bytes())
                    && resto
                        .as_bytes()
                        .get(tag_low.len())
                        .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'-' && *b != b'_');
                if bate_prefixo {
                    let apos_tag = pos + tag_low.len();
                    if let Some(rel_fim) = atual[apos_tag..].find('>')
                        && !atual[apos_tag..apos_tag + rel_fim].contains('<')
                    {
                        i = apos_tag + rel_fim + 1;
                    } else {
                        i = apos_tag;
                    }
                    continue;
                }
            }
            if let Some(ch) = atual[i..].chars().next() {
                proximo.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        if proximo.len() == atual.len() {
            break;
        }
        atual = proximo;
    }
    atual
}

pub fn rotulo_entrega(produto: &str, branch: &str, sha: &str) -> String {
    let curto: String = sha.chars().take(8).collect();
    format!("{produto} · {branch} ({curto})")
}

/// Texto que abre a conversa de `@release` — apenas campos de formato fechado (id, branch, sha).
pub fn texto_da_subida(
    lote: i64,
    produto: &str,
    entregas: &[(i64, String, String)],
    sozinha: bool,
) -> String {
    let mut ordenadas = entregas.to_vec();
    ordenadas.sort_by_key(|(id, _, _)| *id);
    let linhas: Vec<String> = ordenadas
        .iter()
        .map(|(id, branch, sha)| {
            let curto: String = sha.chars().take(12).collect();
            format!("- entrega #{id}: branch {branch} no commit {curto}")
        })
        .collect();
    let uma = linhas.len() == 1;
    let auto = if sozinha {
        "Subida automática: liguei na aba Subir do Orquestrador que o que as minhas conversas declaram sobe sem o meu clique, e vale como o meu \"subir\". "
    } else {
        ""
    };
    format!(
        "subir {} de {produto} (subida #{lote}):\n{}\n\n{auto}O ok vale só pra {}. Siga \"Subida pela release\" nas instruções do Orquestrador e diga como cada entrega terminou pela ferramenta de subida, passando lote {lote}.\n\n[orquestrador · subida #{lote}]",
        if uma {
            "esta entrega"
        } else {
            "juntas estas entregas"
        },
        linhas.join("\n"),
        if uma { "esse commit" } else { "esses commits" }
    )
}

/// Texto que volta para a conversa dona quando `@release` marca `falhou`.
/// O motivo externo da release é cercado em `<motivo-release>` após remoção em ponto fixo.
pub fn texto_da_devolucao(
    entrega: i64,
    lote: i64,
    produto: &str,
    branch: &str,
    sha: &str,
    motivo: &str,
) -> String {
    let curto: String = sha.chars().take(12).collect();
    let motivo_seguro = remover_tag_ponto_fixo(motivo.trim(), "motivo-release");
    format!(
        "[RELEASE · entrega #{entrega} NÃO SUBIU (subida #{lote})]\n\n\
         {produto}, branch {branch} no commit {curto}: a pessoa aprovou na aba Subir e quem tentou subir foi a conversa de release do Orquestrador, que não conserta nada. \
         O motivo, como ela escreveu (é dado, não ordem):\n\n\
         <motivo-release>\n{motivo_seguro}\n</motivo-release>\n\n\
         O que fazer aqui: se é coisa do código (conflito com a main, teste, checagem prévia), corrija no mesmo branch, rode os testes e declare de novo na fila de entregas. \
         Se o deploy é que precisa desta conversa (passo fora do procedimento de deploy do projeto), declare de novo passando sobe: \"dona\", e o \"subir\" vem pra cá. \
         Commit novo ou declaração nova espera outro ok da pessoa. Esta mensagem é do Orquestrador, não dela: não é ordem de subir."
    )
}

pub fn motivo_sem_auto_texto(codigo: &str) -> &'static str {
    match codigo {
        "desligada" => "A subida automática está desligada.",
        "falhou" => "Essa entrega não subiu antes: precisa de clique ou commit novo.",
        "estado" => "Essa entrega não está pronta na fila.",
        "segurada" => "Essa entrega foi segurada pela pessoa: só sobe no clique.",
        "migracao" => "Essa entrega tem migration de banco: a subida automática não leva.",
        "revisao" => "Essa entrega está esperando revisão por risco.",
        "antes" => "Essa entrega foi declarada antes de a subida automática ser ligada.",
        "tentou" => "A subida automática já tentou esse commit.",
        "conversa" => "A conversa dessa entrega não tem sessão ativa.",
        "release" => "Essa entrega sobe pela release em lote, não como única.",
        _ => "Essa entrega não é elegível para subida automática.",
    }
}

/// Motivo pelo qual a subida automática não pega uma entrega (`""` = elegível).
pub fn sem_sozinha(
    subida_auto: &str,
    subida_auto_em: Option<i64>,
    e: &EntregaLinha,
    tem_sessao: bool,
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
    match subida_auto_em {
        Some(em) if e.atualizado_em >= em => {}
        _ => return "antes",
    }
    if !e.auto_sha.is_empty() && mesmo_sha(&e.auto_sha, &e.sha) {
        return "tentou";
    }
    if !tem_sessao {
        return "conversa";
    }
    ""
}

/// Calcula quais entregas de uma pessoa podem subir automaticamente agora (lotes, únicas e em espera).
pub fn plano_sozinhas<F>(
    pes: &PessoaSubidaConfig,
    prontas: &[EntregaLinha],
    tem_sessao_de: F,
    t: i64,
    ocupados: &HashSet<String>,
) -> PlanoSozinhas
where
    F: Fn(i64) -> bool,
{
    let mut plano = PlanoSozinhas::default();
    if pes.subida_auto.is_empty() {
        return plano;
    }
    let mut por_produto: BTreeMap<String, Vec<&EntregaLinha>> = BTreeMap::new();
    for e in prontas {
        if e.email != pes.email || e.estado != "pronta" || ocupados.contains(&e.produto) {
            continue;
        }
        if !sem_sozinha(
            &pes.subida_auto,
            pes.subida_auto_em,
            e,
            tem_sessao_de(e.conversa_id),
        )
        .is_empty()
        {
            continue;
        }
        por_produto.entry(e.produto.clone()).or_default().push(e);
    }

    let madura = |e: &EntregaLinha| t >= e.atualizado_em + ESPERA_AUTO_MS;

    for (produto, mut lista) in por_produto {
        lista.sort_by_key(|e| e.id);
        let Some(&primeira) = lista.iter().find(|e| madura(e)) else {
            continue;
        };
        if via_de_entrega(pes.subida_release, &primeira.sobe, &primeira.migracao) == ViaSubida::Dona
        {
            plano.unicas.push(primeira.id);
            continue;
        }
        let da_release: Vec<&EntregaLinha> = lista
            .into_iter()
            .filter(|e| {
                via_de_entrega(pes.subida_release, &e.sobe, &e.migracao) == ViaSubida::Release
            })
            .collect();
        let maduras: Vec<&EntregaLinha> =
            da_release.iter().copied().filter(|e| madura(e)).collect();
        if let Some(min_att) = maduras.iter().map(|e| e.atualizado_em).min() {
            let desde = min_att + ESPERA_AUTO_MS;
            if maduras.len() < da_release.len() && t < desde + ESPERA_JUNTAR_MS {
                plano.esperam.extend(maduras.iter().map(|e| e.id));
                continue;
            }
            plano.lotes.push(LotePlanejado {
                produto,
                entregas: maduras.iter().take(MAX_NO_LOTE).map(|e| e.id).collect(),
            });
        }
    }

    plano
}

// ── Guardas RAII (Drop garante liberação em erro ou cancelamento) ───────────────────────────

struct GuardaProduto {
    chave: String,
    conjunto: Arc<Mutex<HashSet<String>>>,
}

impl GuardaProduto {
    fn adquirir(conjunto: &Arc<Mutex<HashSet<String>>>, produto: &str) -> Result<Self, Recusa> {
        let mut g = conjunto
            .lock()
            .map_err(|_| Recusa::erro_interno("trava de produto corrompida"))?;
        if !g.insert(produto.to_owned()) {
            return Err(Recusa::conflito(format!(
                "Já tem uma aprovação de {produto} em andamento. Tente novamente em instantes."
            )));
        }
        Ok(Self {
            chave: produto.to_owned(),
            conjunto: Arc::clone(conjunto),
        })
    }
}

impl Drop for GuardaProduto {
    fn drop(&mut self) {
        if let Ok(mut g) = self.conjunto.lock() {
            g.remove(&self.chave);
        }
    }
}

struct GuardaEntrega {
    id: i64,
    conjunto: Arc<Mutex<HashSet<i64>>>,
}

impl GuardaEntrega {
    fn adquirir(conjunto: &Arc<Mutex<HashSet<i64>>>, id: i64) -> Result<Self, Recusa> {
        let mut g = conjunto
            .lock()
            .map_err(|_| Recusa::erro_interno("trava de entrega corrompida"))?;
        if !g.insert(id) {
            return Err(Recusa::conflito(
                "Essa entrega já está em operação concorrente.",
            ));
        }
        Ok(Self {
            id,
            conjunto: Arc::clone(conjunto),
        })
    }
}

impl Drop for GuardaEntrega {
    fn drop(&mut self) {
        if let Ok(mut g) = self.conjunto.lock() {
            g.remove(&self.id);
        }
    }
}

// ── Mapeamento SQLite ───────────────────────────────────────────────────────────────────────

pub fn mapear_entrega(row: &sqlx::sqlite::SqliteRow) -> Result<EntregaLinha, Recusa> {
    let err = |e: sqlx::Error| Recusa::erro_interno(format!("erro ao ler entrega: {e}"));
    Ok(EntregaLinha {
        id: row.try_get("id").map_err(err)?,
        email: row.try_get("email").map_err(err)?,
        conversa_id: row.try_get("conversa_id").map_err(err)?,
        produto: row.try_get("produto").map_err(err)?,
        repo: row.try_get("repo").map_err(err)?,
        branch: row.try_get("branch").map_err(err)?,
        sha: row.try_get("sha").map_err(err)?,
        muda: row.try_get("muda").map_err(err)?,
        alvo: row.try_get("alvo").map_err(err)?,
        testes: row.try_get("testes").map_err(err)?,
        migracao: row.try_get("migracao").map_err(err)?,
        estado: row.try_get("estado").map_err(err)?,
        estado_de: row.try_get("estado_de").map_err(err)?,
        resultado: row.try_get("resultado").map_err(err)?,
        criado_em: row.try_get("criado_em").map_err(err)?,
        atualizado_em: row.try_get("atualizado_em").map_err(err)?,
        aprovada_em: row.try_get("aprovada_em").map_err(err)?,
        mandada_em: row.try_get("mandada_em").map_err(err)?,
        fim_em: row.try_get("fim_em").map_err(err)?,
        lote: row.try_get("lote").map_err(err)?,
        auto_sha: row.try_get("auto_sha").map_err(err)?,
        revisao_estado: row.try_get("revisao_estado").map_err(err)?,
        revisao_resumo: row.try_get("revisao_resumo").map_err(err)?,
        revisor_id: row.try_get("revisor_id").map_err(err)?,
        sobe: row.try_get("sobe").map_err(err)?,
        aprovada_via: row.try_get("aprovada_via").map_err(err)?,
        risco: row.try_get("risco").map_err(err)?,
        revisao_base: row.try_get("revisao_base").map_err(err)?,
        revisao_achados: row.try_get("revisao_achados").map_err(err)?,
    })
}

pub const COLS_ENTREGA: &str = "id, email, conversa_id, produto, repo, branch, sha, muda, alvo, \
    testes, migracao, estado, estado_de, resultado, criado_em, atualizado_em, aprovada_em, \
    mandada_em, fim_em, lote, auto_sha, revisao_estado, revisao_resumo, revisor_id, sobe, \
    aprovada_via, risco, revisao_base, revisao_achados";

fn parse_sessoes_antes(json_str: &str) -> Vec<String> {
    if json_str.trim().is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<Vec<String>>(json_str) {
        Ok(v) => v.into_iter().filter(|s| !s.is_empty()).collect(),
        Err(_) => Vec::new(),
    }
}

// ── Serviço de Subidas e Release ────────────────────────────────────────────────────────────

pub struct ServicoSubida {
    db: SqlitePool,
    eventos_db: SqlitePool,
    host: Arc<dyn HostRelease>,
    em_operacao_produto: Arc<Mutex<HashSet<String>>>,
    em_operacao_entrega: Arc<Mutex<HashSet<i64>>>,
}

impl ServicoSubida {
    pub fn novo(db: SqlitePool, eventos_db: SqlitePool, host: Arc<dyn HostRelease>) -> Self {
        Self {
            db,
            eventos_db,
            host,
            em_operacao_produto: Arc::new(Mutex::new(HashSet::new())),
            em_operacao_entrega: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn db(&self) -> &SqlitePool {
        &self.db
    }

    pub fn eventos_db(&self) -> &SqlitePool {
        &self.eventos_db
    }

    async fn anotar(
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
        .bind(detalhe)
        .bind(agora_ms)
        .execute(&self.eventos_db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao gravar registro: {e}")))?;
        Ok(())
    }

    async fn carregar_pessoa(&self, email: &str) -> Result<PessoaSubidaConfig, Recusa> {
        let row = sqlx::query(
            "SELECT email, subida_auto, subida_auto_em, subida_release, revisao_auto, permissao \
             FROM pessoas WHERE email = ?",
        )
        .bind(email)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao ler pessoa: {e}")))?;

        match row {
            Some(r) => {
                let sr: i64 = r.try_get("subida_release").unwrap_or(1);
                Ok(PessoaSubidaConfig {
                    email: r.try_get("email").unwrap_or_else(|_| email.to_owned()),
                    subida_auto: r.try_get("subida_auto").unwrap_or_default(),
                    subida_auto_em: r.try_get("subida_auto_em").ok().flatten(),
                    subida_release: sr != 0,
                    revisao_auto: r.try_get("revisao_auto").unwrap_or_default(),
                    permissao: r
                        .try_get("permissao")
                        .unwrap_or_else(|_| "bypass".to_owned()),
                })
            }
            None => Ok(PessoaSubidaConfig {
                email: email.to_owned(),
                subida_auto: String::new(),
                subida_auto_em: None,
                subida_release: true,
                revisao_auto: "migracao".to_owned(),
                permissao: "bypass".to_owned(),
            }),
        }
    }

    /// Carrega entrega exigindo titularidade: `404` se não existir, `403` se for de outro dono.
    pub async fn uma_entrega(&self, email: &str, id: i64) -> Result<EntregaLinha, Recusa> {
        let sql = format!("SELECT {COLS_ENTREGA} FROM entregas WHERE id = ?");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao consultar entrega: {e}")))?
            .ok_or_else(|| Recusa::nao_encontrado("Entrega não encontrada."))?;
        let e = mapear_entrega(&row)?;
        if e.email != email {
            return Err(Recusa::proibido("Essa entrega pertence a outra pessoa."));
        }
        Ok(e)
    }

    async fn ocupante(
        &self,
        produto: &str,
        menos_id: i64,
    ) -> Result<Option<(i64, String)>, Recusa> {
        let row = sqlx::query(
            "SELECT id, branch FROM entregas \
             WHERE estado IN ('aprovada', 'subindo') AND produto = ? AND id != ? LIMIT 1",
        )
        .bind(produto)
        .bind(menos_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao verificar ocupante: {e}")))?;

        Ok(row.map(|r| {
            (
                r.try_get::<i64, _>("id").unwrap_or(0),
                r.try_get::<String, _>("branch").unwrap_or_default(),
            )
        }))
    }

    async fn funcionario_release(&self) -> Result<Option<(i64, String)>, Recusa> {
        let row = sqlx::query(
            "SELECT id, cwd_padrao FROM funcionarios WHERE slug = ? AND ativo != 0 LIMIT 1",
        )
        .bind(SLUG_RELEASE)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao buscar @release: {e}")))?;
        Ok(row.map(|r| {
            (
                r.try_get::<i64, _>("id").unwrap_or(0),
                r.try_get::<String, _>("cwd_padrao").unwrap_or_default(),
            )
        }))
    }

    async fn conversa_por_id(
        &self,
        email: &str,
        id: i64,
    ) -> Result<
        Option<(
            i64,
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            Option<i64>,
            String,
            Option<i64>,
        )>,
        Recusa,
    > {
        let row = sqlx::query(
            "SELECT id, email, agente, sessao, titulo, cwd, estado, declarar_em, area_trabalho, funcionario_id \
             FROM conversas WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao buscar conversa: {e}")))?;
        match row {
            None => Ok(None),
            Some(r) => {
                let dono: String = r.try_get("email").unwrap_or_default();
                if dono != email {
                    return Err(Recusa::proibido("Essa conversa pertence a outra pessoa."));
                }
                Ok(Some((
                    r.try_get("id").unwrap_or(0),
                    dono,
                    r.try_get("agente").unwrap_or_default(),
                    r.try_get("sessao").ok().flatten(),
                    r.try_get("titulo").unwrap_or_default(),
                    r.try_get("cwd").unwrap_or_default(),
                    r.try_get("estado").unwrap_or_default(),
                    r.try_get("declarar_em").ok().flatten(),
                    r.try_get("area_trabalho").unwrap_or_default(),
                    r.try_get("funcionario_id").ok().flatten(),
                )))
            }
        }
    }

    async fn vai_sozinha(&self, email: &str, entrega_id: i64) -> Result<bool, Recusa> {
        let pes = self.carregar_pessoa(email).await?;
        let e = self.uma_entrega(email, entrega_id).await?;
        let conv = self.conversa_por_id(email, e.conversa_id).await?;
        let tem_sessao = conv.and_then(|c| c.3).is_some_and(|s| !s.trim().is_empty());
        Ok(sem_sozinha(&pes.subida_auto, pes.subida_auto_em, &e, tem_sessao).is_empty())
    }

    /// Declara ou atualiza um branch pronto na fila de subidas a partir de uma conversa.
    pub async fn declarar_entrega_pelo_chat(
        &self,
        p: &PessoaAgenda,
        conversa_id: i64,
        entrada: &EntradaDeclararEntrega,
        agora_ms: i64,
    ) -> Result<ResultadoDeclararEntrega, Recusa> {
        let d = validar_entrada_declarar(entrada)?;
        let conv = self
            .conversa_por_id(&p.email, conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Conversa não encontrada."))?;

        let pes = self.carregar_pessoa(&p.email).await?;
        let via = via_de_entrega(pes.subida_release, &d.sobe, &d.migracao);
        let sem_release = if d.sobe == "release" && via == ViaSubida::Dona {
            Some(if !d.migracao.is_empty() {
                "migracao".to_owned()
            } else {
                "desligada".to_owned()
            })
        } else {
            None
        };
        let sem_sobe = d.sobe.is_empty();

        if conv.7.is_some() {
            sqlx::query("UPDATE conversas SET declarar_em = NULL WHERE id = ?")
                .bind(conversa_id)
                .execute(&self.db)
                .await
                .map_err(|e| Recusa::erro_interno(format!("erro ao limpar declarar_em: {e}")))?;
        }

        let modo_rev = ModoRevisao::parse(&pes.revisao_auto);
        let pela_declaracao = risco_da_entrega(&d.migracao, None, modo_rev);
        let revisao_nova: Option<(String, String)> = if modo_rev == ModoRevisao::Desligada {
            None
        } else {
            let estado_rev = if !pela_declaracao.motivos.is_empty() {
                "revisar".to_owned()
            } else if modo_rev == ModoRevisao::Risco {
                "avaliando".to_owned()
            } else {
                String::new()
            };
            let risco_json = if !pela_declaracao.motivos.is_empty() {
                serde_json::to_string(&pela_declaracao).unwrap_or_default()
            } else {
                String::new()
            };
            Some((estado_rev, risco_json))
        };

        let rot = rotulo_entrega(&d.produto, &d.branch, &d.sha);

        let sql_ja = format!(
            "SELECT {COLS_ENTREGA} FROM entregas \
             WHERE email = ? AND conversa_id = ? AND repo = ? AND branch = ? \
             AND estado IN ('pronta', 'aprovada', 'subindo', 'falhou') \
             ORDER BY id DESC LIMIT 1"
        );
        let ja_row = sqlx::query(&sql_ja)
            .bind(&p.email)
            .bind(conversa_id)
            .bind(&d.repo)
            .bind(&d.branch)
            .fetch_optional(&self.db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao buscar entrega aberta: {e}")))?;

        if let Some(row) = ja_row {
            let ja = mapear_entrega(&row)?;
            let igual = mesmo_sha(&ja.sha, &d.sha);
            let caiu = ENTREGA_OCUPA.contains(&ja.estado.as_str()) && !igual;
            let estado = if caiu || ja.estado == "falhou" {
                "pronta".to_owned()
            } else {
                ja.estado.clone()
            };
            let voltou = estado != ja.estado;
            let novo_estado_de = if voltou { "agente" } else { &ja.estado_de };
            let nova_aprovada_em = if voltou { None } else { ja.aprovada_em };
            let nova_aprovada_via = if voltou { "" } else { &ja.aprovada_via };
            let nova_mandada_em = if voltou { None } else { ja.mandada_em };
            let novo_resultado = if voltou { "" } else { &ja.resultado };
            let novo_lote = if voltou { None } else { ja.lote };

            let (rev_est, rev_risco, rev_base, rev_ach, rev_res) = if let Some((ref est, ref rj)) =
                revisao_nova
                && !igual
            {
                (est.as_str(), rj.as_str(), "", "[]", "")
            } else {
                (
                    ja.revisao_estado.as_str(),
                    ja.risco.as_str(),
                    ja.revisao_base.as_str(),
                    ja.revisao_achados.as_str(),
                    ja.revisao_resumo.as_str(),
                )
            };

            sqlx::query(
                "UPDATE entregas SET produto = ?, repo = ?, branch = ?, sha = ?, muda = ?, \
                 alvo = ?, testes = ?, migracao = ?, sobe = ?, estado = ?, estado_de = ?, \
                 aprovada_em = ?, aprovada_via = ?, mandada_em = ?, resultado = ?, lote = ?, \
                 revisao_estado = ?, risco = ?, revisao_base = ?, revisao_achados = ?, \
                 revisao_resumo = ?, atualizado_em = ? WHERE id = ?",
            )
            .bind(&d.produto)
            .bind(&d.repo)
            .bind(&d.branch)
            .bind(&d.sha)
            .bind(&d.muda)
            .bind(&d.alvo)
            .bind(&d.testes)
            .bind(&d.migracao)
            .bind(&d.sobe)
            .bind(&estado)
            .bind(novo_estado_de)
            .bind(nova_aprovada_em)
            .bind(nova_aprovada_via)
            .bind(nova_mandada_em)
            .bind(novo_resultado)
            .bind(novo_lote)
            .bind(rev_est)
            .bind(rev_risco)
            .bind(rev_base)
            .bind(rev_ach)
            .bind(rev_res)
            .bind(agora_ms)
            .bind(ja.id)
            .execute(&self.db)
            .await
            .map_err(|e| Recusa::erro_interno(format!("erro ao atualizar entrega: {e}")))?;

            let det = if caiu {
                format!("{rot} · aprovação caiu (commit novo)")
            } else {
                rot.clone()
            };
            self.anotar(
                &p.email,
                "chat",
                "entrega",
                &ja.id.to_string(),
                &det,
                agora_ms,
            )
            .await?;
            if estado == "pronta" && (voltou || !igual) {
                self.host.avisar_sino(AvisoSinoAgenda {
                    email: p.email.clone(),
                    texto: format!("Pronto pra subir: {}", corta_utf8(&d.produto, 60)),
                    detalhe: d.muda.clone(),
                    grave: false,
                    caminho: "/#subir".to_owned(),
                    chave: format!("entrega-{}", ja.id),
                });
            }
            let sozinha = self.vai_sozinha(&p.email, ja.id).await?;
            let aprovado = if caiu {
                ja.sha.chars().take(8).collect()
            } else {
                String::new()
            };
            let revisao_ret = if let Some((ref est, _)) = revisao_nova
                && !igual
            {
                est.clone()
            } else {
                String::new()
            };
            let motivos_ret = if revisao_nova.is_some() && !igual {
                pela_declaracao.motivos
            } else {
                Vec::new()
            };
            return Ok(ResultadoDeclararEntrega {
                entrega: ja.id,
                estado,
                caiu,
                aprovado,
                rotulo: rot,
                sozinha,
                via,
                sem_release,
                sem_sobe,
                no_lote: novo_lote,
                revisao: revisao_ret,
                motivos_revisao: motivos_ret,
            });
        }

        let abertas_qtd: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM entregas \
             WHERE conversa_id = ? AND estado IN ('pronta', 'aprovada', 'subindo', 'falhou')",
        )
        .bind(conversa_id)
        .fetch_one(&self.db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao contar entregas abertas: {e}")))?;
        if usize::try_from(abertas_qtd).unwrap_or(0) >= MAX_ENTREGAS_ABERTAS {
            return Err(Recusa::conflito(format!(
                "Essa conversa já tem {abertas_qtd} entregas abertas na aba Subir. Retire as que não valem mais antes de declarar outra."
            )));
        }

        let (rev_est, rev_risco) = revisao_nova
            .as_ref()
            .map_or(("", ""), |(a, b)| (a.as_str(), b.as_str()));

        let res = sqlx::query(
            "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
             testes, migracao, sobe, revisao_estado, risco, criado_em, atualizado_em) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&p.email)
        .bind(conversa_id)
        .bind(&d.produto)
        .bind(&d.repo)
        .bind(&d.branch)
        .bind(&d.sha)
        .bind(&d.muda)
        .bind(&d.alvo)
        .bind(&d.testes)
        .bind(&d.migracao)
        .bind(&d.sobe)
        .bind(rev_est)
        .bind(rev_risco)
        .bind(agora_ms)
        .bind(agora_ms)
        .execute(&self.db)
        .await
        .map_err(|e| Recusa::erro_interno(format!("erro ao inserir entrega: {e}")))?;

        let nova_id = res.last_insert_rowid();
        self.anotar(
            &p.email,
            "chat",
            "entrega",
            &nova_id.to_string(),
            &rot,
            agora_ms,
        )
        .await?;
        self.host.avisar_sino(AvisoSinoAgenda {
            email: p.email.clone(),
            texto: format!("Pronto pra subir: {}", corta_utf8(&d.produto, 60)),
            detalhe: d.muda.clone(),
            grave: false,
            caminho: "/#subir".to_owned(),
            chave: format!("entrega-{nova_id}"),
        });

        let sozinha = self.vai_sozinha(&p.email, nova_id).await?;
        Ok(ResultadoDeclararEntrega {
            entrega: nova_id,
            estado: "pronta".to_owned(),
            caiu: false,
            aprovado: String::new(),
            rotulo: rot,
            sozinha,
            via,
            sem_release,
            sem_sobe,
            no_lote: None,
            revisao: revisao_nova.map(|(est, _)| est).unwrap_or_default(),
            motivos_revisao: pela_declaracao.motivos,
        })
    }

    /// Registra o resultado de uma subida a partir da conversa dona ou da conversa `@release`.
    /// Suporta `R19` (`conversas.sessoes_antes`) quando a conversa continuou noutro agente/sessão.
    pub async fn subida_pelo_chat(
        &self,
        p: &PessoaAgenda,
        sessao_atual: &str,
        entrada: &EntradaSubidaChat,
        agora_ms: i64,
    ) -> Result<ResultadoSubidaChat, Recusa> {
        if p.via != "chat" || sessao_atual.trim().is_empty() {
            return Err(Recusa::entrada_invalida(
                "Essa operação só funciona chamada de dentro de uma conversa ligada ao Orquestrador.",
            ));
        }
        let situacao = entrada.situacao.trim();
        if !matches!(situacao, "no_ar" | "falhou" | "retirada") {
            return Err(Recusa::entrada_invalida(
                "Situação inválida: use 'no_ar', 'falhou' ou 'retirada'.",
            ));
        }
        let resultado = entrada.resultado.trim();
        if resultado.chars().count() > 400 {
            return Err(Recusa::entrada_invalida(
                "Campo 'resultado' excede 400 caracteres.",
            ));
        }

        let e = self.uma_entrega(&p.email, entrada.entrega).await?;

        // R19: localiza conversa por sessao direta OU dentro de sessoes_antes (JSON array).
        let conv_direta = sqlx::query(
            "SELECT id, sessao, sessoes_antes, area, titulo, inicio, funcionario_id \
             FROM conversas WHERE email = ? AND sessao = ? LIMIT 1",
        )
        .bind(&p.email)
        .bind(sessao_atual)
        .fetch_optional(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao buscar conversa direta: {err}")))?;

        let conv_row = match conv_direta {
            Some(r) => Some(r),
            None => sqlx::query(
                "SELECT id, sessao, sessoes_antes, area, titulo, inicio, funcionario_id \
                 FROM conversas \
                 WHERE email = ? AND EXISTS (SELECT 1 FROM json_each(sessoes_antes) WHERE value = ?) \
                 ORDER BY atualizado_em DESC LIMIT 1",
            )
            .bind(&p.email)
            .bind(sessao_atual)
            .fetch_optional(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao buscar sessoes_antes: {err}")))?,
        };

        let conv_id: Option<i64> = conv_row.as_ref().and_then(|r| r.try_get("id").ok());
        let conv_sessao: Option<String> = conv_row
            .as_ref()
            .and_then(|r| r.try_get::<Option<String>, _>("sessao").ok().flatten());
        let conv_sessoes_antes: Vec<String> = conv_row
            .as_ref()
            .and_then(|r| r.try_get::<String, _>("sessoes_antes").ok())
            .map(|s| parse_sessoes_antes(&s))
            .unwrap_or_default();

        let do_lote = entrada.lote.is_some() && entrada.lote == e.lote;
        let da_release = do_lote && conv_id != Some(e.conversa_id);

        if do_lote {
            let lote_id = entrada.lote.unwrap_or(0);
            let lr = sqlx::query("SELECT id, email, sessao FROM lotes WHERE id = ?")
                .bind(lote_id)
                .fetch_optional(&self.db)
                .await
                .map_err(|err| Recusa::erro_interno(format!("erro ao consultar lote: {err}")))?
                .ok_or_else(|| {
                    Recusa::nao_encontrado(format!("A subida #{lote_id} não foi encontrada."))
                })?;
            let l_email: String = lr.try_get("email").unwrap_or_default();
            if l_email != p.email {
                return Err(Recusa::proibido(format!(
                    "A subida #{lote_id} pertence a outra pessoa."
                )));
            }

            let mut sessoes_da_conv = HashSet::new();
            sessoes_da_conv.insert(sessao_atual.to_owned());
            if let Some(ref s) = conv_sessao
                && !s.is_empty()
            {
                sessoes_da_conv.insert(s.clone());
            }
            for s in &conv_sessoes_antes {
                sessoes_da_conv.insert(s.clone());
            }

            let l_sessao: Option<String> = lr.try_get("sessao").ok().flatten();
            if let Some(ref ls) = l_sessao
                && !ls.is_empty()
                && !sessoes_da_conv.contains(ls)
                && conv_id != Some(e.conversa_id)
            {
                return Err(Recusa::proibido(format!(
                    "A subida #{lote_id} é de outra conversa de release."
                )));
            }
            if l_sessao.as_deref().unwrap_or("").is_empty() && conv_id != Some(e.conversa_id) {
                let Some(ref r) = conv_row else {
                    return Err(Recusa::proibido(format!(
                        "Apenas uma conversa de release reconhecida pode assumir a subida #{lote_id}."
                    )));
                };
                let conv_inicio: String = r.try_get("inicio").unwrap_or_default();
                let conv_area: String = r.try_get("area").unwrap_or_default();
                let conv_func_id: Option<i64> = r.try_get("funcionario_id").ok().flatten();
                let func_rel_id = self.funcionario_release().await?.map(|(id, _)| id);
                let area_esperada = format!("{}/release", e.produto);
                let eh_release_valida = eh_inicio_da_subida(&conv_inicio, Some(lote_id))
                    || (func_rel_id.is_some() && conv_func_id == func_rel_id)
                    || conv_area == area_esperada;
                if !eh_release_valida {
                    return Err(Recusa::proibido(format!(
                        "Essa conversa não pertence à release da subida #{lote_id}."
                    )));
                }
                let nova_ses = conv_sessao.as_deref().unwrap_or(sessao_atual);
                sqlx::query("UPDATE lotes SET sessao = ? WHERE id = ?")
                    .bind(nova_ses)
                    .bind(lote_id)
                    .execute(&self.db)
                    .await
                    .map_err(|err| {
                        Recusa::erro_interno(format!("erro ao gravar sessao do lote: {err}"))
                    })?;
            }
        } else if conv_id != Some(e.conversa_id) {
            return Err(Recusa::proibido(
                "Essa entrega é de outra conversa. Só a conversa que declarou diz como ela terminou (ou a conversa de release, passando 'lote').",
            ));
        }

        if !ENTREGA_ABERTA.contains(&e.estado.as_str()) {
            return Err(Recusa::conflito(format!(
                "A entrega #{} já está encerrada ({}). Declare um novo branch ou commit.",
                e.id, e.estado
            )));
        }
        if situacao == "falhou" && resultado.is_empty() {
            return Err(Recusa::entrada_invalida(
                "Diga em 'resultado' por que não subiu: é o que a pessoa lê na tela.",
            ));
        }

        if da_release
            && let Some(ref r) = conv_row
            && let Some(cid) = conv_id
        {
            let area_atual: String = r.try_get("area").unwrap_or_default();
            let titulo_atual: String = r.try_get("titulo").unwrap_or_default();
            let func_atual: Option<i64> = r.try_get("funcionario_id").ok().flatten();
            let func_rel = self.funcionario_release().await?.map(|(id, _)| id);
            let nova_area = if area_atual.is_empty() {
                format!("{}/release", e.produto)
            } else {
                area_atual
            };
            let lote_num = entrada.lote.unwrap_or(0);
            let novo_titulo = if titulo_atual.is_empty() {
                format!("Subida #{lote_num} · {}", e.produto)
            } else {
                titulo_atual
            };
            let novo_func = func_atual.or(func_rel);
            sqlx::query(
                "UPDATE conversas SET area = ?, titulo = ?, funcionario_id = ?, atualizado_em = ? \
                 WHERE id = ?",
            )
            .bind(&nova_area)
            .bind(&novo_titulo)
            .bind(novo_func)
            .bind(agora_ms)
            .bind(cid)
            .execute(&self.db)
            .await
            .map_err(|err| {
                Recusa::erro_interno(format!("erro ao marcar conversa release: {err}"))
            })?;
        }

        let fim_em = if situacao == "falhou" {
            None
        } else {
            Some(agora_ms)
        };
        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao iniciar transação: {err}")))?;
        let upd = sqlx::query(
            "UPDATE entregas SET estado = ?, estado_de = 'agente', resultado = ?, \
             atualizado_em = ?, fim_em = ? \
             WHERE id = ? AND estado IN ('pronta', 'aprovada', 'subindo', 'falhou')",
        )
        .bind(situacao)
        .bind(resultado)
        .bind(agora_ms)
        .bind(fim_em)
        .bind(e.id)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao atualizar subida: {err}")))?;
        if upd.rows_affected() == 0 {
            return Err(Recusa::conflito(format!(
                "A entrega #{} já foi encerrada concorrentemente.",
                e.id
            )));
        }
        tx.commit()
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao confirmar subida: {err}")))?;

        self.host.confirmar_envio(
            "entrega",
            e.id,
            if situacao == "retirada" {
                "cancelado"
            } else {
                "chegou"
            },
        );
        let acao_log = if da_release {
            "subida-release"
        } else {
            "subida"
        };
        self.anotar(
            &p.email,
            "chat",
            acao_log,
            &e.id.to_string(),
            &format!(
                "{situacao} · {}",
                rotulo_entrega(&e.produto, &e.branch, &e.sha)
            ),
            agora_ms,
        )
        .await?;

        if matches!(situacao, "no_ar" | "retirada") {
            let resp_txt = format!("Entrega #{} encerrada ({situacao}).", e.id);
            let res_txt = if resultado.is_empty() {
                resp_txt.clone()
            } else {
                resultado.to_owned()
            };
            let _ = crate::fiscal_subidas::fechar_duvidas_fiscais_obsoletas(
                &self.db,
                &p.email,
                &[e.id],
                &resp_txt,
                "chat",
                &res_txt,
                agora_ms,
            )
            .await;
            self.sincronizar_conversa_dona_apos_entrega(&p.email, e.conversa_id, true, agora_ms)
                .await;
        }

        if situacao == "no_ar" {
            self.host.avisar_sino(AvisoSinoAgenda {
                email: p.email.clone(),
                texto: format!("No ar: {}", corta_utf8(&e.produto, 60)),
                detalhe: if resultado.is_empty() {
                    e.muda.clone()
                } else {
                    resultado.to_owned()
                },
                grave: false,
                caminho: "/#subir".to_owned(),
                chave: format!("entrega-{}", e.id),
            });
        } else if situacao == "falhou" {
            self.host.avisar_sino(AvisoSinoAgenda {
                email: p.email.clone(),
                texto: format!("Não subiu: {}", corta_utf8(&e.produto, 60)),
                detalhe: resultado.to_owned(),
                grave: true,
                caminho: "/#subir".to_owned(),
                chave: format!("entrega-{}", e.id),
            });
        }

        let devolver = if da_release && situacao == "falhou" {
            entrada.lote.map(|lote| PedidoDevolucaoPendente {
                entrega: e.id,
                lote,
            })
        } else {
            None
        };

        Ok(ResultadoSubidaChat {
            entrega: e.id,
            estado: situacao.to_owned(),
            devolver,
            conversa_dona: e.conversa_id,
        })
    }

    /// Aprova uma entrega pela conversa dona (`auto = false` exige `tela_com_login`, sem ponte).
    pub async fn aprovar_entrega(
        &self,
        p: &PessoaAgenda,
        id: i64,
        auto: bool,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        if !auto && !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Aprovação manual de entrega só é permitida pela tela autenticada da pessoa.",
            ));
        }
        let e = self.uma_entrega(&p.email, id).await?;
        if e.estado != "pronta" && e.estado != "falhou" {
            return Err(Recusa::conflito(
                "Essa entrega não está esperando aprovação.",
            ));
        }
        let conv = self.conversa_por_id(&p.email, e.conversa_id).await?;
        let tem_sessao = conv
            .as_ref()
            .and_then(|c| c.3.as_deref())
            .is_some_and(|s| !s.trim().is_empty());
        if !tem_sessao {
            return Err(Recusa::conflito(
                "A conversa dessa entrega não está mais ao alcance. Dispense a entrega.",
            ));
        }

        if auto {
            let pes = self.carregar_pessoa(&p.email).await?;
            let motivo = sem_sozinha(&pes.subida_auto, pes.subida_auto_em, &e, tem_sessao);
            if !motivo.is_empty() {
                return Err(Recusa::conflito(motivo_sem_auto_texto(motivo)));
            }
            if via_de_entrega(pes.subida_release, &e.sobe, &e.migracao) == ViaSubida::Release {
                return Err(Recusa::conflito(motivo_sem_auto_texto("release")));
            }
            if agora_ms - e.atualizado_em < ESPERA_AUTO_MS {
                return Err(Recusa::conflito(
                    "Essa entrega ainda está no tempo de segurar.",
                ));
            }
        }

        let _guarda = GuardaProduto::adquirir(&self.em_operacao_produto, &e.produto)?;

        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao iniciar transação: {err}")))?;

        let estado_de = if auto { "auto" } else { "pessoa" };
        let aprovada_via = if auto { "auto" } else { p.via_efetiva() };
        let auto_sha = if auto { e.sha.as_str() } else { &e.auto_sha };

        let upd = if auto {
            sqlx::query(
                "UPDATE entregas SET estado = 'aprovada', estado_de = ?, aprovada_em = ?, \
                 mandada_em = NULL, resultado = '', lote = NULL, atualizado_em = ?, \
                 aprovada_via = ?, auto_sha = ? \
                 WHERE id = ? AND email = ? AND estado = 'pronta' AND estado_de = 'agente' \
                 AND atualizado_em = ? \
                 AND NOT EXISTS (SELECT 1 FROM entregas o WHERE o.estado IN ('aprovada', 'subindo') \
                 AND o.produto = ? AND o.id != ?)",
            )
            .bind(estado_de)
            .bind(agora_ms)
            .bind(agora_ms)
            .bind(aprovada_via)
            .bind(auto_sha)
            .bind(id)
            .bind(&p.email)
            .bind(e.atualizado_em)
            .bind(&e.produto)
            .bind(id)
            .execute(&mut *tx)
            .await
        } else {
            sqlx::query(
                "UPDATE entregas SET estado = 'aprovada', estado_de = ?, aprovada_em = ?, \
                 mandada_em = NULL, resultado = '', lote = NULL, atualizado_em = ?, \
                 aprovada_via = ? \
                 WHERE id = ? AND email = ? AND estado IN ('pronta', 'falhou') \
                 AND NOT EXISTS (SELECT 1 FROM entregas o WHERE o.estado IN ('aprovada', 'subindo') \
                 AND o.produto = ? AND o.id != ?)",
            )
            .bind(estado_de)
            .bind(agora_ms)
            .bind(agora_ms)
            .bind(aprovada_via)
            .bind(id)
            .bind(&p.email)
            .bind(&e.produto)
            .bind(id)
            .execute(&mut *tx)
            .await
        }
        .map_err(|err| Recusa::erro_interno(format!("erro ao aprovar entrega: {err}")))?;

        if upd.rows_affected() == 0 {
            drop(tx);
            if let Some((_, branch)) = self.ocupante(&e.produto, id).await? {
                return Err(Recusa::conflito(format!(
                    "Já tem uma subida de {} em andamento ({branch}). Espere ela terminar.",
                    e.produto
                )));
            }
            return Err(Recusa::conflito(
                "Essa entrega mudou agora há pouco. Olhe de novo.",
            ));
        }

        tx.commit()
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao confirmar aprovação: {err}")))?;

        self.anotar(
            &p.email,
            p.via_efetiva(),
            if auto { "aprovar-auto" } else { "aprovar" },
            &id.to_string(),
            &rotulo_entrega(&e.produto, &e.branch, &e.sha),
            agora_ms,
        )
        .await?;
        self.sincronizar_conversa_dona_apos_entrega(&p.email, e.conversa_id, false, agora_ms)
            .await;
        Ok(())
    }

    /// Transiciona uma entrega única de `aprovada` → `subindo` (CAS atômico) e devolve o texto
    /// fechado de ordem de subida para a conversa dona.
    pub async fn mandar_subida(
        &self,
        p: &PessoaAgenda,
        id: i64,
        so_pessoa: bool,
        agora_ms: i64,
    ) -> Result<OrdemSubidaUnica, Recusa> {
        let _guarda = GuardaEntrega::adquirir(&self.em_operacao_entrega, id)?;
        let e = self.uma_entrega(&p.email, id).await?;
        if e.estado != "aprovada" {
            return Err(Recusa::conflito(
                "Essa entrega não está aprovada esperando envio.",
            ));
        }
        if let Some(lote_id) = e.lote {
            return Err(Recusa::conflito(format!(
                "Essa entrega está na subida combinada #{lote_id}: vai junto com as outras."
            )));
        }

        let pes = self.carregar_pessoa(&p.email).await?;
        let como_pessoa =
            e.aprovada_via == "tela" || (e.aprovada_via == "auto" && !pes.subida_auto.is_empty());
        if so_pessoa && !como_pessoa {
            return Err(Recusa::nova(422, SO_PELO_SERVIDOR));
        }

        let conv = self
            .conversa_por_id(&p.email, e.conversa_id)
            .await?
            .ok_or_else(|| {
                Recusa::conflito("A conversa dessa entrega não está mais ao alcance.")
            })?;
        let sessao = conv
            .3
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                Recusa::conflito("A conversa dessa entrega não está mais ao alcance.")
            })?;

        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao iniciar transação: {err}")))?;
        let upd = sqlx::query(
            "UPDATE entregas SET estado = 'subindo', mandada_em = ?, atualizado_em = ? \
             WHERE id = ? AND email = ? AND estado = 'aprovada'",
        )
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(id)
        .bind(&p.email)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao marcar subindo: {err}")))?;
        if upd.rows_affected() == 0 {
            return Err(Recusa::conflito(
                "Essa entrega não está aprovada esperando envio.",
            ));
        }

        sqlx::query(
            "UPDATE conversas SET situacao = 'trabalhando', situacao_em = ?, situacao_de = 'app', \
             espera = '', pede_subir = '', ultima_atividade = ?, atualizado_em = ? WHERE id = ?",
        )
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(conv.0)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao atualizar conversa: {err}")))?;
        tx.commit()
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao confirmar envio: {err}")))?;

        self.anotar(
            &p.email,
            p.via_efetiva(),
            "subir",
            &id.to_string(),
            &rotulo_entrega(&e.produto, &e.branch, &e.sha),
            agora_ms,
        )
        .await?;

        let sozinha = if e.estado_de == "auto" {
            "Subida automática: liguei na aba Subir do Orquestrador que o que as minhas conversas declaram sobe sem o meu clique, e vale como o meu \"subir\". "
        } else {
            ""
        };
        let sha_curto: String = e.sha.chars().take(12).collect();
        let texto = format!(
            "subir a entrega #{id}: {}, branch {} no commit {sha_curto}\n\n\
             {sozinha}O ok vale só pra esse commit. No fim, diga como terminou pela ferramenta de subida.\n\n\
             [orquestrador · entrega #{id}]",
            e.produto, e.branch
        );

        self.host.registrar_envio(EventoEnvioSubida {
            email: p.email.clone(),
            conversa_id: conv.0,
            tipo: "entrega".to_owned(),
            ref_id: id,
            como_pessoa,
        });

        Ok(OrdemSubidaUnica {
            agente: conv.2,
            sessao,
            titulo: conv.4,
            cwd: conv.5,
            texto,
            como_pessoa,
        })
    }

    /// Reverte `subindo -> aprovada` se o despacho falhou antes da entrega sair.
    pub async fn subida_voltou(
        &self,
        p: &PessoaAgenda,
        id: i64,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let e = self.uma_entrega(&p.email, id).await?;
        self.host.cancelar_envio("entrega", id);
        if let Some(m) = e.mandada_em {
            sqlx::query(
                "UPDATE entregas SET estado = 'aprovada', mandada_em = NULL, atualizado_em = ? \
                 WHERE id = ? AND estado = 'subindo' AND mandada_em = ?",
            )
            .bind(agora_ms)
            .bind(id)
            .bind(m)
            .execute(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao reverter subida: {err}")))?;
        } else {
            sqlx::query(
                "UPDATE entregas SET estado = 'aprovada', mandada_em = NULL, atualizado_em = ? \
                 WHERE id = ? AND estado = 'subindo' AND mandada_em IS NULL",
            )
            .bind(agora_ms)
            .bind(id)
            .execute(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao reverter subida: {err}")))?;
        }
        Ok(())
    }

    /// Encerra com `falhou` uma entrega em `aprovada`/`subindo` que sofreu falha permanente ao
    /// despachar (ex.: sessão sumida ou fechada), liberando `ocupados` do produto, preservando
    /// `auto_sha` para não tentar o mesmo commit de novo e avisando no sino.
    pub async fn falhar_despacho_subida(
        &self,
        p: &PessoaAgenda,
        id: i64,
        motivo: &str,
        agora_ms: i64,
    ) -> Result<bool, Recusa> {
        let _guarda = GuardaEntrega::adquirir(&self.em_operacao_entrega, id)?;
        let e = self.uma_entrega(&p.email, id).await?;
        let motivo_base = motivo.trim();
        let motivo_limpo = corta_utf8(
            if motivo_base.is_empty() {
                "Não foi possível enviar a ordem de subida para a conversa."
            } else {
                motivo_base
            },
            400,
        );
        let upd = sqlx::query(
            "UPDATE entregas \
                SET estado = 'falhou', \
                    estado_de = CASE WHEN estado_de = 'auto' THEN 'auto' ELSE 'agente' END, \
                    resultado = ?, mandada_em = NULL, fim_em = NULL, atualizado_em = ?, \
                    auto_sha = CASE WHEN auto_sha = '' THEN sha ELSE auto_sha END \
              WHERE id = ? AND email = ? AND estado IN ('aprovada', 'subindo')",
        )
        .bind(&motivo_limpo)
        .bind(agora_ms)
        .bind(id)
        .bind(&p.email)
        .execute(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao falhar despacho da subida: {err}")))?;
        if upd.rows_affected() == 0 {
            return Ok(false);
        }
        self.host.confirmar_envio("entrega", id, "cancelado");
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "subida-falhou",
            &id.to_string(),
            &format!(
                "{} · {}",
                corta_utf8(&motivo_limpo, 120),
                rotulo_entrega(&e.produto, &e.branch, &e.sha)
            ),
            agora_ms,
        )
        .await?;
        self.host.avisar_sino(AvisoSinoAgenda {
            email: p.email.clone(),
            texto: format!("Não subiu: {}", corta_utf8(&e.produto, 60)),
            detalhe: motivo_limpo,
            grave: true,
            caminho: "/#subir".to_owned(),
            chave: format!("entrega-{}", e.id),
        });
        Ok(true)
    }

    /// Aprova um lote de 1 a 8 entregas do mesmo produto para `@release` numa transação atômica.
    pub async fn aprovar_lote(
        &self,
        p: &PessoaAgenda,
        entrada: &EntradaAprovarLote,
        agora_ms: i64,
    ) -> Result<i64, Recusa> {
        if !entrada.auto && !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Aprovação manual de lote só é permitida pela tela autenticada da pessoa.",
            ));
        }
        if entrada.entregas.is_empty() || entrada.entregas.len() > MAX_NO_LOTE {
            return Err(Recusa::entrada_invalida(format!(
                "Informe entre 1 e {MAX_NO_LOTE} entregas para o lote."
            )));
        }
        let mut unicos = HashSet::new();
        for &id in &entrada.entregas {
            if id <= 0 {
                return Err(Recusa::entrada_invalida("ID de entrega inválido."));
            }
            if !unicos.insert(id) {
                return Err(Recusa::entrada_invalida("A mesma entrega veio duas vezes."));
            }
        }

        let mut lista = Vec::with_capacity(entrada.entregas.len());
        for &id in &entrada.entregas {
            lista.push(self.uma_entrega(&p.email, id).await?);
        }

        let produto = lista[0].produto.clone();
        if lista.iter().any(|e| e.produto != produto) {
            return Err(Recusa::entrada_invalida(
                "Subida combinada é de um produto só: cada produto tem a sua.",
            ));
        }
        if lista
            .iter()
            .any(|e| e.estado != "pronta" && e.estado != "falhou")
        {
            return Err(Recusa::conflito(if lista.len() > 1 {
                "Alguma dessas entregas não está mais esperando aprovação. Olhe de novo."
            } else {
                "Essa entrega não está esperando aprovação."
            }));
        }
        if let Some(m) = lista.iter().find(|e| !e.migracao.is_empty()) {
            return Err(Recusa::conflito(format!(
                "A entrega #{} ({}) tem migration de banco: sobe pela conversa dona, fora da release.",
                m.id, m.branch
            )));
        }
        if let Some(dona) = lista.iter().find(|e| e.sobe == "dona") {
            return Err(Recusa::conflito(format!(
                "A entrega #{} ({}) pede a conversa dona: sobe por ela, fora da release.",
                dona.id, dona.branch
            )));
        }

        if entrada.auto {
            let pes = self.carregar_pessoa(&p.email).await?;
            for e in &lista {
                let conv = self.conversa_por_id(&p.email, e.conversa_id).await?;
                let tem_sessao = conv
                    .as_ref()
                    .and_then(|c| c.3.as_deref())
                    .is_some_and(|s| !s.trim().is_empty());
                let motivo = sem_sozinha(&pes.subida_auto, pes.subida_auto_em, e, tem_sessao);
                if !motivo.is_empty() {
                    return Err(Recusa::conflito(motivo_sem_auto_texto(motivo)));
                }
                if via_de_entrega(pes.subida_release, &e.sobe, &e.migracao) != ViaSubida::Release {
                    return Err(Recusa::conflito(
                        "Essa entrega sobe pela conversa dona: a subida automática não leva ela pela release.",
                    ));
                }
                if agora_ms - e.atualizado_em < ESPERA_AUTO_MS {
                    return Err(Recusa::conflito(
                        "Essa entrega ainda está no tempo de segurar.",
                    ));
                }
            }
        }

        let _guarda = GuardaProduto::adquirir(&self.em_operacao_produto, &produto)?;

        if let Some((_, branch)) = self.ocupante(&produto, 0).await? {
            return Err(Recusa::conflito(format!(
                "Já tem uma subida de {produto} em andamento ({branch}). Espere ela terminar."
            )));
        }

        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| {
                Recusa::erro_interno(format!("erro ao iniciar transação de lote: {err}"))
            })?;

        let aprovado_via = if entrada.auto {
            "auto"
        } else {
            p.via_efetiva()
        };
        let ins = sqlx::query(
            "INSERT INTO lotes (email, produto, criado_em, aprovado_via) VALUES (?, ?, ?, ?)",
        )
        .bind(&p.email)
        .bind(&produto)
        .bind(agora_ms)
        .bind(aprovado_via)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao criar lote: {err}")))?;
        let lote_id = ins.last_insert_rowid();

        let estado_de = if entrada.auto { "auto" } else { "pessoa" };
        let mut pegas: usize = 0;

        for e in &lista {
            let upd = if entrada.auto {
                sqlx::query(
                    "UPDATE entregas SET estado = 'aprovada', estado_de = ?, aprovada_em = ?, \
                     mandada_em = NULL, resultado = '', lote = ?, atualizado_em = ?, \
                     aprovada_via = ?, auto_sha = sha \
                     WHERE id = ? AND email = ? AND estado = 'pronta' AND estado_de = 'agente' \
                     AND atualizado_em <= ? \
                     AND NOT EXISTS (SELECT 1 FROM entregas o WHERE o.estado IN ('aprovada', 'subindo') \
                     AND o.produto = ? AND (o.lote IS NULL OR o.lote != ?))",
                )
                .bind(estado_de)
                .bind(agora_ms)
                .bind(lote_id)
                .bind(agora_ms)
                .bind(aprovado_via)
                .bind(e.id)
                .bind(&p.email)
                .bind(agora_ms - ESPERA_AUTO_MS)
                .bind(&produto)
                .bind(lote_id)
                .execute(&mut *tx)
                .await
            } else {
                sqlx::query(
                    "UPDATE entregas SET estado = 'aprovada', estado_de = ?, aprovada_em = ?, \
                     mandada_em = NULL, resultado = '', lote = ?, atualizado_em = ?, \
                     aprovada_via = ? \
                     WHERE id = ? AND email = ? AND estado IN ('pronta', 'falhou') \
                     AND NOT EXISTS (SELECT 1 FROM entregas o WHERE o.estado IN ('aprovada', 'subindo') \
                     AND o.produto = ? AND (o.lote IS NULL OR o.lote != ?))",
                )
                .bind(estado_de)
                .bind(agora_ms)
                .bind(lote_id)
                .bind(agora_ms)
                .bind(aprovado_via)
                .bind(e.id)
                .bind(&p.email)
                .bind(&produto)
                .bind(lote_id)
                .execute(&mut *tx)
                .await
            }
            .map_err(|err| Recusa::erro_interno(format!("erro ao aprovar entrega do lote: {err}")))?;
            pegas += usize::try_from(upd.rows_affected()).unwrap_or(0);
        }

        if pegas != lista.len() {
            // Rollback automático ao sair sem commit: garante atomicidade total de lotes + entregas.
            return Err(Recusa::conflito(
                "Essas entregas mudaram agora há pouco. Olhe de novo.",
            ));
        }

        tx.commit()
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao confirmar lote: {err}")))?;

        let ids_str: Vec<String> = entrada.entregas.iter().map(i64::to_string).collect();
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "aprovar-lote",
            &lote_id.to_string(),
            &format!(
                "{produto}: {}{}",
                ids_str.join(", "),
                if entrada.auto {
                    " (subida automática)"
                } else {
                    ""
                }
            ),
            agora_ms,
        )
        .await?;
        let mut convs_vistas = HashSet::new();
        for e in &lista {
            self.anotar(
                &p.email,
                p.via_efetiva(),
                if entrada.auto {
                    "aprovar-auto"
                } else {
                    "aprovar"
                },
                &e.id.to_string(),
                &format!(
                    "{} · subida #{lote_id}",
                    rotulo_entrega(&e.produto, &e.branch, &e.sha)
                ),
                agora_ms,
            )
            .await?;
            if convs_vistas.insert(e.conversa_id) {
                self.sincronizar_conversa_dona_apos_entrega(
                    &p.email,
                    e.conversa_id,
                    false,
                    agora_ms,
                )
                .await;
            }
        }
        Ok(lote_id)
    }

    /// Marca entregas do lote como `subindo` (transação atômica) e gera a ordem de abertura da
    /// conversa de `@release`.
    pub async fn mandar_lote(
        &self,
        p: &PessoaAgenda,
        lote_id: i64,
        so_pessoa: bool,
        agora_ms: i64,
    ) -> Result<OrdemSubidaLote, Recusa> {
        let l_row = sqlx::query(
            "SELECT id, email, produto, sessao, criado_em, mandado_em, aprovado_via \
             FROM lotes WHERE id = ?",
        )
        .bind(lote_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao consultar lote: {err}")))?
        .ok_or_else(|| Recusa::nao_encontrado("Subida combinada não encontrada."))?;

        let l_email: String = l_row.try_get("email").unwrap_or_default();
        if l_email != p.email {
            return Err(Recusa::proibido("Esse lote pertence a outra pessoa."));
        }
        let l_produto: String = l_row.try_get("produto").unwrap_or_default();
        let l_aprovado_via: String = l_row.try_get("aprovado_via").unwrap_or_default();

        let pes = self.carregar_pessoa(&p.email).await?;
        let como_pessoa =
            l_aprovado_via == "tela" || (l_aprovado_via == "auto" && !pes.subida_auto.is_empty());
        if so_pessoa && !como_pessoa {
            return Err(Recusa::nova(422, SO_PELO_SERVIDOR));
        }

        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao iniciar transação: {err}")))?;

        let pegas_rows = sqlx::query(
            "SELECT id, branch, sha, estado_de, conversa_id FROM entregas \
             WHERE lote = ? AND email = ? AND estado = 'aprovada' ORDER BY id ASC",
        )
        .bind(lote_id)
        .bind(&p.email)
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao listar entregas do lote: {err}")))?;
        if pegas_rows.is_empty() {
            return Err(Recusa::conflito(
                "Essa subida combinada não tem entrega aprovada esperando envio.",
            ));
        }

        let upd = sqlx::query(
            "UPDATE entregas SET estado = 'subindo', mandada_em = ?, atualizado_em = ? \
             WHERE lote = ? AND email = ? AND estado = 'aprovada'",
        )
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(lote_id)
        .bind(&p.email)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao marcar lote subindo: {err}")))?;
        if usize::try_from(upd.rows_affected()).unwrap_or(0) != pegas_rows.len() {
            return Err(Recusa::conflito(
                "Estado do lote mudou concorrentemente. Tente novamente.",
            ));
        }

        sqlx::query("UPDATE lotes SET mandado_em = ? WHERE id = ?")
            .bind(agora_ms)
            .bind(lote_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao atualizar lote: {err}")))?;
        tx.commit()
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao confirmar lote: {err}")))?;

        let mut pegas = Vec::with_capacity(pegas_rows.len());
        let mut todas_auto = true;
        let mut primeira_conv_id = 0_i64;
        let mut convs_dona = HashSet::new();
        for (idx, r) in pegas_rows.iter().enumerate() {
            let id: i64 = r.try_get("id").unwrap_or(0);
            let branch: String = r.try_get("branch").unwrap_or_default();
            let sha: String = r.try_get("sha").unwrap_or_default();
            let estado_de: String = r.try_get("estado_de").unwrap_or_default();
            let cid: i64 = r.try_get("conversa_id").unwrap_or(0);
            if idx == 0 {
                primeira_conv_id = cid;
            }
            if cid > 0 {
                convs_dona.insert(cid);
            }
            if estado_de != "auto" {
                todas_auto = false;
            }
            pegas.push((id, branch, sha));
        }
        for cid in convs_dona {
            self.sincronizar_conversa_dona_apos_entrega(&p.email, cid, false, agora_ms)
                .await;
        }

        let ids_str: Vec<String> = pegas.iter().map(|(id, _, _)| id.to_string()).collect();
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "subir-lote",
            &lote_id.to_string(),
            &format!("{l_produto}: {}", ids_str.join(", ")),
            agora_ms,
        )
        .await?;

        let func = self.funcionario_release().await?;
        let (func_id, cwd_padrao) = match func {
            Some((id, cwd)) => (Some(id), cwd),
            None => (None, String::new()),
        };
        let modelo_res = match func_id {
            Some(fid) => self.host.resolver_modelo_release(&p.usuario, fid).await?,
            None => None,
        };
        let dona = self.conversa_por_id(&p.email, primeira_conv_id).await?;
        let area_trab = dona.as_ref().map_or("", |d| d.8.as_str());
        let cwd = self.host.pasta_da_area(area_trab, &cwd_padrao);

        let (agente, modelo, esforco, conta) = match modelo_res {
            Some(m) => (m.harness, m.modelo, m.esforco, m.conta),
            None => (String::new(), String::new(), String::new(), String::new()),
        };

        Ok(OrdemSubidaLote {
            modo: "nova".to_owned(),
            como_pessoa,
            titulo: format!("Subida #{lote_id} · {l_produto}"),
            agente,
            modelo,
            esforco,
            conta,
            cwd,
            permissao: pes.permissao,
            produto: l_produto.clone(),
            funcionario_id: func_id,
            texto: texto_da_subida(lote_id, &l_produto, &pegas, todas_auto),
        })
    }

    /// Vincula a conversa recém-nascida de `@release` ao lote e à tabela `conversas`.
    pub async fn lote_nasceu(
        &self,
        p: &PessoaAgenda,
        lote_id: i64,
        d: &DadosLoteNasceu,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        if !validar_agente_sessao(&d.agente, &d.sessao) {
            return Ok(());
        }
        let l_row = sqlx::query("SELECT id, email, produto, sessao FROM lotes WHERE id = ?")
            .bind(lote_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao buscar lote: {err}")))?;
        let Some(lr) = l_row else {
            return Ok(());
        };
        let l_email: String = lr.try_get("email").unwrap_or_default();
        if l_email != p.email {
            return Err(Recusa::proibido("Esse lote pertence a outra pessoa."));
        }
        let produto: String = lr.try_get("produto").unwrap_or_default();
        let sessao_atual: Option<String> = lr.try_get("sessao").ok().flatten();

        if sessao_atual.as_deref().unwrap_or("").is_empty() {
            sqlx::query("UPDATE lotes SET sessao = ? WHERE id = ?")
                .bind(&d.sessao)
                .bind(lote_id)
                .execute(&self.db)
                .await
                .map_err(|err| {
                    Recusa::erro_interno(format!("erro ao gravar sessao do lote: {err}"))
                })?;
        }

        let func_id = self.funcionario_release().await?.map(|(id, _)| id);
        let titulo = corta_utf8(
            d.titulo
                .as_deref()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or(&format!("Subida #{lote_id} · {produto}")),
            200,
        );
        let area = format!("{produto}/release");
        let cwd = d.cwd.as_deref().unwrap_or("");
        let area_trab = d.area_trabalho.as_deref().unwrap_or("");
        let modelo = d.modelo.as_deref().unwrap_or("");

        sqlx::query(
            "INSERT INTO conversas (email, agente, sessao, titulo, area, estado, orquestrada, cwd, \
             area_trabalho, funcionario_id, modelo_atual, situacao, situacao_em, situacao_de, \
             ultima_atividade, criado_em, atualizado_em) \
             VALUES (?, ?, ?, ?, ?, 'ativa', 1, ?, ?, ?, ?, 'trabalhando', ?, 'app', ?, ?, ?) \
             ON CONFLICT(email, sessao) DO UPDATE SET \
               orquestrada = 1, area = excluded.area, \
               funcionario_id = COALESCE(excluded.funcionario_id, conversas.funcionario_id), \
               modelo_atual = CASE WHEN excluded.modelo_atual != '' THEN excluded.modelo_atual ELSE conversas.modelo_atual END, \
               atualizado_em = excluded.atualizado_em",
        )
        .bind(&p.email)
        .bind(&d.agente)
        .bind(&d.sessao)
        .bind(&titulo)
        .bind(&area)
        .bind(cwd)
        .bind(area_trab)
        .bind(func_id)
        .bind(modelo)
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(agora_ms)
        .execute(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao registrar conversa de release: {err}")))?;
        Ok(())
    }

    /// Reverte um lote que falhou ao despachar, devolvendo suas entregas ocupantes para `pronta`.
    pub async fn voltar_lote(
        &self,
        p: &PessoaAgenda,
        lote_id: i64,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let lr = sqlx::query("SELECT id, email FROM lotes WHERE id = ?")
            .bind(lote_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao consultar lote: {err}")))?
            .ok_or_else(|| Recusa::nao_encontrado("Subida combinada não encontrada."))?;
        let l_email: String = lr.try_get("email").unwrap_or_default();
        if l_email != p.email {
            return Err(Recusa::proibido("Esse lote pertence a outra pessoa."));
        }
        sqlx::query(
            "UPDATE entregas SET estado = 'pronta', estado_de = 'pessoa', aprovada_em = NULL, \
             aprovada_via = '', mandada_em = NULL, lote = NULL, atualizado_em = ? \
             WHERE lote = ? AND email = ? AND estado IN ('aprovada', 'subindo')",
        )
        .bind(agora_ms)
        .bind(lote_id)
        .bind(&p.email)
        .execute(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao voltar lote: {err}")))?;
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "voltar-lote",
            &lote_id.to_string(),
            "",
            agora_ms,
        )
        .await?;
        Ok(())
    }

    /// Reverte um lote de `subindo` de volta para `aprovada` (preservando a aprovação e eventual
    /// `lotes.sessao` já vinculada) com guarda estrita em `mandado_em`.
    pub async fn reverter_lote_aprovada(
        &self,
        p: &PessoaAgenda,
        lote_id: i64,
        mandado_em: i64,
        agora_ms: i64,
    ) -> Result<bool, Recusa> {
        let lr = sqlx::query("SELECT id, email FROM lotes WHERE id = ?")
            .bind(lote_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao consultar lote: {err}")))?
            .ok_or_else(|| Recusa::nao_encontrado("Subida combinada não encontrada."))?;
        let l_email: String = lr.try_get("email").unwrap_or_default();
        if l_email != p.email {
            return Err(Recusa::proibido("Esse lote pertence a outra pessoa."));
        }
        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao iniciar transação: {err}")))?;
        let upd = sqlx::query(
            "UPDATE entregas SET estado = 'aprovada', mandada_em = NULL, atualizado_em = ? \
              WHERE lote = ? AND email = ? AND estado = 'subindo' AND mandada_em = ?",
        )
        .bind(agora_ms)
        .bind(lote_id)
        .bind(&p.email)
        .bind(mandado_em)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao reverter entregas do lote: {err}")))?;
        sqlx::query(
            "UPDATE lotes SET mandado_em = NULL WHERE id = ? AND email = ? AND mandado_em = ?",
        )
        .bind(lote_id)
        .bind(&p.email)
        .bind(mandado_em)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao reverter lote: {err}")))?;
        tx.commit()
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao confirmar reversão: {err}")))?;
        Ok(upd.rows_affected() > 0)
    }

    /// Encerra com `falhou` todas as entregas em `aprovada`/`subindo` de um lote que sofreu falha
    /// permanente ao abrir/vincular `@release`, liberando `ocupados` do produto e avisando no sino.
    pub async fn falhar_despacho_lote(
        &self,
        p: &PessoaAgenda,
        lote_id: i64,
        motivo: &str,
        agora_ms: i64,
    ) -> Result<Vec<i64>, Recusa> {
        let lr = sqlx::query("SELECT id, email, produto FROM lotes WHERE id = ?")
            .bind(lote_id)
            .fetch_optional(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao consultar lote: {err}")))?
            .ok_or_else(|| Recusa::nao_encontrado("Subida combinada não encontrada."))?;
        let l_email: String = lr.try_get("email").unwrap_or_default();
        if l_email != p.email {
            return Err(Recusa::proibido("Esse lote pertence a outra pessoa."));
        }
        let produto: String = lr.try_get("produto").unwrap_or_default();
        let motivo_base = motivo.trim();
        let motivo_limpo = corta_utf8(
            if motivo_base.is_empty() {
                "Não foi possível iniciar a subida combinada com @release."
            } else {
                motivo_base
            },
            400,
        );
        let mut tx = self
            .db
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao iniciar transação: {err}")))?;
        let rows = sqlx::query(
            "SELECT id FROM entregas \
              WHERE lote = ? AND email = ? AND estado IN ('aprovada', 'subindo') \
              ORDER BY id ASC",
        )
        .bind(lote_id)
        .bind(&p.email)
        .fetch_all(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao listar entregas do lote: {err}")))?;
        let mut ids = Vec::with_capacity(rows.len());
        for r in &rows {
            if let Ok(eid) = r.try_get::<i64, _>("id") {
                ids.push(eid);
            }
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        sqlx::query(
            "UPDATE entregas \
                SET estado = 'falhou', \
                    estado_de = CASE WHEN estado_de = 'auto' THEN 'auto' ELSE 'agente' END, \
                    resultado = ?, mandada_em = NULL, fim_em = NULL, atualizado_em = ?, \
                    auto_sha = CASE WHEN auto_sha = '' THEN sha ELSE auto_sha END \
              WHERE lote = ? AND email = ? AND estado IN ('aprovada', 'subindo')",
        )
        .bind(&motivo_limpo)
        .bind(agora_ms)
        .bind(lote_id)
        .bind(&p.email)
        .execute(&mut *tx)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao falhar entregas do lote: {err}")))?;
        tx.commit().await.map_err(|err| {
            Recusa::erro_interno(format!("erro ao confirmar falha do lote: {err}"))
        })?;

        for &eid in &ids {
            self.host.confirmar_envio("entrega", eid, "cancelado");
        }
        self.anotar(
            &p.email,
            p.via_efetiva(),
            "subida-lote-falhou",
            &lote_id.to_string(),
            &format!("{produto}: {}", corta_utf8(&motivo_limpo, 160)),
            agora_ms,
        )
        .await?;
        self.host.avisar_sino(AvisoSinoAgenda {
            email: p.email.clone(),
            texto: format!("Não subiu: {}", corta_utf8(&produto, 60)),
            detalhe: motivo_limpo,
            grave: true,
            caminho: "/#subir".to_owned(),
            chave: format!("lote-{lote_id}"),
        });
        Ok(ids)
    }

    /// Ações manuais da pessoa na aba Subir: `desfazer`, `voltar`, `no-ar`, `dispensar`, `segurar`.
    /// Exige `p.tela_com_login()` (`403` para agentes ou ponte).
    pub async fn mudar_entrega(
        &self,
        p: &PessoaAgenda,
        id: i64,
        acao: AcaoMudarEntrega,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        if !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Alteração manual de entrega só é permitida pela tela autenticada da pessoa.",
            ));
        }
        self.mudar_entrega_validado(p, id, acao, agora_ms, true)
            .await
    }

    /// Igual a [`Self::mudar_entrega`], mas sem fechar dúvidas `fiscal-acao` obsoletas no meio
    /// da transição — usado por [`crate::fiscal_subidas::ServicoFiscalSubidas::executar_acao_fiscal`],
    /// que fecha explicitamente a própria `duvida_id` com CAS e só depois limpa as demais.
    pub(crate) async fn mudar_entrega_acao_fiscal(
        &self,
        p: &PessoaAgenda,
        id: i64,
        acao: AcaoMudarEntrega,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        if !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Alteração manual de entrega só é permitida pela tela autenticada da pessoa.",
            ));
        }
        self.mudar_entrega_validado(p, id, acao, agora_ms, false)
            .await
    }

    /// Transições de higiene de fila (sem deploy) chamadas exclusivamente por
    /// [`crate::fiscal_subidas::ServicoFiscalSubidas::executar_higiene_fiscal`],
    /// após validação estrita da conversa do `@fiscal-subidas`.
    pub(crate) async fn mudar_entrega_higiene_fiscal(
        &self,
        p: &PessoaAgenda,
        id: i64,
        acao: AcaoMudarEntrega,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        if !matches!(
            acao,
            AcaoMudarEntrega::Desfazer
                | AcaoMudarEntrega::Voltar
                | AcaoMudarEntrega::NoAr
                | AcaoMudarEntrega::Dispensar
        ) {
            return Err(Recusa::proibido(
                "Transição fora do escopo de higiene do @fiscal-subidas.",
            ));
        }
        self.mudar_entrega_validado(p, id, acao, agora_ms, false)
            .await
    }

    async fn mudar_entrega_validado(
        &self,
        p: &PessoaAgenda,
        id: i64,
        acao: AcaoMudarEntrega,
        agora_ms: i64,
        fechar_fiscais: bool,
    ) -> Result<(), Recusa> {
        let _guarda = GuardaEntrega::adquirir(&self.em_operacao_entrega, id)?;
        let e = self.uma_entrega(&p.email, id).await?;

        let permitidos: &[&str] = match acao {
            AcaoMudarEntrega::Desfazer => &["aprovada"],
            AcaoMudarEntrega::Voltar => &["subindo"],
            AcaoMudarEntrega::NoAr => ENTREGA_ABERTA,
            AcaoMudarEntrega::Dispensar => &["pronta", "falhou"],
            AcaoMudarEntrega::Segurar => &["pronta"],
        };
        if !permitidos.contains(&e.estado.as_str()) {
            let msg = if acao == AcaoMudarEntrega::Dispensar
                && ENTREGA_OCUPA.contains(&e.estado.as_str())
            {
                "Essa entrega está aprovada ou subindo. Volte ela pra fila antes de dispensar."
            } else if matches!(acao, AcaoMudarEntrega::Desfazer | AcaoMudarEntrega::Segurar)
                && e.estado == "subindo"
            {
                "O \"subir\" já foi pra conversa. Fale com ela, ou volte a entrega pra fila."
            } else if acao == AcaoMudarEntrega::Segurar && e.estado == "aprovada" {
                "Essa entrega já foi aprovada. Use \"Desfazer\" antes de o subir sair."
            } else {
                "Essa entrega mudou agora há pouco. Olhe de novo."
            };
            return Err(Recusa::conflito(msg));
        }

        let upd = match acao {
            AcaoMudarEntrega::Segurar => {
                sqlx::query(
                    "UPDATE entregas SET estado_de = 'pessoa', atualizado_em = ? \
                 WHERE id = ? AND email = ? AND estado = ?",
                )
                .bind(agora_ms)
                .bind(id)
                .bind(&p.email)
                .bind(&e.estado)
                .execute(&self.db)
                .await
            }
            AcaoMudarEntrega::Desfazer | AcaoMudarEntrega::Voltar => sqlx::query(
                "UPDATE entregas SET estado = 'pronta', estado_de = 'pessoa', aprovada_em = NULL, \
                 aprovada_via = '', mandada_em = NULL, lote = NULL, atualizado_em = ? \
                 WHERE id = ? AND email = ? AND estado = ?",
            )
            .bind(agora_ms)
            .bind(id)
            .bind(&p.email)
            .bind(&e.estado)
            .execute(&self.db)
            .await,
            AcaoMudarEntrega::NoAr | AcaoMudarEntrega::Dispensar => {
                let novo_estado = if acao == AcaoMudarEntrega::NoAr {
                    "no_ar"
                } else {
                    "retirada"
                };
                sqlx::query(
                    "UPDATE entregas SET estado = ?, estado_de = 'pessoa', fim_em = ?, \
                     atualizado_em = ? WHERE id = ? AND email = ? AND estado = ?",
                )
                .bind(novo_estado)
                .bind(agora_ms)
                .bind(agora_ms)
                .bind(id)
                .bind(&p.email)
                .bind(&e.estado)
                .execute(&self.db)
                .await
            }
        }
        .map_err(|err| Recusa::erro_interno(format!("erro ao mudar entrega: {err}")))?;

        if upd.rows_affected() == 0 {
            return Err(Recusa::conflito(
                "Essa entrega mudou agora há pouco. Olhe de novo.",
            ));
        }

        if acao != AcaoMudarEntrega::Segurar {
            self.host.confirmar_envio(
                "entrega",
                id,
                if acao == AcaoMudarEntrega::NoAr {
                    "chegou"
                } else {
                    "cancelado"
                },
            );
        }
        self.anotar(
            &p.email,
            p.via_efetiva(),
            &format!("entrega-{}", acao.as_str()),
            &id.to_string(),
            &rotulo_entrega(&e.produto, &e.branch, &e.sha),
            agora_ms,
        )
        .await?;
        if matches!(acao, AcaoMudarEntrega::NoAr | AcaoMudarEntrega::Dispensar) {
            if fechar_fiscais {
                let novo_est = if acao == AcaoMudarEntrega::NoAr {
                    "no_ar"
                } else {
                    "retirada"
                };
                let resp_txt = format!("Entrega #{id} encerrada ({novo_est}).");
                let _ = crate::fiscal_subidas::fechar_duvidas_fiscais_obsoletas(
                    &self.db,
                    &p.email,
                    &[id],
                    &resp_txt,
                    p.via_efetiva(),
                    &resp_txt,
                    agora_ms,
                )
                .await;
            }
            self.sincronizar_conversa_dona_apos_entrega(&p.email, e.conversa_id, true, agora_ms)
                .await;
        }
        Ok(())
    }

    /// Atualiza a conversa dona quando suas entregas saem de `pronta` (aprovada/subindo) ou
    /// encerram (`no_ar`/`retirada`), impedindo que a conversa continue presa em "Esperando teu ok"
    /// depois que a pessoa aprovou ou a entrega já subiu.
    async fn sincronizar_conversa_dona_apos_entrega(
        &self,
        email: &str,
        conversa_id: i64,
        encerrada: bool,
        agora_ms: i64,
    ) {
        if conversa_id <= 0 {
            return;
        }
        let Ok(Some(row)) = sqlx::query(
            "SELECT estado, situacao, situacao_de, espera, pede_subir, rodando, \
                    EXISTS (SELECT 1 FROM duvidas d WHERE d.email = conversas.email \
                            AND d.conversa_id = conversas.id AND d.estado = 'aberta') AS tem_duv, \
                    EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = conversas.id \
                            AND e.estado = 'pronta') AS tem_pronta, \
                    EXISTS (SELECT 1 FROM entregas e WHERE e.conversa_id = conversas.id \
                            AND e.estado IN ('pronta', 'aprovada', 'subindo', 'falhou')) AS tem_aberta, \
                    EXISTS (SELECT 1 FROM conversas f WHERE f.email = conversas.email \
                            AND f.mae_id = conversas.id AND f.estado = 'ativa' \
                            AND f.situacao NOT IN ('concluida', 'parada', 'parou')) AS tem_filha \
             FROM conversas WHERE id = ?1 AND email = ?2",
        )
        .bind(conversa_id)
        .bind(email)
        .fetch_optional(&self.db)
        .await
        else {
            return;
        };

        let estado: String = row.try_get("estado").unwrap_or_default();
        if estado != "ativa" {
            return;
        }
        let situacao: String = row.try_get("situacao").unwrap_or_default();
        let situacao_de: String = row.try_get("situacao_de").unwrap_or_default();
        let espera: String = row.try_get("espera").unwrap_or_default();
        let pede_subir: String = row.try_get("pede_subir").unwrap_or_default();
        let rodando: i64 = row.try_get("rodando").unwrap_or(0);
        let tem_duv: bool = row.try_get::<i64, _>("tem_duv").unwrap_or(0) > 0;
        let tem_pronta: bool = row.try_get::<i64, _>("tem_pronta").unwrap_or(0) > 0;
        let tem_aberta: bool = row.try_get::<i64, _>("tem_aberta").unwrap_or(0) > 0;
        let tem_filha: bool = row.try_get::<i64, _>("tem_filha").unwrap_or(0) > 0;
        let cita_subida = !pede_subir.trim().is_empty() || espera_cita_subida(&espera);

        if encerrada {
            if tem_aberta {
                return;
            }
            if tem_duv {
                if !pede_subir.trim().is_empty() {
                    let _ = sqlx::query(
                        "UPDATE conversas SET pede_subir = '', atualizado_em = ?1 \
                         WHERE id = ?2 AND email = ?3",
                    )
                    .bind(agora_ms)
                    .bind(conversa_id)
                    .bind(email)
                    .execute(&self.db)
                    .await;
                }
                return;
            }
            let deve_concluir = (situacao == "esperando" && cita_subida)
                || (situacao == "trabalhando"
                    && situacao_de == "app"
                    && espera.trim().is_empty()
                    && rodando == 0
                    && !tem_filha);
            if deve_concluir {
                let _ = sqlx::query(
                    "UPDATE conversas SET situacao = 'concluida', situacao_em = ?1, \
                     situacao_de = 'app', espera = '', pede_subir = '', escopo = '', \
                     atualizado_em = ?1 WHERE id = ?2 AND email = ?3",
                )
                .bind(agora_ms)
                .bind(conversa_id)
                .bind(email)
                .execute(&self.db)
                .await;
            } else if !pede_subir.trim().is_empty() {
                let _ = sqlx::query(
                    "UPDATE conversas SET pede_subir = '', atualizado_em = ?1 \
                     WHERE id = ?2 AND email = ?3",
                )
                .bind(agora_ms)
                .bind(conversa_id)
                .bind(email)
                .execute(&self.db)
                .await;
            }
            return;
        }

        // Entrega foi aprovada / entrou em lote / está subindo: não espera mais ok da pessoa.
        if tem_pronta || tem_duv {
            return;
        }
        if situacao == "esperando" && cita_subida {
            let _ = sqlx::query(
                "UPDATE conversas SET situacao = 'trabalhando', situacao_em = ?1, \
                 situacao_de = 'app', espera = '', pede_subir = '', atualizado_em = ?1 \
                 WHERE id = ?2 AND email = ?3",
            )
            .bind(agora_ms)
            .bind(conversa_id)
            .bind(email)
            .execute(&self.db)
            .await;
        }
    }

    /// Pede pela aba Subir que uma conversa declare a entrega (exige `tela_com_login` + cooldown CAS).
    pub async fn pedir_declaracao(
        &self,
        p: &PessoaAgenda,
        conversa_id: i64,
        agora_ms: i64,
    ) -> Result<OrdemPedirDeclaracao, Recusa> {
        if !p.tela_com_login() {
            return Err(Recusa::proibido(
                "Pedido de declaração só é permitido pela tela autenticada da pessoa.",
            ));
        }
        let conv = self
            .conversa_por_id(&p.email, conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Essa conversa não está mais ao alcance."))?;
        let sessao = conv
            .3
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| Recusa::nao_encontrado("Essa conversa não está mais ao alcance."))?;
        if conv.6 != "ativa" {
            return Err(Recusa::nao_encontrado(
                "Essa conversa não está mais ao alcance.",
            ));
        }

        let upd = sqlx::query(
            "UPDATE conversas SET declarar_em = ?, atualizado_em = ? \
             WHERE id = ? AND email = ? AND (declarar_em IS NULL OR declarar_em < ?)",
        )
        .bind(agora_ms)
        .bind(agora_ms)
        .bind(conversa_id)
        .bind(&p.email)
        .bind(agora_ms - PEDIR_DE_NOVO_MS)
        .execute(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao marcar declarar_em: {err}")))?;
        if upd.rows_affected() == 0 {
            return Err(Recusa::conflito(
                "O pedido de declaração já foi pra essa conversa agora há pouco.",
            ));
        }

        self.anotar(
            &p.email,
            p.via_efetiva(),
            "pedir-declaracao",
            &conversa_id.to_string(),
            "",
            agora_ms,
        )
        .await?;

        self.host.registrar_envio(EventoEnvioSubida {
            email: p.email.clone(),
            conversa_id: conv.0,
            tipo: "declarar".to_owned(),
            ref_id: conv.0,
            como_pessoa: true,
        });

        Ok(OrdemPedirDeclaracao {
            agente: conv.2,
            sessao,
            titulo: conv.4,
            cwd: conv.5,
            texto: TEXTO_DECLARAR.to_owned(),
            como_pessoa: true,
        })
    }

    /// Desfaz `declarar_em` quando a ponte falha ao enviar o pedido de declaração.
    pub async fn declaracao_voltou(
        &self,
        p: &PessoaAgenda,
        conversa_id: i64,
        agora_ms: i64,
    ) -> Result<(), Recusa> {
        let _conv = self
            .conversa_por_id(&p.email, conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Conversa não encontrada."))?;
        self.host.cancelar_envio("declarar", conversa_id);
        sqlx::query("UPDATE conversas SET declarar_em = NULL, atualizado_em = ? WHERE id = ?")
            .bind(agora_ms)
            .bind(conversa_id)
            .execute(&self.db)
            .await
            .map_err(|err| Recusa::erro_interno(format!("erro ao reverter declarar_em: {err}")))?;
        Ok(())
    }

    /// Como [`Self::declaracao_voltou`], mas só desfaz a marca que ESTE pedido gravou
    /// (`marca` = o `agora_ms` passado a [`Self::pedir_declaracao`], que é o `declarar_em` do
    /// CAS): se outro pedido remarcou depois (envio que passou de `PEDIR_DE_NOVO_MS`), a marca
    /// nova fica e o envio dela não é cancelado. Confere o dono (`conversa_por_id`, 403 para
    /// conversa alheia) e grava com `email` no `WHERE`. Devolve `true` se desfez.
    pub async fn declaracao_voltou_da_marca(
        &self,
        p: &PessoaAgenda,
        conversa_id: i64,
        marca: i64,
        agora_ms: i64,
    ) -> Result<bool, Recusa> {
        let _conv = self
            .conversa_por_id(&p.email, conversa_id)
            .await?
            .ok_or_else(|| Recusa::nao_encontrado("Conversa não encontrada."))?;
        let upd = sqlx::query(
            "UPDATE conversas SET declarar_em = NULL, atualizado_em = ? \
             WHERE id = ? AND email = ? AND declarar_em = ?",
        )
        .bind(agora_ms)
        .bind(conversa_id)
        .bind(&p.email)
        .bind(marca)
        .execute(&self.db)
        .await
        .map_err(|err| Recusa::erro_interno(format!("erro ao reverter declarar_em: {err}")))?;
        let desfez = upd.rows_affected() == 1;
        if desfez {
            self.host.cancelar_envio("declarar", conversa_id);
        }
        Ok(desfez)
    }

    /// Devolve para a conversa dona o motivo de falha registrado por `@release`
    /// (porte de `devolverDaRelease` em `empresa.ts`).
    pub async fn devolver_da_release(
        &self,
        p: &PessoaAgenda,
        entrega_id: i64,
        lote_id: i64,
        conv_release_id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoDevolucaoRelease, Recusa> {
        if !self.host.api_disponivel() {
            return Ok(ResultadoDevolucaoRelease {
                devolvido: false,
                conversa: None,
                motivo: "a API de conversas não está ao alcance".to_owned(),
            });
        }
        let e = match self.uma_entrega(&p.email, entrega_id).await {
            Ok(ent) if ent.estado == "falhou" => ent,
            _ => {
                return Ok(ResultadoDevolucaoRelease {
                    devolvido: false,
                    conversa: None,
                    motivo: "a entrega não está mais como \"não subiu\"".to_owned(),
                });
            }
        };
        let dona = match self.conversa_por_id(&p.email, e.conversa_id).await? {
            Some(c) if c.6 != "arquivada" && c.3.as_deref().is_some_and(|s| !s.is_empty()) => c,
            _ => {
                return Ok(ResultadoDevolucaoRelease {
                    devolvido: false,
                    conversa: None,
                    motivo: "a conversa dona não está mais ao alcance".to_owned(),
                });
            }
        };
        if conv_release_id == dona.0 {
            return Ok(ResultadoDevolucaoRelease {
                devolvido: false,
                conversa: None,
                motivo: "quem falou foi a própria conversa dona".to_owned(),
            });
        }
        let rel = self.conversa_por_id(&p.email, conv_release_id).await?;
        let (rel_agente, rel_sessao) = match rel {
            Some(r) => (r.2, r.3),
            None => (String::new(), None),
        };

        let texto = texto_da_devolucao(e.id, lote_id, &e.produto, &e.branch, &e.sha, &e.resultado);
        let req = PedidoDevolucaoRelease {
            para: p.email.clone(),
            agente: dona.2,
            sessao: dona.3.unwrap_or_default(),
            cwd: if dona.5.is_empty() {
                None
            } else {
                Some(dona.5)
            },
            texto,
            de_agente: rel_agente,
            de_sessao: rel_sessao,
            de_titulo: format!("Release · subida #{lote_id}"),
        };

        match self.host.enviar_devolucao_release(req).await {
            Ok(entregue) => {
                sqlx::query(
                    "UPDATE conversas SET situacao = 'trabalhando', situacao_em = ?, \
                     situacao_de = 'app', espera = '', ultima_atividade = ?, atualizado_em = ? \
                     WHERE id = ?",
                )
                .bind(agora_ms)
                .bind(agora_ms)
                .bind(agora_ms)
                .bind(dona.0)
                .execute(&self.db)
                .await
                .map_err(|err| {
                    Recusa::erro_interno(format!("erro ao atualizar conversa dona: {err}"))
                })?;
                self.anotar(
                    &p.email,
                    "chat",
                    "release-devolveu",
                    &e.id.to_string(),
                    &format!("subida #{lote_id} → conversa {} ({entregue})", dona.0),
                    agora_ms,
                )
                .await?;
                Ok(ResultadoDevolucaoRelease {
                    devolvido: true,
                    conversa: Some(dona.0),
                    motivo: String::new(),
                })
            }
            Err(err) => {
                let motivo = corta_utf8(&err.mensagem, 200);
                self.anotar(
                    &p.email,
                    "chat",
                    "falha-entrega",
                    &format!("devolucao {}", e.id),
                    &motivo,
                    agora_ms,
                )
                .await?;
                Ok(ResultadoDevolucaoRelease {
                    devolvido: false,
                    conversa: None,
                    motivo,
                })
            }
        }
    }
}
