//! Drive versionado com histórico imutável (`atual/`, `versoes/`, `.tmp`), busca sem acento,
//! diff linha a linha, varredura de alterações externas e exportação ZIP de pastas.
//!
//! Portado de `lib/drive.ts` operando sobre `nucleo.db` + `eventos.db` (split da Onda 0 Lote 2),
//! com escrita/cópia 100% em streaming (`Read::take` + SHA-256 incremental, sem carregar arquivo
//! gigante inteiro em RAM), proteção contra symlinks/traversal e limpeza em falha parcial.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::zip::{EntradaZip, criar_zip};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::pool::PoolConnection;
use sqlx::{Row, Sqlite, SqliteConnection, SqlitePool};
use tokio::sync::Mutex;

use crate::c5::PapelConta;
use crate::eventos::{OrigemEvento, ServicoEventos};
use crate::texto::{
    bytes_para_hex, codificar_rfc5987, contem_combinante_nfd, cortar_chars, definir_permissao,
    garantir_dir_seguro, hex_aleatorio, nome_ascii_header, sem_acento_minusculo,
};

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const DIA_MS: i64 = 86_400_000;
const CHUNK_COPIA: usize = 64 * 1024;

pub const MAX_ARQUIVO: u64 = 100 * MB;
pub const MAX_VERSOES: i64 = 50;
pub const MAX_TEXTO: usize = 400 * 1024;
pub const MAX_LINHAS_DIFF: usize = 3000;
pub const DIAS_LIXEIRA: i64 = 30;
pub const LIMITE_PADRAO: u64 = 5 * 1024 * MB;
pub const FUNDO_MAX: usize = 12;
pub const MAX_VARRIDOS: usize = 5000;
pub const ASSENTADA_MS: i64 = 2000;
pub const ORCAMENTO_VOLTA: u64 = 128 * MB;
pub const TMP_VELHO_MS: i64 = 3_600_000;
pub const MAX_ARQUIVOS_ZIP: usize = 1000;
pub const MAX_BYTES_ZIP: u64 = 100 * MB;

const CSP_CONTEUDO: &str =
    "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'";
const CAMINHO_RUIM: &str = "Caminho inválido. Use pasta/arquivo.ext, relativo à raiz do Drive: sem barra no começo, sem \"..\", sem nome começado em ponto e sem < > : \" | ? *.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ViaDrive {
    Tela,
    Chat,
    Pasta,
}

impl ViaDrive {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tela => "tela",
            Self::Chat => "chat",
            Self::Pasta => "pasta",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuemDrive {
    pub email: String,
    pub via: ViaDrive,
    pub funcionario_id: Option<i64>,
    pub conversa_id: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpcoesDrive {
    pub limite_bytes: u64,
    pub max_arquivo: u64,
    pub max_versoes: i64,
}

impl Default for OpcoesDrive {
    fn default() -> Self {
        Self {
            limite_bytes: LIMITE_PADRAO,
            max_arquivo: MAX_ARQUIVO,
            max_versoes: MAX_VERSOES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CabecalhosConteudo {
    pub tipo: String,
    pub cabecalhos: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinhaDiff {
    pub t: char,
    pub s: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocoDiff {
    pub de: usize,
    pub para: usize,
    pub linhas: Vec<LinhaDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoDiff {
    pub blocos: Vec<BlocoDiff>,
    pub mais: usize,
    pub menos: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoSalvar {
    pub id: i64,
    pub caminho: String,
    pub versao: i64,
    pub tamanho: u64,
    pub igual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRegistrar {
    pub id: i64,
    pub caminho: String,
    pub versao: i64,
    pub tamanho: u64,
    pub igual: bool,
    pub adotada: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoRestaurar {
    pub id: i64,
    pub caminho: String,
    pub versao: i64,
    pub de: i64,
    pub igual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoMover {
    pub id: i64,
    pub de: String,
    pub caminho: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoApagar {
    pub id: i64,
    pub caminho: String,
    pub versao: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoPasta {
    pub caminho: String,
    pub existia: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResumoVarredura {
    pub novos: usize,
    pub mudados: usize,
    pub sumidos: usize,
    pub ignorados: usize,
    pub porque: String,
    pub completa: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastaListada {
    pub nome: String,
    pub caminho: String,
    pub itens: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutorArquivo {
    pub nome: String,
    pub funcionario: String,
    pub via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArquivoListado {
    pub id: i64,
    pub nome: String,
    pub caminho: String,
    pub tamanho: u64,
    pub tipo: String,
    pub versao: i64,
    pub atualizado_em: i64,
    pub por: AutorArquivo,
    pub texto: bool,
    pub apagado_em: Option<i64>,
    pub some_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsoDrive {
    pub bytes: u64,
    pub limite: u64,
    pub arquivos: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListaDrive {
    pub modo: String,
    pub pasta: String,
    pub q: Option<String>,
    pub pastas: Vec<PastaListada>,
    pub arquivos: Vec<ArquivoListado>,
    pub total: usize,
    pub lixeira: i64,
    pub uso: UsoDrive,
    pub ignorados: usize,
    pub ignorados_porque: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersaoDetalhe {
    pub n: i64,
    pub tamanho: u64,
    pub quando: i64,
    pub via: String,
    pub autor: String,
    pub funcionario: String,
    pub conversa_id: Option<i64>,
    pub conversa_titulo: String,
    pub nota: String,
    pub restaurada_de: Option<i64>,
    pub guardada: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetalheArquivo {
    pub arquivo: ArquivoListado,
    pub pasta: String,
    pub criado_em: i64,
    pub versoes: Vec<VersaoDetalhe>,
    pub total_versoes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextoVersao {
    pub versao: i64,
    pub texto: String,
    pub cortado: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoDrive {
    pub arquivos: i64,
    pub lixeira: i64,
    pub atualizado_em: i64,
}

// =========================================================================
// Área no domínio (A-3a): Drive, Wiki e Memórias
// =========================================================================
//
// Uma regra só para os três módulos, a mesma dos cadernos: `verificar_acesso_area_na_tx` do C5
// (`c5/repositorio.rs`) para uma área dada e o predicado de lista de áreas do C3
// (`listar_areas`/`obter_area_para_pessoa`):
// - admin da conta (`PapelConta::Administrador`, o critério do `ContextoAutorizacaoC5`) vê e grava
//   em toda área existente;
// - `politica_acesso = 'somente_admins'`: só admin;
// - `'lista'`: só quem está em `areas_membros` daquela área; `somente_leitura` não grava;
// - `'todos_membros'`: toda conta da empresa (papel do registro em `areas_membros`, se houver);
// - área arquivada lê, mas não aceita escrita (nem de admin);
// - área inexistente: admin recebe 404, o resto 403 (não vaza existência).
// A mais, fail-closed: conta comum só vê área se está `ativa` e com `escopo_acesso = 'completo'`
// em `auth_contas`; conta sem nenhuma área legível não lê nada. Linha sem área (`area_id NULL`,
// dado gravado quando ainda não havia área nenhuma) só admin enxerga.

/// Escolha da área padrão: a mesma expressão da migração `054` (dado antigo cai aqui) e dos
/// invólucros sem área (PONTO DE LIGAÇÃO A-3b). Prefere `trabalho` (a `area_casa` padrão do
/// serviço) ativa; senão, a área ativa mais antiga. `NULL` se não há área ativa.
pub const SQL_AREA_PADRAO: &str = "COALESCE((SELECT id FROM areas WHERE id = 'trabalho' AND arquivada = 0), (SELECT id FROM areas WHERE arquivada = 0 ORDER BY criado_em, id LIMIT 1))";

/// Quem chama Drive, Wiki ou Memórias, para o recorte por área.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChamadorArea {
    /// Conta autenticada: `pessoa` é `auth_contas.pessoa`; `papel_conta` vem da sessão (mesmo
    /// critério de admin do `ContextoAutorizacaoC5::papel_conta`).
    Conta {
        pessoa: String,
        papel_conta: PapelConta,
    },
    /// Agente numa conversa (ferramenta MCP, token de agente): só a área da conversa
    /// (`conversas.area_trabalho`, ou a área padrão quando vazia) e só se a conta dona da conversa
    /// lê essa área pela mesma regra de [`ChamadorArea::Conta`]. Nem dono admin vê outra área por
    /// aqui (A-3b: o agente segue a área da conversa, não o alcance de quem o abriu).
    Conversa {
        pessoa: String,
        papel_conta: PapelConta,
        area_id: String,
    },
    /// Rotina interna do núcleo sem ator (varredura do Drive, aprendizado pós-turno, ingestão da
    /// Wiki, adoção de dados sem área). Vê tudo; nunca vem de pedido HTTP nem de agente.
    Sistema,
}

impl ChamadorArea {
    pub fn conta(pessoa: impl Into<String>, papel_conta: PapelConta) -> Self {
        Self::Conta {
            pessoa: pessoa.into(),
            papel_conta,
        }
    }

    /// Vê tudo: admin da conta ou rotina interna (agente de conversa nunca: fica na área dela).
    pub fn ve_tudo(&self) -> bool {
        match self {
            Self::Sistema => true,
            Self::Conta { papel_conta, .. } => papel_conta.eh_administrador(),
            Self::Conversa { .. } => false,
        }
    }

    /// Conta e papel por trás do chamador (`None` para rotina interna).
    fn conta_e_papel(&self) -> Option<(&str, &PapelConta)> {
        match self {
            Self::Sistema => None,
            Self::Conta {
                pessoa,
                papel_conta,
            }
            | Self::Conversa {
                pessoa,
                papel_conta,
                ..
            } => Some((pessoa.as_str(), papel_conta)),
        }
    }

    /// Área a que o chamador está preso (agente de conversa).
    fn area_presa(&self) -> Option<&str> {
        match self {
            Self::Conversa { area_id, .. } => Some(area_id.trim()),
            _ => None,
        }
    }
}

/// Áreas que um chamador pode ler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AreasLegiveis {
    /// Admin ou rotina interna: toda área, e as linhas sem área.
    Todas,
    /// Conta comum: só estas (vazio = conta sem área, não lê nada).
    Lista(BTreeSet<String>),
}

impl AreasLegiveis {
    /// Diz se uma linha com esta área pode ser lida (`None` = linha sem área: só `Todas`).
    pub fn permite(&self, area: Option<&str>) -> bool {
        match self {
            Self::Todas => true,
            Self::Lista(ids) => area.is_some_and(|a| ids.contains(a)),
        }
    }

    pub fn vazia(&self) -> bool {
        matches!(self, Self::Lista(ids) if ids.is_empty())
    }
}

fn erro_sql_area(contexto: &str, e: sqlx::Error) -> Recusa {
    Recusa::erro_interno(format!("área ({contexto}): {e}"))
}

/// Área padrão ([`SQL_AREA_PADRAO`]); `None` se não há área ativa.
pub async fn area_padrao(conn: &mut SqliteConnection) -> Result<Option<String>, Recusa> {
    sqlx::query_scalar::<_, Option<String>>(&format!("SELECT {SQL_AREA_PADRAO}"))
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| erro_sql_area("área padrão", e))
}

/// Conta comum não suspensa e com escopo completo (senão não enxerga área nenhuma).
///
/// `convite_pendente` entra (A-3b): é a conta-stub que o serviço cria para cada membro de área
/// vindo da configuração (`garantir_conta_stub_conn`), sem senha, então só chega aqui quem o
/// serviço já autenticou por token. Barrar o pendente deixaria todo membro por token sem área.
async fn conta_comum_habilitada(conn: &mut SqliteConnection, pessoa: &str) -> Result<bool, Recusa> {
    if pessoa.trim().is_empty() {
        return Ok(false);
    }
    let ok: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM auth_contas WHERE pessoa = ?1 AND estado IN ('ativa', 'convite_pendente') \
           AND escopo_acesso = 'completo'",
    )
    .bind(pessoa.trim())
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| erro_sql_area("conta", e))?;
    Ok(ok.is_some())
}

/// Áreas que o chamador lê (arquivadas incluídas: arquivada só barra escrita, como no C5).
pub async fn areas_legiveis(
    conn: &mut SqliteConnection,
    ch: &ChamadorArea,
) -> Result<AreasLegiveis, Recusa> {
    let Some((pessoa, papel_conta)) = ch.conta_e_papel() else {
        return Ok(AreasLegiveis::Todas);
    };
    let base = areas_legiveis_da_conta(&mut *conn, pessoa, papel_conta).await?;
    let Some(presa) = ch.area_presa() else {
        return Ok(base);
    };
    // Agente de conversa: a área da conversa, se existe e a conta a lê; senão nada.
    let existe: Option<i64> = sqlx::query_scalar("SELECT 1 FROM areas WHERE id = ?1")
        .bind(presa)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| erro_sql_area("área da conversa", e))?;
    let mut so = BTreeSet::new();
    if !presa.is_empty() && existe.is_some() && base.permite(Some(presa)) {
        so.insert(presa.to_owned());
    }
    Ok(AreasLegiveis::Lista(so))
}

/// [`areas_legiveis`] de uma conta (sem a trava de área do agente).
async fn areas_legiveis_da_conta(
    conn: &mut SqliteConnection,
    pessoa: &str,
    papel_conta: &PapelConta,
) -> Result<AreasLegiveis, Recusa> {
    if papel_conta.eh_administrador() {
        return Ok(AreasLegiveis::Todas);
    }
    if !conta_comum_habilitada(&mut *conn, pessoa).await? {
        return Ok(AreasLegiveis::Lista(BTreeSet::new()));
    }
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT a.id FROM areas a \
          WHERE a.politica_acesso = 'todos_membros' \
             OR (a.politica_acesso = 'lista' AND EXISTS ( \
                    SELECT 1 FROM areas_membros m WHERE m.area_id = a.id AND m.pessoa = ?1))",
    )
    .bind(pessoa.trim())
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| erro_sql_area("áreas legíveis", e))?;
    Ok(AreasLegiveis::Lista(ids.into_iter().collect()))
}

/// Confere acesso a uma área dada (regras do `verificar_acesso_area_na_tx` do C5).
pub async fn autorizar_area(
    conn: &mut SqliteConnection,
    ch: &ChamadorArea,
    area_id: &str,
    exige_escrita: bool,
) -> Result<(), Recusa> {
    let negado = || Recusa::proibido("Sem permissão para acessar esta área.");
    let area_id = area_id.trim();
    if area_id.is_empty() {
        return Err(Recusa::entrada_invalida("Informe a área."));
    }
    // Agente de conversa: outra área responde como área alheia (403 sem oráculo, `C3-23.2`).
    if ch.area_presa().is_some_and(|presa| presa != area_id) {
        return Err(negado());
    }
    let linha: Option<(i64, String)> =
        sqlx::query_as("SELECT arquivada, politica_acesso FROM areas WHERE id = ?1")
            .bind(area_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| erro_sql_area("autorizar", e))?;
    let Some((arquivada, politica)) = linha else {
        return Err(if ch.ve_tudo() {
            Recusa::nao_encontrado("Área não encontrada.")
        } else {
            negado()
        });
    };
    if exige_escrita && arquivada != 0 {
        return Err(Recusa::proibido("Área arquivada não aceita mudanças."));
    }
    let Some((pessoa, papel_conta)) = ch.conta_e_papel() else {
        return Ok(());
    };
    if papel_conta.eh_administrador() {
        return Ok(());
    }
    if !conta_comum_habilitada(&mut *conn, pessoa).await? {
        return Err(negado());
    }
    let papel: Option<String> = sqlx::query_scalar(
        "SELECT papel_area FROM areas_membros WHERE area_id = ?1 AND pessoa = ?2",
    )
    .bind(area_id)
    .bind(pessoa.trim())
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| erro_sql_area("papel na área", e))?;
    let papel = match politica.as_str() {
        "lista" => papel.ok_or_else(negado)?,
        "todos_membros" => papel.unwrap_or_else(|| "operador".to_owned()),
        "somente_admins" => return Err(Recusa::proibido("Área restrita a administradores.")),
        _ => {
            return Err(Recusa::proibido(
                "Política de acesso da área inválida (fail-closed).",
            ));
        }
    };
    match papel.as_str() {
        "administrador" | "operador" => Ok(()),
        "somente_leitura" if !exige_escrita => Ok(()),
        "somente_leitura" => Err(Recusa::proibido(
            "Papel somente_leitura não pode mudar nada nesta área.",
        )),
        _ => Err(Recusa::proibido("Papel de área inválido.")),
    }
}

/// Confere acesso a um objeto que já existe, pela área gravada nele. Sem leitura, responde como se
/// o objeto não existisse (`nao_encontrado`); com leitura e sem escrita, `proibido`.
pub async fn autorizar_objeto(
    conn: &mut SqliteConnection,
    ch: &ChamadorArea,
    area: Option<&str>,
    exige_escrita: bool,
    nao_encontrado: &str,
) -> Result<(), Recusa> {
    let legiveis = areas_legiveis(&mut *conn, ch).await?;
    if !legiveis.permite(area) {
        return Err(Recusa::nao_encontrado(nao_encontrado));
    }
    match area {
        Some(a) => autorizar_area(&mut *conn, ch, a, exige_escrita).await,
        // Linha sem área: só quem vê tudo chega aqui.
        None => Ok(()),
    }
}

async fn conexao_area(pool: &SqlitePool) -> Result<PoolConnection<Sqlite>, Recusa> {
    pool.acquire()
        .await
        .map_err(|e| Recusa::erro_interno(format!("área: conexão: {e}")))
}

/// [`areas_legiveis`] numa conexão do pool.
pub async fn areas_legiveis_pool(
    pool: &SqlitePool,
    ch: &ChamadorArea,
) -> Result<AreasLegiveis, Recusa> {
    let mut c = conexao_area(pool).await?;
    areas_legiveis(&mut c, ch).await
}

/// [`autorizar_area`] numa conexão do pool.
pub async fn autorizar_area_pool(
    pool: &SqlitePool,
    ch: &ChamadorArea,
    area_id: &str,
    exige_escrita: bool,
) -> Result<(), Recusa> {
    let mut c = conexao_area(pool).await?;
    autorizar_area(&mut c, ch, area_id, exige_escrita).await
}

/// [`autorizar_objeto`] numa conexão do pool.
pub async fn autorizar_objeto_pool(
    pool: &SqlitePool,
    ch: &ChamadorArea,
    area: Option<&str>,
    exige_escrita: bool,
    nao_encontrado: &str,
) -> Result<(), Recusa> {
    let mut c = conexao_area(pool).await?;
    autorizar_objeto(&mut c, ch, area, exige_escrita, nao_encontrado).await
}

/// [`area_padrao`] numa conexão do pool.
pub async fn area_padrao_pool(pool: &SqlitePool) -> Result<Option<String>, Recusa> {
    let mut c = conexao_area(pool).await?;
    area_padrao(&mut c).await
}

/// Conta (`auth_contas.pessoa`) e papel de quem `chave` nomeia: a própria `pessoa` ou o e-mail
/// (sem diferenciar caixa), com a `pessoa` exata na frente. `None` se não há conta.
pub async fn conta_por_chave(
    pool: &SqlitePool,
    chave: &str,
) -> Result<Option<(String, PapelConta)>, Recusa> {
    let chave = chave.trim();
    if chave.is_empty() {
        return Ok(None);
    }
    let linha: Option<(String, String)> = sqlx::query_as(
        "SELECT pessoa, papel FROM auth_contas \
          WHERE pessoa = ?1 OR lower(email) = lower(?1) \
          ORDER BY (pessoa = ?1) DESC, pessoa LIMIT 1",
    )
    .bind(chave)
    .fetch_optional(pool)
    .await
    .map_err(|e| erro_sql_area("conta por chave", e))?;
    Ok(linha.map(|(pessoa, papel)| {
        let papel_conta = if papel == "administrador" {
            PapelConta::Administrador
        } else {
            PapelConta::Usuario
        };
        (pessoa, papel_conta)
    }))
}

/// Chamador de um pedido autenticado (A-3b): a conta real por trás de `chave` (conta da casca ou
/// e-mail), com o papel que a SESSÃO deu (`admin_da_sessao`; credencial de serviço e ponte nunca
/// passam `true`). Chave sem conta fica com ela mesma como `pessoa`: não acha `auth_contas` e não
/// lê área nenhuma (fail-closed), salvo admin da sessão.
pub async fn chamador_da_conta(
    pool: &SqlitePool,
    chave: &str,
    admin_da_sessao: bool,
) -> Result<ChamadorArea, Recusa> {
    let pessoa = conta_por_chave(pool, chave)
        .await?
        .map(|(p, _)| p)
        .unwrap_or_else(|| chave.trim().to_owned());
    let papel_conta = if admin_da_sessao {
        PapelConta::Administrador
    } else {
        PapelConta::Usuario
    };
    Ok(ChamadorArea::Conta {
        pessoa,
        papel_conta,
    })
}

/// Chamador de um agente na conversa `conversa_id` de `email_dono` (A-3b): preso à área da
/// conversa (`conversas.area_trabalho`; vazia = área padrão), com a conta e o papel do dono em
/// `auth_contas`. Conversa que não é do dono responde como inexistente.
pub async fn chamador_da_conversa(
    pool: &SqlitePool,
    conversa_id: i64,
    email_dono: &str,
) -> Result<ChamadorArea, Recusa> {
    let area: Option<String> =
        sqlx::query_scalar("SELECT area_trabalho FROM conversas WHERE id = ?1 AND email = ?2")
            .bind(conversa_id)
            .bind(email_dono.trim())
            .fetch_optional(pool)
            .await
            .map_err(|e| erro_sql_area("área da conversa", e))?;
    let Some(area) = area else {
        return Err(Recusa::nao_encontrado("Conversa não encontrada."));
    };
    let area_id = match area.trim() {
        "" => area_padrao_pool(pool).await?.unwrap_or_default(),
        a => a.to_owned(),
    };
    let (pessoa, papel_conta) = conta_por_chave(pool, email_dono)
        .await?
        .unwrap_or_else(|| (email_dono.trim().to_owned(), PapelConta::Usuario));
    Ok(ChamadorArea::Conversa {
        pessoa,
        papel_conta,
        area_id,
    })
}

/// Põe na área padrão as linhas de Drive, Wiki e Memórias que ficaram sem área (banco que migrou
/// para a `054` antes de ter área nenhuma, como o legado TS que só ganha áreas quando o serviço lê a
/// configuração). Não faz nada se ainda não há área ativa. Devolve quantas linhas mudaram.
///
/// PONTO DE LIGAÇÃO (A-3b): o serviço chama isto depois de semear as áreas da configuração.
pub async fn adotar_dados_sem_area(pool: &SqlitePool) -> Result<u64, Recusa> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| erro_sql_area("adotar: transação", e))?;
    let mut total = 0u64;
    for tabela in ["drive_arquivos", "wiki_projetos", "memorias"] {
        let r = sqlx::query(&format!(
            "UPDATE {tabela} SET area_id = {SQL_AREA_PADRAO} \
              WHERE area_id IS NULL AND {SQL_AREA_PADRAO} IS NOT NULL"
        ))
        .execute(&mut *tx)
        .await
        .map_err(|e| erro_sql_area("adotar", e))?;
        total += r.rows_affected();
    }
    tx.commit()
        .await
        .map_err(|e| erro_sql_area("adotar: confirmar", e))?;
    Ok(total)
}

/// Para onde vai uma escrita que pode criar linha nova.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AlvoArea {
    /// Área pedida (já autorizada): linha existente tem de ser dela.
    Explicita(String),
    /// Invólucro sem área / rotina interna: linha existente fica onde está; linha nova vai pra área
    /// padrão (ou sem área, se ainda não há nenhuma).
    Padrao,
}

#[derive(Debug, Clone)]
struct LinhaArquivo {
    id: i64,
    caminho: String,
    versao: i64,
    tamanho: u64,
    sha: String,
    tipo: String,
    mtime_ms: i64,
    apagado_em: i64,
    criado_em: i64,
}

struct Encenado {
    tmp: PathBuf,
    sha: String,
    tamanho: u64,
}

/// Valida e normaliza caminho relativo de arquivo/pasta (`modulo.ts#caminhoSeguro`).
pub fn caminho_seguro(cru: &str, max_len: usize) -> Option<String> {
    let normalizado = cru.replace('\\', "/");
    let mut partes = Vec::new();
    for seg in normalizado.split('/') {
        let p = seg.trim();
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." || p.starts_with('.') || p.chars().count() > 120 {
            return None;
        }
        if p.chars().any(|c| {
            let cp = c as u32;
            cp < 0x20 || cp == 0x7f || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
        }) {
            return None;
        }
        partes.push(p);
    }
    if partes.is_empty() {
        return None;
    }
    let c = partes.join("/");
    if c.chars().count() > max_len {
        None
    } else {
        Some(c)
    }
}

pub fn nome_de(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub fn pasta_de(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(i) => &rel[..i],
        None => "",
    }
}

fn extensao_de(nome: &str) -> String {
    nome.rfind('.')
        .filter(|&i| i > 0)
        .and_then(|i| nome.get(i + 1..))
        .unwrap_or("")
        .to_lowercase()
}

fn mime_drive_por_extensao(ext: &str) -> Option<&'static str> {
    match ext {
        "txt" | "log" | "ini" | "conf" | "cfg" | "env" | "bash" | "zsh" | "py" | "rb" | "go"
        | "rs" | "java" | "kt" | "c" | "h" | "cpp" | "hpp" | "cs" | "php" | "pl" | "lua" | "r"
        | "ts" | "tsx" | "jsx" | "vue" | "svelte" | "mdx" | "tex" | "srt" | "vtt" | "diff"
        | "patch" | "rst" | "properties" => Some("text/plain"),
        "md" | "markdown" => Some("text/markdown"),
        "csv" => Some("text/csv"),
        "tsv" => Some("text/tab-separated-values"),
        "json" => Some("application/json"),
        "jsonl" | "ndjson" => Some("application/x-ndjson"),
        "yaml" | "yml" => Some("application/yaml"),
        "toml" => Some("application/toml"),
        "sql" => Some("application/sql"),
        "sh" => Some("application/x-sh"),
        "html" | "htm" => Some("text/html"),
        "xhtml" => Some("application/xhtml+xml"),
        "xml" => Some("application/xml"),
        "svg" => Some("image/svg+xml"),
        "css" => Some("text/css"),
        "js" | "mjs" | "cjs" => Some("text/javascript"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "bmp" => Some("image/bmp"),
        "ico" => Some("image/x-icon"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "gz" => Some("application/gzip"),
        "tar" => Some("application/x-tar"),
        "doc" => Some("application/msword"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "xls" => Some("application/vnd.ms-excel"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "ppt" => Some("application/vnd.ms-powerpoint"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "mp3" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "ogg" => Some("audio/ogg"),
        "m4a" => Some("audio/mp4"),
        "mp4" => Some("video/mp4"),
        "mov" => Some("video/quicktime"),
        "webm" => Some("video/webm"),
        _ => None,
    }
}

pub fn eh_texto(tipo: &str) -> bool {
    tipo.starts_with("text/")
        || matches!(
            tipo,
            "application/json"
                | "application/x-ndjson"
                | "application/yaml"
                | "application/toml"
                | "application/sql"
                | "application/x-sh"
                | "application/xml"
                | "application/xhtml+xml"
                | "image/svg+xml"
                | "application/javascript"
        )
}

fn eh_na_aba_drive(tipo: &str) -> bool {
    matches!(
        tipo,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "application/pdf"
    )
}

fn eh_ativo_drive(tipo: &str) -> bool {
    matches!(
        tipo,
        "text/html"
            | "application/xhtml+xml"
            | "application/xml"
            | "text/xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "text/css"
    )
}

pub fn tamanho_legivel(b: u64) -> String {
    if b < KB {
        format!("{b} B")
    } else if b < MB {
        let kb = ((b as f64) / (KB as f64)).round() as u64;
        format!("{kb} KB")
    } else {
        let formatar = |v: f64| -> String {
            let s = format!("{v:.1}").replace('.', ",");
            s.strip_suffix(",0").unwrap_or(&s).to_owned()
        };
        if b < 1024 * MB {
            format!("{} MB", formatar((b as f64) / (MB as f64)))
        } else {
            format!("{} GB", formatar((b as f64) / ((1024 * MB) as f64)))
        }
    }
}

pub fn nome_com_versao(nome: &str, n: i64) -> String {
    match nome.rfind('.').filter(|&i| i > 0) {
        Some(i) => format!("{} (v{n}){}", &nome[..i], &nome[i..]),
        None => format!("{nome} (v{n})"),
    }
}

fn nome_de_versao(n: i64, nome: &str) -> String {
    let mut s = format!("{n}-{nome}");
    while s.len() > 240 {
        s.pop();
    }
    s
}

fn deixar_de_fora(nome: &str) -> bool {
    if nome.starts_with('.') || nome.starts_with("~$") {
        return true;
    }
    let low = nome.to_lowercase();
    low.ends_with('~')
        || low.ends_with(".tmp")
        || low.ends_with(".temp")
        || low.ends_with(".swp")
        || low.ends_with(".part")
        || low.ends_with(".partial")
        || low.ends_with(".crdownload")
}

/// Cabeçalhos HTTP seguros para servir conteúdo do Drive (`cabecalhosDoConteudo`).
pub fn cabecalhos_do_conteudo(nome: &str, tipo: &str, baixar: bool) -> CabecalhosConteudo {
    let na_aba = !baixar && eh_na_aba_drive(tipo);
    let como_texto = !baixar && !na_aba && eh_texto(tipo) && !eh_ativo_drive(tipo);
    let ascii = nome_ascii_header(nome);
    let utf8 = codificar_rfc5987(nome);
    let tipo_saida = if na_aba {
        tipo.to_owned()
    } else if como_texto {
        "text/plain; charset=utf-8".to_owned()
    } else {
        "application/octet-stream".to_owned()
    };
    let modo = if na_aba || como_texto {
        "inline"
    } else {
        "attachment"
    };
    let mut cabecalhos = BTreeMap::new();
    cabecalhos.insert(
        "content-disposition".to_owned(),
        format!("{modo}; filename=\"{ascii}\"; filename*=UTF-8''{utf8}"),
    );
    cabecalhos.insert(
        "content-security-policy".to_owned(),
        CSP_CONTEUDO.to_owned(),
    );
    cabecalhos.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    cabecalhos.insert("x-frame-options".to_owned(), "SAMEORIGIN".to_owned());
    cabecalhos.insert(
        "cross-origin-resource-policy".to_owned(),
        "same-origin".to_owned(),
    );
    CabecalhosConteudo {
        tipo: tipo_saida,
        cabecalhos,
    }
}

fn parece_texto(amostra: &[u8]) -> bool {
    if amostra.contains(&0) {
        return false;
    }
    match std::str::from_utf8(amostra) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(), // corte no meio de sequência UTF-8 no fim da amostra
    }
}

/// Divide texto em linhas exatamente como `emLinhas()` do TS.
pub fn em_linhas(t: &str) -> Vec<String> {
    if t.is_empty() {
        return Vec::new();
    }
    let mut l: Vec<String> = t.split('\n').map(str::to_owned).collect();
    if l.last().is_some_and(String::is_empty) {
        l.pop();
    }
    l
}

/// Comparação LCS linha a linha com `contexto` linhas iguais em volta (`diffLinhas`).
pub fn diff_linhas(a: &[String], b: &[String], contexto: usize) -> ResultadoDiff {
    let mut ini = 0usize;
    while ini < a.len() && ini < b.len() && a[ini] == b[ini] {
        ini += 1;
    }
    let mut fim_a = a.len();
    let mut fim_b = b.len();
    while fim_a > ini && fim_b > ini && a[fim_a - 1] == b[fim_b - 1] {
        fim_a -= 1;
        fim_b -= 1;
    }
    let n = fim_a - ini;
    let m = fim_b - ini;

    let mut ids: HashMap<&str, u32> = HashMap::new();
    let mut va: Vec<u32> = Vec::with_capacity(n);
    for s in &a[ini..fim_a] {
        let prox = ids.len() as u32;
        va.push(*ids.entry(s.as_str()).or_insert(prox));
    }
    let mut vb: Vec<u32> = Vec::with_capacity(m);
    for s in &b[ini..fim_b] {
        let prox = ids.len() as u32;
        vb.push(*ids.entry(s.as_str()).or_insert(prox));
    }

    let cols = m + 1;
    let mut lcs = vec![0u32; (n + 1) * cols];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i * cols + j] = if va[i] == vb[j] {
                lcs[(i + 1) * cols + (j + 1)] + 1
            } else {
                lcs[(i + 1) * cols + j].max(lcs[i * cols + (j + 1)])
            };
        }
    }

    struct Op<'a> {
        t: char,
        s: &'a str,
        ia: usize,
        ib: usize,
    }
    let mut ops: Vec<Op<'_>> = Vec::with_capacity(a.len() + b.len());
    for (k, s) in a.iter().enumerate().take(ini) {
        ops.push(Op {
            t: ' ',
            s,
            ia: k,
            ib: k,
        });
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < n || j < m {
        if i < n && j < m && va[i] == vb[j] {
            ops.push(Op {
                t: ' ',
                s: &a[ini + i],
                ia: ini + i,
                ib: ini + j,
            });
            i += 1;
            j += 1;
        } else if i < n && (j >= m || lcs[(i + 1) * cols + j] >= lcs[i * cols + (j + 1)]) {
            ops.push(Op {
                t: '-',
                s: &a[ini + i],
                ia: ini + i,
                ib: ini + j,
            });
            i += 1;
        } else {
            ops.push(Op {
                t: '+',
                s: &b[ini + j],
                ia: ini + i,
                ib: ini + j,
            });
            j += 1;
        }
    }
    let resto = a.len() - fim_a;
    for k in 0..resto {
        ops.push(Op {
            t: ' ',
            s: &a[fim_a + k],
            ia: fim_a + k,
            ib: fim_b + k,
        });
    }

    let mut blocos: Vec<BlocoDiff> = Vec::new();
    let mut mais = 0usize;
    let mut menos = 0usize;
    let mut fim: Option<usize> = None;

    for (k, o) in ops.iter().enumerate() {
        if o.t == ' ' {
            continue;
        }
        if o.t == '+' {
            mais += 1;
        } else {
            menos += 1;
        }
        let de = k.saturating_sub(contexto);
        let ate = (k + contexto).min(ops.len().saturating_sub(1));
        let novo_bloco = match fim {
            None => true,
            Some(f) => de > f + 1,
        };
        if novo_bloco {
            blocos.push(BlocoDiff {
                de: ops[de].ia + 1,
                para: ops[de].ib + 1,
                linhas: Vec::new(),
            });
        }
        if let Some(bloco) = blocos.last_mut() {
            let inicio_x = match fim {
                None => de,
                Some(f) => de.max(f + 1),
            };
            for op in &ops[inicio_x..=ate] {
                bloco.linhas.push(LinhaDiff {
                    t: op.t,
                    s: op.s.to_owned(),
                });
            }
        }
        fim = Some(fim.map_or(ate, |f| f.max(ate)));
    }

    ResultadoDiff {
        blocos,
        mais,
        menos,
    }
}

fn mtime_ms_de(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn eh_drive_windows(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn linha_de_row(r: &sqlx::sqlite::SqliteRow) -> Result<LinhaArquivo, Recusa> {
    let tam: i64 = r
        .try_get("tamanho")
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
    Ok(LinhaArquivo {
        id: r
            .try_get("id")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        caminho: r
            .try_get("caminho")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        versao: r
            .try_get("versao")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        tamanho: u64::try_from(tam.max(0)).unwrap_or(0),
        sha: r
            .try_get("sha")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        tipo: r
            .try_get("tipo")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        mtime_ms: r
            .try_get("mtime_ms")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        apagado_em: r
            .try_get("apagado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
        criado_em: r
            .try_get("criado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?,
    })
}

/// Serviço Drive operando em `$DADOS/drive/` + `nucleo.db` + `eventos.db`.
pub struct ServicoDrive {
    atual: PathBuf,
    versoes: PathBuf,
    tmp: PathBuf,
    opc: OpcoesDrive,
    pool_nucleo: SqlitePool,
    pool_eventos: SqlitePool,
    eventos: Option<Arc<ServicoEventos>>,
    fila: Mutex<()>,
    ultima_varredura: Mutex<ResumoVarredura>,
    mudou_em: Mutex<i64>,
}

impl ServicoDrive {
    pub fn novo(
        dados: &Path,
        pool_nucleo: SqlitePool,
        pool_eventos: SqlitePool,
        eventos: Option<Arc<ServicoEventos>>,
        opc: OpcoesDrive,
    ) -> Result<Self, Recusa> {
        let raiz = dados.join("drive");
        let atual = raiz.join("atual");
        let versoes = raiz.join("versoes");
        let tmp = raiz.join(".tmp");
        garantir_dir_seguro(&raiz, 0o750)?;
        garantir_dir_seguro(&atual, 0o750)?;
        garantir_dir_seguro(&versoes, 0o750)?;
        garantir_dir_seguro(&tmp, 0o700)?;
        Ok(Self {
            atual,
            versoes,
            tmp,
            opc,
            pool_nucleo,
            pool_eventos,
            eventos,
            fila: Mutex::new(()),
            ultima_varredura: Mutex::new(ResumoVarredura {
                completa: true,
                ..ResumoVarredura::default()
            }),
            mudou_em: Mutex::new(0),
        })
    }

    pub fn raiz(&self) -> &Path {
        &self.atual
    }

    pub fn pasta_versoes(&self) -> &Path {
        &self.versoes
    }

    pub fn pasta_tmp(&self) -> &Path {
        &self.tmp
    }

    pub fn caminho_do_drive(&self, cru: &str) -> Result<String, Recusa> {
        let mut c = cru.trim().replace('\\', "/");
        let atual_str = self.atual.to_string_lossy().replace('\\', "/");
        if c == atual_str {
            c.clear();
        } else if let Some(resto) = c.strip_prefix(&atual_str).and_then(|r| r.strip_prefix('/')) {
            c = resto.to_owned();
        } else if c.starts_with('/') || eh_drive_windows(&c) {
            return Err(Recusa::entrada_invalida(CAMINHO_RUIM));
        }
        caminho_seguro(&c, 400).ok_or_else(|| Recusa::entrada_invalida(CAMINHO_RUIM))
    }

    fn nome_aceito(rel: &str) -> bool {
        caminho_seguro(rel, 400).as_deref() == Some(rel) && !contem_combinante_nfd(rel)
    }

    fn no_disco(&self, rel: &str) -> PathBuf {
        if rel.is_empty() {
            self.atual.clone()
        } else {
            self.atual.join(rel)
        }
    }

    fn pasta_real(&self, rel_dir: &str) -> Result<bool, Recusa> {
        let mut abs = self.atual.clone();
        if rel_dir.is_empty() {
            return Ok(fs::symlink_metadata(&abs)
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(false));
        }
        for parte in rel_dir.split('/') {
            abs = abs.join(parte);
            match fs::symlink_metadata(&abs) {
                Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
                Ok(_) => return Ok(false),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(e) => {
                    return Err(Recusa::erro_interno(format!(
                        "falha ao inspecionar pasta {}: {e}",
                        abs.display()
                    )));
                }
            }
        }
        Ok(true)
    }

    fn criar_pastas(&self, rel_dir: &str) -> Result<(), Recusa> {
        if rel_dir.is_empty() {
            return Ok(());
        }
        let mut abs = self.atual.clone();
        for parte in rel_dir.split('/') {
            abs = abs.join(parte);
            match fs::symlink_metadata(&abs) {
                Ok(m) if !m.file_type().is_symlink() && m.is_dir() => continue,
                Ok(_) => {
                    return Err(Recusa::conflito(format!(
                        "\"{parte}\" já existe e não é uma pasta: escolha outro caminho."
                    )));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&abs).map_err(|err| {
                        Recusa::erro_interno(format!(
                            "falha ao criar pasta {}: {err}",
                            abs.display()
                        ))
                    })?;
                    definir_permissao(&abs, 0o750)?;
                }
                Err(e) => {
                    return Err(Recusa::erro_interno(format!(
                        "falha ao inspecionar pasta {}: {e}",
                        abs.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn arquivo_em_atual(&self, rel: &str) -> Result<Option<fs::Metadata>, Recusa> {
        if !self.pasta_real(pasta_de(rel))? {
            return Ok(None);
        }
        match fs::symlink_metadata(self.no_disco(rel)) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => Ok(Some(m)),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Recusa::erro_interno(format!(
                "falha ao inspecionar {}: {e}",
                rel
            ))),
        }
    }

    fn novo_tmp(&self) -> Result<PathBuf, Recusa> {
        Ok(self.tmp.join(format!("tmp-{}", hex_aleatorio(8)?)))
    }

    /// Encena bytes vindos de qualquer `Read` em `drive/.tmp` via `Read::take(max + 1)` + SHA-256
    /// incremental, nunca carregando o arquivo inteiro na RAM.
    fn encenar_stream<R: Read>(
        &self,
        leitor: R,
        nome: &str,
        permitir_vazio: bool,
    ) -> Result<Encenado, Recusa> {
        let tmp = self.novo_tmp()?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| Recusa::erro_interno(format!("falha ao abrir temporário: {e}")))?;
        if let Err(e) = definir_permissao(&tmp, 0o600) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let mut limitado = leitor.take(self.opc.max_arquivo.saturating_add(1));
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK_COPIA];
        let mut tamanho: u64 = 0;

        loop {
            let lidos = match limitado.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(Recusa::entrada_invalida(format!(
                        "{nome} não chegou inteiro. Tente de novo."
                    )));
                }
            };
            tamanho = tamanho.saturating_add(lidos as u64);
            if tamanho > self.opc.max_arquivo {
                drop(f);
                let _ = fs::remove_file(&tmp);
                return Err(Recusa::nova(
                    413,
                    format!("{nome} passa de {}.", tamanho_legivel(self.opc.max_arquivo)),
                ));
            }
            hasher.update(&buf[..lidos]);
            if let Err(e) = f.write_all(&buf[..lidos]) {
                drop(f);
                let _ = fs::remove_file(&tmp);
                return Err(Recusa::erro_interno(format!(
                    "falha ao gravar temporário de {nome}: {e}"
                )));
            }
        }
        drop(f);

        if !permitir_vazio && tamanho == 0 {
            let _ = fs::remove_file(&tmp);
            return Err(Recusa::entrada_invalida(format!("{nome} está vazio.")));
        }

        Ok(Encenado {
            tmp,
            sha: bytes_para_hex(&hasher.finalize()),
            tamanho,
        })
    }

    /// Copia arquivo regular em streaming para `drive/.tmp` sem seguir symlink e detecta mudança concorrente.
    fn copiar_com_sha(&self, origem: &Path) -> Result<(Encenado, fs::Metadata, bool), Recusa> {
        let st_l = fs::symlink_metadata(origem).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                Recusa::nao_encontrado("Arquivo ausente.")
            } else {
                Recusa::erro_interno(format!("falha ao inspecionar {}: {e}", origem.display()))
            }
        })?;
        if st_l.file_type().is_symlink() || !st_l.is_file() {
            return Err(Recusa::entrada_invalida("Só arquivo comum entra no Drive."));
        }
        if st_l.len() > self.opc.max_arquivo {
            return Err(Recusa::nova(
                413,
                format!(
                    "O arquivo passa de {}.",
                    tamanho_legivel(self.opc.max_arquivo)
                ),
            ));
        }
        let f_orig = File::open(origem).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                Recusa::conflito(format!("sem permissão de leitura em {}", origem.display()))
            } else {
                Recusa::erro_interno(format!("falha ao abrir {}: {e}", origem.display()))
            }
        })?;
        let st_antes = f_orig
            .metadata()
            .map_err(|e| Recusa::erro_interno(format!("falha ao ler metadata: {e}")))?;
        if !st_antes.is_file() {
            return Err(Recusa::entrada_invalida("Só arquivo comum entra no Drive."));
        }

        let tmp = self.novo_tmp()?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| Recusa::erro_interno(format!("falha ao criar temporário: {e}")))?;
        if let Err(e) = definir_permissao(&tmp, 0o600) {
            drop(dst);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }

        let mut limitado = (&f_orig).take(self.opc.max_arquivo.saturating_add(1));
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK_COPIA];
        let mut tamanho: u64 = 0;

        loop {
            let lidos = match limitado.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(dst);
                    let _ = fs::remove_file(&tmp);
                    return Err(Recusa::erro_interno(format!(
                        "falha ao copiar arquivo: {e}"
                    )));
                }
            };
            tamanho = tamanho.saturating_add(lidos as u64);
            if tamanho > self.opc.max_arquivo {
                drop(dst);
                let _ = fs::remove_file(&tmp);
                return Err(Recusa::nova(
                    413,
                    format!(
                        "O arquivo passa de {}.",
                        tamanho_legivel(self.opc.max_arquivo)
                    ),
                ));
            }
            hasher.update(&buf[..lidos]);
            if let Err(e) = dst.write_all(&buf[..lidos]) {
                drop(dst);
                let _ = fs::remove_file(&tmp);
                return Err(Recusa::erro_interno(format!("falha ao gravar cópia: {e}")));
            }
        }
        drop(dst);

        let st_depois = f_orig
            .metadata()
            .map_err(|e| Recusa::erro_interno(format!("falha ao conferir metadata: {e}")))?;
        let mudou = mtime_ms_de(&st_depois) != mtime_ms_de(&st_antes)
            || st_depois.len() != st_antes.len()
            || tamanho != st_antes.len();

        Ok((
            Encenado {
                tmp,
                sha: bytes_para_hex(&hasher.finalize()),
                tamanho,
            },
            st_antes,
            mudou,
        ))
    }

    fn por_em_atual(&self, origem: &Path, rel: &str) -> Result<i64, Recusa> {
        self.criar_pastas(pasta_de(rel))?;
        let destino = self.no_disco(rel);
        if let Ok(m) = fs::symlink_metadata(&destino)
            && (m.file_type().is_symlink() || m.is_dir())
        {
            return Err(Recusa::conflito(format!(
                "{rel} não é um arquivo regular gravável no Drive (link simbólico ou pasta)."
            )));
        }
        let dir = destino
            .parent()
            .ok_or_else(|| Recusa::erro_interno("destino sem diretório pai"))?;
        let tmp_local = dir.join(format!(".drive-{}.tmp", hex_aleatorio(6)?));
        let st_src = fs::symlink_metadata(origem).map_err(|e| {
            Recusa::erro_interno(format!("falha ao inspecionar origem da cópia: {e}"))
        })?;
        if st_src.file_type().is_symlink() || !st_src.is_file() {
            return Err(Recusa::entrada_invalida(
                "Origem da cópia no Drive recusada (link simbólico ou não-arquivo).",
            ));
        }
        if st_src.len() > self.opc.max_arquivo {
            return Err(Recusa::nova(
                413,
                format!(
                    "{rel} passa do limite de {}.",
                    tamanho_legivel(self.opc.max_arquivo)
                ),
            ));
        }
        let src = File::open(origem)
            .map_err(|e| Recusa::erro_interno(format!("falha ao abrir cópia da versão: {e}")))?;
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_local)
            .map_err(|e| Recusa::erro_interno(format!("falha ao criar temporário local: {e}")))?;
        let mut limitado = src.take(self.opc.max_arquivo.saturating_add(1));
        let mut buf = vec![0u8; CHUNK_COPIA];
        let mut total: u64 = 0;
        loop {
            let lidos = match limitado.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(dst);
                    let _ = fs::remove_file(&tmp_local);
                    return Err(Recusa::erro_interno(format!(
                        "falha ao copiar para atual/: {e}"
                    )));
                }
            };
            total = total.saturating_add(lidos as u64);
            if total > self.opc.max_arquivo {
                drop(dst);
                let _ = fs::remove_file(&tmp_local);
                return Err(Recusa::nova(
                    413,
                    format!(
                        "{rel} passa do limite de {}.",
                        tamanho_legivel(self.opc.max_arquivo)
                    ),
                ));
            }
            if let Err(e) = dst.write_all(&buf[..lidos]) {
                drop(dst);
                let _ = fs::remove_file(&tmp_local);
                return Err(Recusa::erro_interno(format!(
                    "falha ao copiar para atual/: {e}"
                )));
            }
        }
        drop(dst);
        if let Err(e) = definir_permissao(&tmp_local, 0o640) {
            let _ = fs::remove_file(&tmp_local);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_local, &destino) {
            let _ = fs::remove_file(&tmp_local);
            return Err(Recusa::erro_interno(format!(
                "falha ao publicar em {}: {e}",
                destino.display()
            )));
        }
        let st = fs::symlink_metadata(&destino)
            .map_err(|e| Recusa::erro_interno(format!("falha ao ler mtime: {e}")))?;
        Ok(mtime_ms_de(&st))
    }

    fn arquivo_da_versao(&self, id: i64, n: i64) -> Option<PathBuf> {
        let pasta = self.versoes.join(id.to_string());
        let prefixo = format!("{n}-");
        let entries = fs::read_dir(&pasta).ok()?;
        for ent in entries.flatten() {
            if let Some(nome) = ent.file_name().to_str()
                && nome.starts_with(&prefixo)
            {
                return Some(ent.path());
            }
        }
        None
    }

    fn tipo_do_conteudo(nome: &str, arquivo: &Path) -> Result<String, Recusa> {
        if let Some(m) = mime_drive_por_extensao(&extensao_de(nome)) {
            return Ok(m.to_owned());
        }
        let f = File::open(arquivo)
            .map_err(|e| Recusa::erro_interno(format!("falha ao inspecionar conteúdo: {e}")))?;
        let mut amostra = Vec::with_capacity(8192);
        f.take(8192)
            .read_to_end(&mut amostra)
            .map_err(|e| Recusa::erro_interno(format!("falha ao ler amostra: {e}")))?;
        Ok(if parece_texto(&amostra) {
            "text/plain".to_owned()
        } else {
            "application/octet-stream".to_owned()
        })
    }

    async fn contas(&self) -> Result<(i64, i64, i64, u64), Recusa> {
        let row = sqlx::query(
            "SELECT \
                COALESCE(SUM(CASE WHEN apagado_em = 0 THEN 1 ELSE 0 END), 0) AS arquivos, \
                COALESCE(SUM(CASE WHEN apagado_em > 0 THEN 1 ELSE 0 END), 0) AS lixeira, \
                COALESCE(MAX(atualizado_em), 0) AS atualizado_em, \
                COALESCE(SUM(CASE WHEN apagado_em = 0 THEN tamanho ELSE 0 END), 0) AS vivos \
             FROM drive_arquivos WHERE versao > 0",
        )
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao contabilizar Drive: {e}")))?;

        let arquivos: i64 = row
            .try_get("arquivos")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let lixeira: i64 = row
            .try_get("lixeira")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let atualizado_em: i64 = row
            .try_get("atualizado_em")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let vivos: i64 = row
            .try_get("vivos")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let vers_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(tamanho), 0) FROM drive_versoes WHERE guardada = 1",
        )
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao somar versões: {e}")))?;

        let bytes = u64::try_from(vivos.max(0)).unwrap_or(0)
            + u64::try_from(vers_bytes.max(0)).unwrap_or(0);
        Ok((arquivos, lixeira, atualizado_em, bytes))
    }

    async fn conferir_espaco(&self, a_mais: u64) -> Result<(), Recusa> {
        let (_, _, _, bytes) = self.contas().await?;
        if bytes.saturating_add(a_mais) > self.opc.limite_bytes {
            return Err(Recusa::nova(
                413,
                format!(
                    "O Drive está cheio: {} de {}, e isto pede mais {}. A lixeira esvazia sozinha em {DIAS_LIXEIRA} dias.",
                    tamanho_legivel(bytes),
                    tamanho_legivel(self.opc.limite_bytes),
                    tamanho_legivel(a_mais)
                ),
            ));
        }
        Ok(())
    }

    async fn vivo_em(&self, rel: &str) -> Result<Option<LinhaArquivo>, Recusa> {
        let row = sqlx::query(
            "SELECT id, caminho, versao, tamanho, sha, tipo, mtime_ms, apagado_em, criado_em, atualizado_em \
             FROM drive_arquivos WHERE caminho = ? AND apagado_em = 0",
        )
        .bind(rel)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        row.as_ref().map(linha_de_row).transpose()
    }

    async fn um_arquivo(&self, id: i64) -> Result<LinhaArquivo, Recusa> {
        let row = sqlx::query(
            "SELECT id, caminho, versao, tamanho, sha, tipo, mtime_ms, apagado_em, criado_em, atualizado_em \
             FROM drive_arquivos WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let Some(r) = row else {
            return Err(Recusa::nao_encontrado("Arquivo não encontrado no Drive."));
        };
        let a = linha_de_row(&r)?;
        if a.versao == 0 {
            return Err(Recusa::nao_encontrado("Arquivo não encontrado no Drive."));
        }
        Ok(a)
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
        .bind(cortar_chars(detalhe, 300, true))
        .bind(agora_ms)
        .execute(&self.pool_eventos)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao gravar registro do Drive: {e}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn nova_versao(
        &self,
        linha_opt: Option<LinhaArquivo>,
        rel: &str,
        enc: Encenado,
        quem: &QuemDrive,
        nota: &str,
        restaurada_de: Option<i64>,
        na_pasta_mtime: Option<i64>,
        acao: &str,
        area_nova: Option<&str>,
        agora_ms: i64,
    ) -> Result<LinhaArquivo, Recusa> {
        let nome = nome_de(rel);
        let nascendo = linha_opt.is_none();
        let mut copia_criada: Option<PathBuf> = None;
        let mut linha_criada_id: Option<i64> = None;
        let mut registrada = false;

        let res: Result<LinhaArquivo, Recusa> = async {
            let a = if let Some(l) = linha_opt {
                l
            } else {
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO drive_arquivos (caminho, area_id, criado_por, criado_em, atualizado_em) \
                     VALUES (?, ?, ?, ?, ?) RETURNING id",
                )
                .bind(rel)
                .bind(area_nova)
                .bind(&quem.email)
                .bind(agora_ms)
                .bind(agora_ms)
                .fetch_one(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao criar drive_arquivos: {e}")))?;
                linha_criada_id = Some(id);
                LinhaArquivo {
                    id,
                    caminho: rel.to_owned(),
                    versao: 0,
                    tamanho: 0,
                    sha: String::new(),
                    tipo: "application/octet-stream".to_owned(),
                    mtime_ms: 0,
                    apagado_em: 0,
                    criado_em: agora_ms,
                }
            };

            let ult: i64 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(n), 0) FROM drive_versoes WHERE arquivo_id = ?",
            )
            .bind(a.id)
            .fetch_one(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let n = a.versao.max(ult) + 1;

            let pasta_v = self.versoes.join(a.id.to_string());
            garantir_dir_seguro(&pasta_v, 0o750)?;
            let pref = format!("{n}-");
            if let Ok(ents) = fs::read_dir(&pasta_v) {
                for ent in ents.flatten() {
                    if ent.file_name().to_str().is_some_and(|s| s.starts_with(&pref)) {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
            let copia = pasta_v.join(nome_de_versao(n, nome));
            definir_permissao(&enc.tmp, 0o444)?;
            fs::rename(&enc.tmp, &copia)
                .map_err(|e| Recusa::erro_interno(format!("falha ao gravar versão: {e}")))?;
            copia_criada = Some(copia.clone());

            let mtime_ms = match na_pasta_mtime {
                Some(m) => m,
                None => self.por_em_atual(&copia, rel)?,
            };
            let tipo = Self::tipo_do_conteudo(nome, &copia)?;

            let mut tx = self
                .pool_nucleo
                .begin()
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao iniciar transação: {e}")))?;

            sqlx::query(
                "INSERT INTO drive_versoes \
                 (arquivo_id, n, sha, tamanho, via, autor, funcionario_id, conversa_id, nota, restaurada_de, guardada, criado_em) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
            )
            .bind(a.id)
            .bind(n)
            .bind(&enc.sha)
            .bind(enc.tamanho as i64)
            .bind(quem.via.as_str())
            .bind(&quem.email)
            .bind(quem.funcionario_id)
            .bind(quem.conversa_id)
            .bind(nota)
            .bind(restaurada_de)
            .bind(agora_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao registrar versão: {e}")))?;

            sqlx::query(
                "UPDATE drive_arquivos SET versao = ?, tamanho = ?, sha = ?, tipo = ?, mtime_ms = ?, atualizado_em = ? WHERE id = ?",
            )
            .bind(n)
            .bind(enc.tamanho as i64)
            .bind(&enc.sha)
            .bind(&tipo)
            .bind(mtime_ms)
            .bind(agora_ms)
            .bind(a.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(format!("falha ao atualizar drive_arquivos: {e}")))?;

            // Podar cópias além do teto de versões guardadas dentro da mesma transação
            let demais: Vec<i64> = sqlx::query_scalar(
                "SELECT n FROM drive_versoes WHERE arquivo_id = ? AND guardada = 1 \
                 ORDER BY n DESC LIMIT 1000 OFFSET ?",
            )
            .bind(a.id)
            .bind(self.opc.max_versoes)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            for &v_n in &demais {
                sqlx::query(
                    "UPDATE drive_versoes SET guardada = 0 WHERE arquivo_id = ? AND n = ?",
                )
                .bind(a.id)
                .bind(v_n)
                .execute(&mut *tx)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            }

            tx.commit()
                .await
                .map_err(|e| Recusa::erro_interno(format!("falha ao confirmar versão: {e}")))?;
            registrada = true;

            for v_n in demais {
                if let Some(arq_v) = self.arquivo_da_versao(a.id, v_n) {
                    let _ = fs::remove_file(arq_v);
                }
            }

            *self.mudou_em.lock().await = agora_ms;
            let detalhe = match restaurada_de {
                Some(r) => format!("{rel} (da v{r})"),
                None => rel.to_owned(),
            };
            self.anotar(
                &quem.email,
                quem.via.as_str(),
                acao,
                &a.id.to_string(),
                &detalhe,
                agora_ms,
            )
            .await?;

            if !quem.email.is_empty()
                && let Some(ref evs) = self.eventos
            {
                let _ = evs
                    .emitir(
                        &quem.email,
                        "drive.salvo",
                        &serde_json::json!({
                            "arquivo": a.id,
                            "caminho": rel,
                            "pasta": pasta_de(rel),
                            "nome": nome,
                            "versao": n,
                            "via": quem.via.as_str(),
                        }),
                        quem.conversa_id,
                        OrigemEvento::App,
                        agora_ms,
                    )
                    .await;
            }

            Ok(LinhaArquivo {
                versao: n,
                tamanho: enc.tamanho,
                sha: enc.sha.clone(),
                tipo,
                mtime_ms,
                ..a
            })
        }
        .await;

        if res.is_err() {
            let _ = fs::remove_file(&enc.tmp);
            if !registrada {
                if let Some(c) = copia_criada {
                    let _ = fs::remove_file(c);
                }
                if nascendo && let Some(id_novo) = linha_criada_id {
                    let _ = sqlx::query("DELETE FROM drive_arquivos WHERE id = ? AND versao = 0")
                        .bind(id_novo)
                        .execute(&self.pool_nucleo)
                        .await;
                }
            }
        }
        res
    }

    async fn email_do_uid(&self, uid: u32) -> String {
        sqlx::query_scalar::<_, String>(
            "SELECT email FROM pessoas WHERE uid = ? ORDER BY visto_em DESC LIMIT 1",
        )
        .bind(i64::from(uid))
        .fetch_optional(&self.pool_nucleo)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    async fn conferir_interno(
        &self,
        rel: &str,
        linha_opt: Option<Option<LinhaArquivo>>,
        quem_opt: Option<&QuemDrive>,
        nota: &str,
        assentado: bool,
        area_nova: Option<&str>,
        agora_ms: i64,
    ) -> Result<(&'static str, Option<LinhaArquivo>), Recusa> {
        let linha = match linha_opt {
            Some(l) => l,
            None => self.vivo_em(rel).await?,
        };
        let Some(st) = self.arquivo_em_atual(rel)? else {
            return Ok(("sumiu", linha));
        };
        if st.len() > self.opc.max_arquivo {
            return Ok(("grande", linha));
        }
        let st_mtime = mtime_ms_de(&st);
        if let Some(ref l) = linha
            && st.len() == l.tamanho
            && st_mtime == l.mtime_ms
        {
            return Ok(("nada", linha));
        }
        if assentado && (agora_ms - st_mtime).abs() < ASSENTADA_MS {
            return Ok(("espera", linha));
        }
        let (enc, st_copia, mudou) = match self.copiar_com_sha(&self.no_disco(rel)) {
            Ok(v) => v,
            Err(e) if e.status == 404 => return Ok(("sumiu", linha)),
            Err(e) if e.status == 409 => return Ok(("ilegivel", linha)),
            Err(e) if e.status == 413 => return Ok(("grande", linha)),
            Err(e) => return Err(e),
        };
        if mudou {
            let _ = fs::remove_file(&enc.tmp);
            return Ok(("espera", linha));
        }
        let mtime_copia = mtime_ms_de(&st_copia);
        if let Some(mut l) = linha.clone()
            && enc.sha == l.sha
        {
            let _ = fs::remove_file(&enc.tmp);
            sqlx::query("UPDATE drive_arquivos SET mtime_ms = ?, tamanho = ? WHERE id = ?")
                .bind(mtime_copia)
                .bind(enc.tamanho as i64)
                .bind(l.id)
                .execute(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            l.mtime_ms = mtime_copia;
            l.tamanho = enc.tamanho;
            return Ok(("igual", Some(l)));
        }
        let quem_efetivo = match quem_opt {
            Some(q) => q.clone(),
            None => {
                #[cfg(unix)]
                let email = {
                    use std::os::unix::fs::MetadataExt;
                    self.email_do_uid(st_copia.uid()).await
                };
                #[cfg(not(unix))]
                let email = String::new();
                QuemDrive {
                    email,
                    via: ViaDrive::Pasta,
                    funcionario_id: None,
                    conversa_id: None,
                }
            }
        };
        let nova = self
            .nova_versao(
                linha,
                rel,
                enc,
                &quem_efetivo,
                nota,
                None,
                Some(mtime_copia),
                "drive-salvar",
                area_nova,
                agora_ms,
            )
            .await?;
        Ok(("versao", Some(nova)))
    }

    async fn em_dia(
        &self,
        rel: &str,
        linha_opt: Option<Option<LinhaArquivo>>,
        area_nova: Option<&str>,
        agora_ms: i64,
    ) -> Result<(Option<LinhaArquivo>, bool), Recusa> {
        let (feito, linha) = self
            .conferir_interno(rel, linha_opt, None, "", false, area_nova, agora_ms)
            .await?;
        match feito {
            "grande" => Err(Recusa::conflito(format!(
                "O que está em {rel} na pasta do Drive tem mais de {} e não dá pra guardar como versão.",
                tamanho_legivel(self.opc.max_arquivo)
            ))),
            "ilegivel" => Err(Recusa::conflito(format!(
                "Sem permissão de leitura em {rel}."
            ))),
            "espera" => Err(Recusa::conflito(format!(
                "{rel} está sendo escrito por fora agora. Tente de novo em instantes."
            ))),
            _ => Ok((linha, feito != "sumiu")),
        }
    }

    /// Salva arquivo a partir de qualquer `Read` em streaming (zero alocação total em RAM).
    ///
    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área, para o `servico` seguir compilando até as rotas
    /// passarem o chamador. Roda como rotina interna: arquivo existente fica na área dele; arquivo
    /// novo vai para a área padrão. Pedido de pessoa usa [`Self::salvar_stream_na_area`].
    #[allow(clippy::too_many_arguments)]
    pub async fn salvar_stream<R: Read>(
        &self,
        quem: &QuemDrive,
        caminho_cru: &str,
        leitor: R,
        nota: &str,
        base: Option<i64>,
        permitir_vazio: bool,
        agora_ms: i64,
    ) -> Result<ResultadoSalvar, Recusa> {
        self.salvar_stream_interno(
            AlvoArea::Padrao,
            quem,
            caminho_cru,
            leitor,
            nota,
            base,
            permitir_vazio,
            agora_ms,
        )
        .await
    }

    /// Salva na área `area_id`, que o chamador tem de poder escrever. Caminho já ocupado por arquivo
    /// de outra área é recusado (o caminho do Drive é um só para todas as áreas).
    #[allow(clippy::too_many_arguments)]
    pub async fn salvar_stream_na_area<R: Read>(
        &self,
        ch: &ChamadorArea,
        area_id: &str,
        quem: &QuemDrive,
        caminho_cru: &str,
        leitor: R,
        nota: &str,
        base: Option<i64>,
        permitir_vazio: bool,
        agora_ms: i64,
    ) -> Result<ResultadoSalvar, Recusa> {
        autorizar_area_pool(&self.pool_nucleo, ch, area_id, true).await?;
        self.salvar_stream_interno(
            AlvoArea::Explicita(area_id.trim().to_owned()),
            quem,
            caminho_cru,
            leitor,
            nota,
            base,
            permitir_vazio,
            agora_ms,
        )
        .await
    }

    /// [`Self::salvar_stream_na_area`] a partir de bytes.
    #[allow(clippy::too_many_arguments)]
    pub async fn salvar_bytes_na_area(
        &self,
        ch: &ChamadorArea,
        area_id: &str,
        quem: &QuemDrive,
        caminho_cru: &str,
        conteudo: &[u8],
        nota: &str,
        base: Option<i64>,
        agora_ms: i64,
    ) -> Result<ResultadoSalvar, Recusa> {
        self.salvar_stream_na_area(
            ch,
            area_id,
            quem,
            caminho_cru,
            conteudo,
            nota,
            base,
            true,
            agora_ms,
        )
        .await
    }

    /// Área da linha `drive_arquivos` (`None` = linha sem área).
    pub async fn area_do_arquivo(&self, id: i64) -> Result<Option<String>, Recusa> {
        sqlx::query_scalar::<_, Option<String>>("SELECT area_id FROM drive_arquivos WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))
            .map(Option::flatten)
    }

    /// Confere acesso ao arquivo `id` pela área dele (rotina interna passa sempre).
    async fn autorizar_arquivo(
        &self,
        ch: &ChamadorArea,
        id: i64,
        exige_escrita: bool,
    ) -> Result<(), Recusa> {
        if matches!(ch, ChamadorArea::Sistema) {
            return Ok(());
        }
        let area = self.area_do_arquivo(id).await?;
        autorizar_objeto_pool(
            &self.pool_nucleo,
            ch,
            area.as_deref(),
            exige_escrita,
            "Arquivo não encontrado no Drive.",
        )
        .await
    }

    /// Recusa conta sem nenhuma área legível (fail-closed) e devolve as que ela lê.
    async fn legiveis_ou_recusa(&self, ch: &ChamadorArea) -> Result<AreasLegiveis, Recusa> {
        let legiveis = areas_legiveis_pool(&self.pool_nucleo, ch).await?;
        if legiveis.vazia() {
            return Err(Recusa::proibido(
                "Esta conta não tem acesso a nenhuma área: o Drive fica fechado.",
            ));
        }
        Ok(legiveis)
    }

    /// Área que uma escrita em `rel` usa se criar linha nova, conferindo que linha viva no mesmo
    /// caminho é da área pedida (chamar com a `fila` travada).
    async fn area_da_escrita(&self, rel: &str, alvo: &AlvoArea) -> Result<Option<String>, Recusa> {
        if let Some(l) = self.vivo_em(rel).await? {
            let area = self.area_do_arquivo(l.id).await?;
            if let AlvoArea::Explicita(a) = alvo
                && area.as_deref() != Some(a.as_str())
            {
                return Err(Recusa::conflito(format!(
                    "O caminho {rel} já está em uso no Drive por outra área. Escolha outro nome."
                )));
            }
            return Ok(area);
        }
        match alvo {
            AlvoArea::Explicita(a) => Ok(Some(a.clone())),
            AlvoArea::Padrao => area_padrao_pool(&self.pool_nucleo).await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn salvar_stream_interno<R: Read>(
        &self,
        alvo: AlvoArea,
        quem: &QuemDrive,
        caminho_cru: &str,
        leitor: R,
        nota: &str,
        base: Option<i64>,
        permitir_vazio: bool,
        agora_ms: i64,
    ) -> Result<ResultadoSalvar, Recusa> {
        let rel = self.caminho_do_drive(caminho_cru)?;
        let enc = self.encenar_stream(leitor, nome_de(&rel), permitir_vazio)?;
        let _guard = self.fila.lock().await;
        let tmp_guard = enc.tmp.clone();
        let res: Result<ResultadoSalvar, Recusa> = async {
            let area_nova = self.area_da_escrita(&rel, &alvo).await?;
            if let Ok(m) = fs::symlink_metadata(self.no_disco(&rel)) {
                if m.file_type().is_symlink() {
                    return Err(Recusa::conflito(format!(
                        "{rel} é um link simbólico e não pode ser sobrescrito pelo Drive."
                    )));
                }
                if m.is_dir() {
                    return Err(Recusa::conflito(format!(
                        "{rel} é uma pasta: dê um nome de arquivo dentro dela."
                    )));
                }
            }
            let (linha, na_pasta) = self
                .em_dia(&rel, None, area_nova.as_deref(), agora_ms)
                .await?;
            if base == Some(0) && linha.is_some() {
                return Err(Recusa::conflito(format!(
                    "Já existe um arquivo em {rel}. Abra ele pra editar, ou escolha outro nome."
                )));
            }
            if let Some(b) = base.filter(|&v| v > 0)
                && linha.as_ref().map(|l| l.versao) != Some(b)
            {
                return Err(Recusa::conflito(match linha {
                    Some(l) => format!(
                        "{rel} mudou enquanto tu editava: agora está na versão {}.",
                        l.versao
                    ),
                    None => format!(
                        "{rel} não existe mais (foi apagado ou movido enquanto tu editava)."
                    ),
                }));
            }
            if let Some(ref l) = linha
                && l.sha == enc.sha
            {
                if na_pasta {
                    let _ = fs::remove_file(&enc.tmp);
                    return Ok(ResultadoSalvar {
                        id: l.id,
                        caminho: rel,
                        versao: l.versao,
                        tamanho: l.tamanho,
                        igual: true,
                    });
                }
                let mtime_ms = self.por_em_atual(&enc.tmp, &rel)?;
                let _ = fs::remove_file(&enc.tmp);
                sqlx::query("UPDATE drive_arquivos SET mtime_ms = ? WHERE id = ?")
                    .bind(mtime_ms)
                    .bind(l.id)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                return Ok(ResultadoSalvar {
                    id: l.id,
                    caminho: rel,
                    versao: l.versao,
                    tamanho: l.tamanho,
                    igual: true,
                });
            }
            let cresc = (2 * enc.tamanho).saturating_sub(linha.as_ref().map_or(0, |l| l.tamanho));
            self.conferir_espaco(cresc).await?;
            let pronto = self
                .nova_versao(
                    linha,
                    &rel,
                    enc,
                    quem,
                    nota,
                    None,
                    None,
                    "drive-salvar",
                    area_nova.as_deref(),
                    agora_ms,
                )
                .await?;
            Ok(ResultadoSalvar {
                id: pronto.id,
                caminho: rel,
                versao: pronto.versao,
                tamanho: pronto.tamanho,
                igual: false,
            })
        }
        .await;
        if res.is_err() {
            let _ = fs::remove_file(&tmp_guard);
        }
        res
    }

    pub async fn salvar_bytes(
        &self,
        quem: &QuemDrive,
        caminho_cru: &str,
        conteudo: &[u8],
        nota: &str,
        base: Option<i64>,
        agora_ms: i64,
    ) -> Result<ResultadoSalvar, Recusa> {
        self.salvar_stream(quem, caminho_cru, conteudo, nota, base, true, agora_ms)
            .await
    }

    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área (rotina interna; arquivo novo vai para a área
    /// padrão). Pedido de pessoa usa [`Self::registrar_na_area`].
    pub async fn registrar(
        &self,
        quem: &QuemDrive,
        caminho_cru: &str,
        nota: &str,
        agora_ms: i64,
    ) -> Result<ResultadoRegistrar, Recusa> {
        self.registrar_interno(AlvoArea::Padrao, quem, caminho_cru, nota, agora_ms)
            .await
    }

    /// Registra o que está em `caminho` como versão na área `area_id` (escrita exigida).
    pub async fn registrar_na_area(
        &self,
        ch: &ChamadorArea,
        area_id: &str,
        quem: &QuemDrive,
        caminho_cru: &str,
        nota: &str,
        agora_ms: i64,
    ) -> Result<ResultadoRegistrar, Recusa> {
        autorizar_area_pool(&self.pool_nucleo, ch, area_id, true).await?;
        self.registrar_interno(
            AlvoArea::Explicita(area_id.trim().to_owned()),
            quem,
            caminho_cru,
            nota,
            agora_ms,
        )
        .await
    }

    async fn registrar_interno(
        &self,
        alvo: AlvoArea,
        quem: &QuemDrive,
        caminho_cru: &str,
        nota: &str,
        agora_ms: i64,
    ) -> Result<ResultadoRegistrar, Recusa> {
        let _guard = self.fila.lock().await;
        let rel = self.caminho_do_drive(caminho_cru)?;
        let area_nova = self.area_da_escrita(&rel, &alvo).await?;
        let (feito, linha) = self
            .conferir_interno(
                &rel,
                None,
                Some(quem),
                nota,
                false,
                area_nova.as_deref(),
                agora_ms,
            )
            .await?;
        match feito {
            "sumiu" => {
                return Err(Recusa::nao_encontrado(format!(
                    "Não achei {}. Grave o arquivo lá antes de registrar.",
                    self.no_disco(&rel).display()
                )));
            }
            "grande" => {
                return Err(Recusa::nova(
                    413,
                    format!(
                        "{rel} passa de {}: o Drive não guarda arquivo desse tamanho.",
                        tamanho_legivel(self.opc.max_arquivo)
                    ),
                ));
            }
            "ilegivel" => {
                return Err(Recusa::conflito(format!(
                    "O app não consegue ler {}.",
                    self.no_disco(&rel).display()
                )));
            }
            "espera" => {
                return Err(Recusa::conflito(format!(
                    "{rel} ainda estava sendo escrito. Termine de gravar e registre de novo."
                )));
            }
            _ => {}
        }
        let a = linha.ok_or_else(|| Recusa::erro_interno("linha ausente após conferir"))?;
        if feito == "versao" {
            return Ok(ResultadoRegistrar {
                id: a.id,
                caminho: a.caminho,
                versao: a.versao,
                tamanho: a.tamanho,
                igual: false,
                adotada: false,
            });
        }
        let row = sqlx::query(
            "SELECT id, via, autor, criado_em FROM drive_versoes WHERE arquivo_id = ? AND n = ?",
        )
        .bind(a.id)
        .bind(a.versao)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut adotada = false;
        if let Some(v) = row {
            let vid: i64 = v
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let via: String = v
                .try_get("via")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let autor: String = v
                .try_get("autor")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let criado_em: i64 = v
                .try_get("criado_em")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if via == "pasta"
                && quem.via != ViaDrive::Pasta
                && (autor.is_empty() || autor == quem.email)
                && agora_ms - criado_em < 15 * 60_000
            {
                if nota.is_empty() {
                    sqlx::query(
                        "UPDATE drive_versoes SET via = ?, autor = ?, funcionario_id = ?, conversa_id = ? WHERE id = ?",
                    )
                    .bind(quem.via.as_str())
                    .bind(&quem.email)
                    .bind(quem.funcionario_id)
                    .bind(quem.conversa_id)
                    .bind(vid)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                } else {
                    sqlx::query(
                        "UPDATE drive_versoes SET via = ?, autor = ?, funcionario_id = ?, conversa_id = ?, nota = ? WHERE id = ?",
                    )
                    .bind(quem.via.as_str())
                    .bind(&quem.email)
                    .bind(quem.funcionario_id)
                    .bind(quem.conversa_id)
                    .bind(nota)
                    .bind(vid)
                    .execute(&self.pool_nucleo)
                    .await
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                }
                self.anotar(
                    &quem.email,
                    quem.via.as_str(),
                    "drive-registrar",
                    &a.id.to_string(),
                    &a.caminho,
                    agora_ms,
                )
                .await?;
                *self.mudou_em.lock().await = agora_ms;
                adotada = true;
            }
        }
        Ok(ResultadoRegistrar {
            id: a.id,
            caminho: a.caminho,
            versao: a.versao,
            tamanho: a.tamanho,
            igual: !adotada,
            adotada,
        })
    }

    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área (rotina interna). Pedido de pessoa usa
    /// [`Self::restaurar_na_area`].
    pub async fn restaurar(
        &self,
        quem: &QuemDrive,
        id: i64,
        versao: i64,
        nota: &str,
        agora_ms: i64,
    ) -> Result<ResultadoRestaurar, Recusa> {
        self.restaurar_interno(&ChamadorArea::Sistema, quem, id, versao, nota, agora_ms)
            .await
    }

    /// Restaura a versão `versao` do arquivo `id` (escrita na área do arquivo).
    pub async fn restaurar_na_area(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        versao: i64,
        nota: &str,
        agora_ms: i64,
    ) -> Result<ResultadoRestaurar, Recusa> {
        self.restaurar_interno(ch, quem, id, versao, nota, agora_ms)
            .await
    }

    async fn restaurar_interno(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        versao: i64,
        nota: &str,
        agora_ms: i64,
    ) -> Result<ResultadoRestaurar, Recusa> {
        let _guard = self.fila.lock().await;
        let a0 = self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, true).await?;
        if a0.apagado_em > 0 {
            return Err(Recusa::conflito(format!(
                "{} está na lixeira: recupere antes.",
                a0.caminho
            )));
        }
        let a = self
            .em_dia(&a0.caminho, Some(Some(a0.clone())), None, agora_ms)
            .await?
            .0
            .unwrap_or(a0);
        if versao == a.versao {
            return Err(Recusa::conflito(format!(
                "A versão {versao} já é a atual de {}.",
                a.caminho
            )));
        }
        let row = sqlx::query(
            "SELECT sha, tamanho, guardada FROM drive_versoes WHERE arquivo_id = ? AND n = ?",
        )
        .bind(id)
        .bind(versao)
        .fetch_optional(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let Some(v) = row else {
            return Err(Recusa::nao_encontrado(format!(
                "{} não tem a versão {versao}.",
                a.caminho
            )));
        };
        let v_sha: String = v
            .try_get("sha")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let v_tam_i: i64 = v
            .try_get("tamanho")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let v_tam = u64::try_from(v_tam_i.max(0)).unwrap_or(0);
        let guardada: bool = v
            .try_get("guardada")
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let origem = if guardada {
            self.arquivo_da_versao(id, versao)
        } else {
            None
        };
        let Some(arq_orig) = origem else {
            return Err(Recusa::nova(
                410,
                format!(
                    "A versão {versao} de {} não está mais guardada (o Drive guarda as {} últimas): ficou só o registro.",
                    a.caminho, self.opc.max_versoes
                ),
            ));
        };
        if v_sha == a.sha {
            return Ok(ResultadoRestaurar {
                id,
                caminho: a.caminho,
                versao: a.versao,
                de: versao,
                igual: true,
            });
        }
        self.conferir_espaco((2 * v_tam).saturating_sub(a.tamanho))
            .await?;
        let (enc, _, _) = self.copiar_com_sha(&arq_orig)?;
        let rel = a.caminho.clone();
        let novo = self
            .nova_versao(
                Some(a),
                &rel,
                enc,
                quem,
                nota,
                Some(versao),
                None,
                "drive-restaurar",
                None,
                agora_ms,
            )
            .await?;
        Ok(ResultadoRestaurar {
            id,
            caminho: novo.caminho,
            versao: novo.versao,
            de: versao,
            igual: false,
        })
    }

    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área (rotina interna). Pedido de pessoa usa
    /// [`Self::mover_na_area`].
    pub async fn mover(
        &self,
        quem: &QuemDrive,
        id: i64,
        novo_cru: &str,
        agora_ms: i64,
    ) -> Result<ResultadoMover, Recusa> {
        self.mover_interno(&ChamadorArea::Sistema, quem, id, novo_cru, agora_ms)
            .await
    }

    /// Move o arquivo `id` (escrita na área dele; o arquivo continua na mesma área).
    pub async fn mover_na_area(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        novo_cru: &str,
        agora_ms: i64,
    ) -> Result<ResultadoMover, Recusa> {
        self.mover_interno(ch, quem, id, novo_cru, agora_ms).await
    }

    async fn mover_interno(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        novo_cru: &str,
        agora_ms: i64,
    ) -> Result<ResultadoMover, Recusa> {
        let _guard = self.fila.lock().await;
        let a0 = self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, true).await?;
        if a0.apagado_em > 0 {
            return Err(Recusa::conflito(format!(
                "{} está na lixeira: recupere antes.",
                a0.caminho
            )));
        }
        let rel = self.caminho_do_drive(novo_cru)?;
        if rel == a0.caminho {
            return Err(Recusa::conflito("É o mesmo caminho: nada a mover."));
        }
        let (linha_opt, na_pasta) = self
            .em_dia(&a0.caminho, Some(Some(a0.clone())), None, agora_ms)
            .await?;
        let a = linha_opt.unwrap_or(a0);
        if !na_pasta {
            return Err(Recusa::conflito(format!(
                "{} não está mais na pasta do Drive.",
                a.caminho
            )));
        }
        if self.vivo_em(&rel).await?.is_some() || fs::symlink_metadata(self.no_disco(&rel)).is_ok()
        {
            return Err(Recusa::conflito(format!(
                "Já existe {rel}. Escolha outro nome, ou mova (ou apague) o que está lá antes."
            )));
        }
        self.criar_pastas(pasta_de(&rel))?;
        fs::rename(self.no_disco(&a.caminho), self.no_disco(&rel))
            .map_err(|e| Recusa::erro_interno(format!("falha ao mover arquivo: {e}")))?;
        let tipo = match self.arquivo_da_versao(a.id, a.versao) {
            Some(copia) => Self::tipo_do_conteudo(nome_de(&rel), &copia)?,
            None => a.tipo.clone(),
        };
        sqlx::query(
            "UPDATE drive_arquivos SET caminho = ?, tipo = ?, atualizado_em = ? WHERE id = ?",
        )
        .bind(&rel)
        .bind(&tipo)
        .bind(agora_ms)
        .bind(a.id)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        *self.mudou_em.lock().await = agora_ms;
        self.anotar(
            &quem.email,
            quem.via.as_str(),
            "drive-mover",
            &a.id.to_string(),
            &format!("{} → {rel}", a.caminho),
            agora_ms,
        )
        .await?;
        Ok(ResultadoMover {
            id,
            de: a.caminho,
            caminho: rel,
        })
    }

    async fn para_lixeira(&self, a: &LinhaArquivo, agora_ms: i64) -> Result<(), Recusa> {
        let ult: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(apagado_em), 0) FROM drive_arquivos WHERE caminho = ?",
        )
        .bind(&a.caminho)
        .fetch_one(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let marca = agora_ms.max(ult + 1);
        sqlx::query("UPDATE drive_arquivos SET apagado_em = ?, atualizado_em = ? WHERE id = ?")
            .bind(marca)
            .bind(agora_ms)
            .bind(a.id)
            .execute(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        *self.mudou_em.lock().await = agora_ms;
        Ok(())
    }

    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área (rotina interna). Pedido de pessoa usa
    /// [`Self::apagar_na_area`].
    pub async fn apagar(
        &self,
        quem: &QuemDrive,
        id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoApagar, Recusa> {
        self.apagar_interno(&ChamadorArea::Sistema, quem, id, agora_ms)
            .await
    }

    /// Manda o arquivo `id` para a lixeira (escrita na área dele).
    pub async fn apagar_na_area(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoApagar, Recusa> {
        self.apagar_interno(ch, quem, id, agora_ms).await
    }

    async fn apagar_interno(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoApagar, Recusa> {
        let _guard = self.fila.lock().await;
        let a0 = self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, true).await?;
        if a0.apagado_em > 0 {
            return Err(Recusa::conflito(format!(
                "{} já está na lixeira.",
                a0.caminho
            )));
        }
        let (linha_opt, na_pasta) = self
            .em_dia(&a0.caminho, Some(Some(a0.clone())), None, agora_ms)
            .await?;
        let a = linha_opt.unwrap_or(a0);
        if na_pasta {
            fs::remove_file(self.no_disco(&a.caminho))
                .map_err(|e| Recusa::erro_interno(format!("falha ao remover de atual/: {e}")))?;
        }
        self.para_lixeira(&a, agora_ms).await?;
        self.anotar(
            &quem.email,
            quem.via.as_str(),
            "drive-apagar",
            &a.id.to_string(),
            &a.caminho,
            agora_ms,
        )
        .await?;
        Ok(ResultadoApagar {
            id,
            caminho: a.caminho,
            versao: a.versao,
        })
    }

    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área (rotina interna). Pedido de pessoa usa
    /// [`Self::recuperar_na_area`].
    pub async fn recuperar(
        &self,
        quem: &QuemDrive,
        id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoApagar, Recusa> {
        self.recuperar_interno(&ChamadorArea::Sistema, quem, id, agora_ms)
            .await
    }

    /// Tira o arquivo `id` da lixeira (escrita na área dele).
    pub async fn recuperar_na_area(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoApagar, Recusa> {
        self.recuperar_interno(ch, quem, id, agora_ms).await
    }

    async fn recuperar_interno(
        &self,
        ch: &ChamadorArea,
        quem: &QuemDrive,
        id: i64,
        agora_ms: i64,
    ) -> Result<ResultadoApagar, Recusa> {
        let _guard = self.fila.lock().await;
        let a = self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, true).await?;
        if a.apagado_em == 0 {
            return Err(Recusa::conflito(format!(
                "{} não está na lixeira.",
                a.caminho
            )));
        }
        if self.vivo_em(&a.caminho).await?.is_some()
            || fs::symlink_metadata(self.no_disco(&a.caminho)).is_ok()
        {
            return Err(Recusa::conflito(format!(
                "Já existe um arquivo em {}. Mova ou apague o que está lá antes de recuperar este.",
                a.caminho
            )));
        }
        let Some(origem) = self.arquivo_da_versao(a.id, a.versao) else {
            return Err(Recusa::nova(
                410,
                format!(
                    "A cópia da última versão de {} não está mais no servidor.",
                    a.caminho
                ),
            ));
        };
        let mtime_ms = self.por_em_atual(&origem, &a.caminho)?;
        sqlx::query(
            "UPDATE drive_arquivos SET apagado_em = 0, mtime_ms = ?, atualizado_em = ? WHERE id = ?",
        )
        .bind(mtime_ms)
        .bind(agora_ms)
        .bind(a.id)
        .execute(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        *self.mudou_em.lock().await = agora_ms;
        self.anotar(
            &quem.email,
            quem.via.as_str(),
            "drive-recuperar",
            &a.id.to_string(),
            &a.caminho,
            agora_ms,
        )
        .await?;
        Ok(ResultadoApagar {
            id,
            caminho: a.caminho,
            versao: a.versao,
        })
    }

    /// Cria pasta no Drive (pasta não tem área: o que dá área é o arquivo dentro dela).
    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área. Pedido de pessoa usa
    /// [`Self::criar_pasta_na_area`].
    pub async fn criar_pasta(
        &self,
        quem: &QuemDrive,
        caminho_cru: &str,
        agora_ms: i64,
    ) -> Result<ResultadoPasta, Recusa> {
        self.criar_pasta_interno(quem, caminho_cru, agora_ms).await
    }

    /// Cria pasta exigindo escrita na área `area_id` (onde a pessoa vai pôr os arquivos).
    pub async fn criar_pasta_na_area(
        &self,
        ch: &ChamadorArea,
        area_id: &str,
        quem: &QuemDrive,
        caminho_cru: &str,
        agora_ms: i64,
    ) -> Result<ResultadoPasta, Recusa> {
        autorizar_area_pool(&self.pool_nucleo, ch, area_id, true).await?;
        self.criar_pasta_interno(quem, caminho_cru, agora_ms).await
    }

    async fn criar_pasta_interno(
        &self,
        quem: &QuemDrive,
        caminho_cru: &str,
        agora_ms: i64,
    ) -> Result<ResultadoPasta, Recusa> {
        let _guard = self.fila.lock().await;
        let rel = self.caminho_do_drive(caminho_cru)?;
        let existia = fs::symlink_metadata(self.no_disco(&rel))
            .map(|m| !m.file_type().is_symlink() && m.is_dir())
            .unwrap_or(false);
        self.criar_pastas(&rel)?;
        if !existia {
            *self.mudou_em.lock().await = agora_ms;
            self.anotar(
                &quem.email,
                quem.via.as_str(),
                "drive-pasta",
                "",
                &rel,
                agora_ms,
            )
            .await?;
        }
        Ok(ResultadoPasta {
            caminho: rel,
            existia,
        })
    }

    /// Varre `atual/` contra `drive_arquivos`, registrando arquivos novos/modificados por fora
    /// (após janela de assentamento) e mandando sumidos para a lixeira.
    pub async fn varrer(&self, agora_ms: i64) -> Result<ResumoVarredura, Recusa> {
        let _guard = self.fila.lock().await;
        let mut grandes = 0usize;
        let mut nomes = 0usize;
        let mut links = 0usize;
        let mut fundos = 0usize;
        let mut alem = 0usize;
        let mut ilegiveis = 0usize;

        let mut achados: Vec<(String, fs::Metadata)> = Vec::new();
        let mut achados_set = HashMap::<String, ()>::new();
        let mut pilha: Vec<(String, usize)> = vec![(String::new(), 0)];

        while let Some((dir, fundo)) = pilha.pop() {
            let Ok(rd) = fs::read_dir(self.no_disco(&dir)) else {
                ilegiveis += 1;
                continue;
            };
            let mut ents: Vec<fs::DirEntry> = rd.flatten().collect();
            ents.sort_by_key(fs::DirEntry::file_name);
            for e in ents {
                let Some(nome) = e.file_name().to_str().map(str::to_owned) else {
                    nomes += 1;
                    continue;
                };
                let rel = if dir.is_empty() {
                    nome.clone()
                } else {
                    format!("{dir}/{nome}")
                };
                if deixar_de_fora(&nome) {
                    continue;
                }
                let Ok(ft) = e.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    links += 1;
                    continue;
                }
                if !Self::nome_aceito(&rel) {
                    nomes += 1;
                    continue;
                }
                if ft.is_dir() {
                    if fundo < FUNDO_MAX {
                        pilha.push((rel, fundo + 1));
                    } else {
                        fundos += 1;
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if achados.len() >= MAX_VARRIDOS {
                    alem += 1;
                    continue;
                }
                let Ok(st) = fs::symlink_metadata(self.no_disco(&rel)) else {
                    continue;
                };
                if st.file_type().is_symlink() || !st.is_file() {
                    continue;
                }
                if st.len() > self.opc.max_arquivo {
                    grandes += 1;
                    continue;
                }
                achados_set.insert(rel.clone(), ());
                achados.push((rel, st));
            }
        }

        let vivos_rows = sqlx::query(
            "SELECT id, caminho, versao, tamanho, sha, tipo, mtime_ms, apagado_em, criado_em, atualizado_em \
             FROM drive_arquivos WHERE apagado_em = 0",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut vivos = Vec::with_capacity(vivos_rows.len());
        let mut por_caminho = HashMap::new();
        for r in &vivos_rows {
            let l = linha_de_row(r)?;
            por_caminho.insert(l.caminho.clone(), l.clone());
            vivos.push(l);
        }

        // Arquivo novo achado na pasta (gravado por fora) entra na área padrão (A-3a).
        let area_varredura = area_padrao_pool(&self.pool_nucleo).await?;
        let mut novos = 0usize;
        let mut mudados = 0usize;
        let mut sumidos = 0usize;
        let mut pendente = false;
        let mut lido: u64 = 0;

        for (rel, st) in &achados {
            let linha = por_caminho.get(rel).cloned();
            let st_mtime = mtime_ms_de(st);
            if let Some(ref l) = linha
                && st.len() == l.tamanho
                && st_mtime == l.mtime_ms
            {
                continue;
            }
            if (agora_ms - st_mtime).abs() < ASSENTADA_MS {
                pendente = true;
                continue;
            }
            if lido >= ORCAMENTO_VOLTA {
                pendente = true;
                break;
            }
            lido = lido.saturating_add(st.len());
            let era_novo = linha.is_none();
            if let Ok((feito, _)) = self
                .conferir_interno(
                    rel,
                    Some(linha),
                    None,
                    "",
                    true,
                    area_varredura.as_deref(),
                    agora_ms,
                )
                .await
            {
                match feito {
                    "versao" => {
                        if era_novo {
                            novos += 1;
                        } else {
                            mudados += 1;
                        }
                    }
                    "ilegivel" => ilegiveis += 1,
                    "espera" => pendente = true,
                    _ => {}
                }
            }
        }

        for a in &vivos {
            if achados_set.contains_key(&a.caminho) || self.arquivo_em_atual(&a.caminho)?.is_some()
            {
                continue;
            }
            self.para_lixeira(a, agora_ms).await?;
            self.anotar(
                "",
                "pasta",
                "drive-apagar",
                &a.id.to_string(),
                &a.caminho,
                agora_ms,
            )
            .await?;
            sumidos += 1;
        }

        let mut partes = Vec::new();
        if grandes > 0 {
            partes.push(format!(
                "{grandes} com mais de {}",
                tamanho_legivel(self.opc.max_arquivo)
            ));
        }
        if nomes > 0 {
            partes.push(format!("{nomes} com nome que o Drive não aceita"));
        }
        if links > 0 {
            partes.push(format!(
                "{links} {}",
                if links == 1 { "link" } else { "links" }
            ));
        }
        if fundos > 0 {
            partes.push(format!(
                "{fundos} {} além de {FUNDO_MAX} níveis",
                if fundos == 1 { "pasta" } else { "pastas" }
            ));
        }
        if alem > 0 {
            partes.push(format!(
                "{alem} além dos {MAX_VARRIDOS} arquivos que a varredura olha"
            ));
        }
        if ilegiveis > 0 {
            partes.push(format!("{ilegiveis} sem permissão de leitura pro app"));
        }
        let resumo = ResumoVarredura {
            novos,
            mudados,
            sumidos,
            ignorados: grandes + nomes + links + fundos + alem + ilegiveis,
            porque: partes.join(", "),
            completa: !pendente,
        };
        *self.ultima_varredura.lock().await = resumo.clone();
        Ok(resumo)
    }

    /// Expurga definitivamente itens na lixeira há mais de 30 dias e arquivos órfãos em `.tmp`.
    pub async fn limpar(&self, agora_ms: i64) -> Result<usize, Recusa> {
        let _guard = self.fila.lock().await;
        let limite_lixeira = agora_ms - DIAS_LIXEIRA * DIA_MS;
        let limite_orfao = agora_ms - DIA_MS;
        let velhos = sqlx::query(
            "SELECT id, caminho FROM drive_arquivos \
             WHERE (apagado_em > 0 AND apagado_em < ?) OR (versao = 0 AND criado_em < ?)",
        )
        .bind(limite_lixeira)
        .bind(limite_orfao)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let total = velhos.len();
        for r in velhos {
            let id: i64 = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let caminho: String = r
                .try_get("caminho")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query("DELETE FROM drive_versoes WHERE arquivo_id = ?")
                .bind(id)
                .execute(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            sqlx::query("DELETE FROM drive_arquivos WHERE id = ?")
                .bind(id)
                .execute(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let _ = fs::remove_dir_all(self.versoes.join(id.to_string()));
            self.anotar(
                "",
                "servidor",
                "drive-apagar-de-vez",
                &id.to_string(),
                &caminho,
                agora_ms,
            )
            .await?;
        }
        if total > 0 {
            *self.mudou_em.lock().await = agora_ms;
        }
        if let Ok(ents) = fs::read_dir(&self.tmp) {
            let agora_real = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(agora_ms);
            for e in ents.flatten() {
                if let Ok(st) = fs::symlink_metadata(e.path())
                    && agora_real - mtime_ms_de(&st) > TMP_VELHO_MS
                {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        Ok(total)
    }

    async fn carregar_arquivos_listados(&self, ids: &[i64]) -> Result<Vec<ArquivoListado>, Recusa> {
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            let row = sqlx::query(
                "SELECT a.id, a.caminho, a.versao, a.tamanho, a.tipo, a.apagado_em, a.atualizado_em, \
                        v.via, v.autor, p.nome AS autor_nome, f.slug AS funcionario \
                 FROM drive_arquivos a \
                 LEFT JOIN drive_versoes v ON v.arquivo_id = a.id AND v.n = a.versao \
                 LEFT JOIN pessoas p ON p.email = v.autor \
                 LEFT JOIN funcionarios f ON f.id = v.funcionario_id \
                 WHERE a.id = ?",
            )
            .bind(id)
            .fetch_optional(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let Some(r) = row else { continue };
            let caminho: String = r
                .try_get("caminho")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let tipo: String = r
                .try_get("tipo")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let tam_i: i64 = r
                .try_get("tamanho")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let apagado_em_i: i64 = r
                .try_get("apagado_em")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let autor_nome: Option<String> = r
                .try_get("autor_nome")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let autor_email: Option<String> = r
                .try_get("autor")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let funcionario: Option<String> = r
                .try_get("funcionario")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let via: Option<String> = r
                .try_get("via")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            let nome_autor = autor_nome
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    autor_email
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .and_then(|e| e.split('@').next())
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            let (apagado_em, some_em) = if apagado_em_i > 0 {
                (
                    Some(apagado_em_i),
                    Some(apagado_em_i + DIAS_LIXEIRA * DIA_MS),
                )
            } else {
                (None, None)
            };
            out.push(ArquivoListado {
                id,
                nome: nome_de(&caminho).to_owned(),
                caminho,
                tamanho: u64::try_from(tam_i.max(0)).unwrap_or(0),
                texto: eh_texto(&tipo),
                tipo,
                versao: r
                    .try_get("versao")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                atualizado_em: r
                    .try_get("atualizado_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                por: AutorArquivo {
                    nome: nome_autor,
                    funcionario: funcionario.unwrap_or_default(),
                    via: via.unwrap_or_else(|| "tela".to_owned()),
                },
                apagado_em,
                some_em,
            });
        }
        Ok(out)
    }

    /// Contagens do Drive vistas por quem lê `legiveis` (arquivos, lixeira, última mudança). Os bytes
    /// usados ficam os do Drive inteiro: a cota é uma só para todas as áreas.
    async fn contagem(&self, legiveis: &AreasLegiveis) -> Result<(i64, i64, i64, u64), Recusa> {
        let (arquivos, lixeira, atualizado_em, bytes) = self.contas().await?;
        if matches!(legiveis, AreasLegiveis::Todas) {
            return Ok((arquivos, lixeira, atualizado_em, bytes));
        }
        let linhas: Vec<(i64, i64, Option<String>)> = sqlx::query_as(
            "SELECT apagado_em, atualizado_em, area_id FROM drive_arquivos WHERE versao > 0",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(format!("falha ao contabilizar Drive: {e}")))?;
        let (mut arq, mut lix, mut em) = (0i64, 0i64, 0i64);
        for (apagado_em, atualizado, area) in linhas {
            if !legiveis.permite(area.as_deref()) {
                continue;
            }
            if apagado_em == 0 {
                arq += 1;
            } else {
                lix += 1;
            }
            em = em.max(atualizado);
        }
        Ok((arq, lix, em, bytes))
    }

    /// PONTO DE LIGAÇÃO (A-3b): invólucro sem área (vê tudo). Pedido de pessoa usa
    /// [`Self::listar_na_area`].
    pub async fn listar(
        &self,
        pasta_crua: &str,
        busca: &str,
        lixeira: bool,
    ) -> Result<ListaDrive, Recusa> {
        self.listar_interno(&AreasLegiveis::Todas, pasta_crua, busca, lixeira)
            .await
    }

    /// Lista pasta, busca ou lixeira só com arquivos das áreas que o chamador lê. Conta sem área
    /// nenhuma é recusada. Subpasta cujos arquivos são todos de área que o chamador não lê some da
    /// lista (pasta vazia aparece: não tem conteúdo de ninguém).
    pub async fn listar_na_area(
        &self,
        ch: &ChamadorArea,
        pasta_crua: &str,
        busca: &str,
        lixeira: bool,
    ) -> Result<ListaDrive, Recusa> {
        let legiveis = self.legiveis_ou_recusa(ch).await?;
        self.listar_interno(&legiveis, pasta_crua, busca, lixeira)
            .await
    }

    async fn listar_interno(
        &self,
        legiveis: &AreasLegiveis,
        pasta_crua: &str,
        busca: &str,
        lixeira: bool,
    ) -> Result<ListaDrive, Recusa> {
        let pasta = if pasta_crua.trim().is_empty() {
            String::new()
        } else {
            self.caminho_do_drive(pasta_crua)?
        };
        let (n_arq, n_lix, _, bytes) = self.contagem(legiveis).await?;
        let ult = self.ultima_varredura.lock().await.clone();
        let uso = UsoDrive {
            bytes,
            limite: self.opc.limite_bytes,
            arquivos: n_arq,
        };

        if lixeira {
            let linhas: Vec<(i64, Option<String>)> = sqlx::query_as(
                "SELECT id, area_id FROM drive_arquivos WHERE apagado_em > 0 AND versao > 0 \
                 ORDER BY apagado_em DESC",
            )
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let ids: Vec<i64> = linhas
                .into_iter()
                .filter(|(_, area)| legiveis.permite(area.as_deref()))
                .map(|(id, _)| id)
                .take(200)
                .collect();
            let arquivos = self.carregar_arquivos_listados(&ids).await?;
            return Ok(ListaDrive {
                modo: "lixeira".to_owned(),
                pasta,
                q: None,
                pastas: Vec::new(),
                arquivos,
                total: usize::try_from(n_lix.max(0)).unwrap_or(0),
                lixeira: n_lix,
                uso,
                ignorados: ult.ignorados,
                ignorados_porque: ult.porque,
            });
        }

        let q_trim = busca.trim();
        if !q_trim.is_empty() {
            let termos: Vec<String> = sem_acento_minusculo(q_trim)
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            let todos = sqlx::query(
                "SELECT id, caminho, atualizado_em, area_id FROM drive_arquivos WHERE apagado_em = 0 AND versao > 0",
            )
            .fetch_all(&self.pool_nucleo)
            .await
            .map_err(|e| Recusa::erro_interno(e.to_string()))?;

            let mut batidos: Vec<(i64, i64)> = Vec::new();
            for r in todos {
                let id: i64 = r
                    .try_get("id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let cam: String = r
                    .try_get("caminho")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let em: i64 = r
                    .try_get("atualizado_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                let area: Option<String> = r
                    .try_get("area_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?;
                if !legiveis.permite(area.as_deref()) {
                    continue;
                }
                let n = sem_acento_minusculo(nome_de(&cam));
                if termos.iter().all(|t| n.contains(t.as_str())) {
                    batidos.push((id, em));
                }
            }
            batidos.sort_by_key(|a| std::cmp::Reverse(a.1));
            let total = batidos.len();
            let ids: Vec<i64> = batidos.into_iter().take(200).map(|(id, _)| id).collect();
            let arquivos = self.carregar_arquivos_listados(&ids).await?;
            return Ok(ListaDrive {
                modo: "busca".to_owned(),
                pasta,
                q: Some(q_trim.to_owned()),
                pastas: Vec::new(),
                arquivos,
                total,
                lixeira: n_lix,
                uso,
                ignorados: ult.ignorados,
                ignorados_porque: ult.porque,
            });
        }

        let prefixo = if pasta.is_empty() {
            String::new()
        } else {
            format!("{pasta}/")
        };
        let mut dentro: BTreeMap<String, usize> = BTreeMap::new();
        let existe = self.pasta_real(&pasta)?;
        if existe && let Ok(ents) = fs::read_dir(self.no_disco(&pasta)) {
            for e in ents.flatten() {
                if let Ok(ft) = e.file_type()
                    && ft.is_dir()
                    && !ft.is_symlink()
                    && let Some(n) = e.file_name().to_str()
                    && !deixar_de_fora(n)
                    && Self::nome_aceito(&format!("{prefixo}{n}"))
                {
                    dentro.entry(n.to_owned()).or_insert(0);
                }
            }
        }

        let vivos = sqlx::query(
            "SELECT id, caminho, area_id FROM drive_arquivos WHERE apagado_em = 0 AND versao > 0",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut diretos: Vec<(i64, String)> = Vec::new();
        let mut tem_abaixo = false;
        // Arquivos de área que o chamador não lê: só contam para esconder subpasta só deles.
        let mut ocultos: BTreeMap<String, usize> = BTreeMap::new();
        let mut ocultos_abaixo = 0usize;
        for r in vivos {
            let id: i64 = r
                .try_get("id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let cam: String = r
                .try_get("caminho")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let area: Option<String> = r
                .try_get("area_id")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            if !legiveis.permite(area.as_deref()) {
                if let Some(resto) = cam.strip_prefix(&prefixo) {
                    ocultos_abaixo += 1;
                    if let Some((sub, _)) = resto.split_once('/') {
                        *ocultos.entry(sub.to_owned()).or_insert(0) += 1;
                    }
                }
                continue;
            }
            if let Some(resto) = cam.strip_prefix(&prefixo) {
                tem_abaixo = true;
                if let Some((sub, _)) = resto.split_once('/') {
                    *dentro.entry(sub.to_owned()).or_insert(0) += 1;
                } else {
                    diretos.push((id, cam));
                }
            }
        }
        if !pasta.is_empty() && ((!existe && !tem_abaixo) || (!tem_abaixo && ocultos_abaixo > 0)) {
            return Err(Recusa::nao_encontrado(format!(
                "A pasta {pasta} não existe mais."
            )));
        }
        dentro.retain(|nome, itens| *itens > 0 || !ocultos.contains_key(nome));
        diretos.sort_by(|a, b| {
            sem_acento_minusculo(nome_de(&a.1)).cmp(&sem_acento_minusculo(nome_de(&b.1)))
        });
        let total = diretos.len();
        let ids: Vec<i64> = diretos.into_iter().take(500).map(|(id, _)| id).collect();
        let arquivos = self.carregar_arquivos_listados(&ids).await?;
        let pastas = dentro
            .into_iter()
            .map(|(nome, itens)| PastaListada {
                caminho: format!("{prefixo}{nome}"),
                nome,
                itens,
            })
            .collect();

        Ok(ListaDrive {
            modo: "pasta".to_owned(),
            pasta,
            q: None,
            pastas,
            arquivos,
            total,
            lixeira: n_lix,
            uso,
            ignorados: ult.ignorados,
            ignorados_porque: ult.porque,
        })
    }

    /// Detalhe e versões do arquivo `id` lido por quem pode ler a área dele (o conteúdo da rota
    /// sai daqui, então basta este recorte para a leitura do conteúdo).
    pub async fn detalhe_na_area(
        &self,
        ch: &ChamadorArea,
        email_solicitante: &str,
        id: i64,
    ) -> Result<DetalheArquivo, Recusa> {
        self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, false).await?;
        self.detalhe(email_solicitante, id).await
    }

    /// Texto de uma versão do arquivo `id` (leitura na área dele).
    pub async fn ler_texto_na_area(
        &self,
        ch: &ChamadorArea,
        id: i64,
        versao: Option<i64>,
    ) -> Result<TextoVersao, Recusa> {
        self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, false).await?;
        self.ler_texto(id, versao).await
    }

    /// Diff entre versões do arquivo `id` (leitura na área dele).
    pub async fn diff_na_area(
        &self,
        ch: &ChamadorArea,
        id: i64,
        de: i64,
        para: Option<i64>,
    ) -> Result<(i64, i64, ResultadoDiff), Recusa> {
        self.um_arquivo(id).await?;
        self.autorizar_arquivo(ch, id, false).await?;
        self.diff(id, de, para).await
    }

    /// Contagens do Drive vistas pelo chamador (conta sem área é recusada).
    pub async fn resumo_na_area(&self, ch: &ChamadorArea) -> Result<ResumoDrive, Recusa> {
        let legiveis = self.legiveis_ou_recusa(ch).await?;
        let (arquivos, lixeira, atualizado_em, _) = self.contagem(&legiveis).await?;
        let atualizado_em = if matches!(legiveis, AreasLegiveis::Todas) {
            atualizado_em.max(*self.mudou_em.lock().await)
        } else {
            atualizado_em
        };
        Ok(ResumoDrive {
            arquivos,
            lixeira,
            atualizado_em,
        })
    }

    /// ZIP de uma pasta só com os arquivos das áreas que o chamador lê (arquivo na pasta que o
    /// Drive ainda não registrou fica de fora para quem não é admin). Conta sem área é recusada.
    /// Pasta cujo conteúdo pertence só a áreas que o chamador não lê responde "não existe" (404),
    /// evitando vazar existência de pasta alheia.
    pub async fn compactar_pasta_zip_na_area(
        &self,
        ch: &ChamadorArea,
        pasta_crua: &str,
    ) -> Result<Vec<u8>, Recusa> {
        let legiveis = self.legiveis_ou_recusa(ch).await?;
        if matches!(legiveis, AreasLegiveis::Todas) {
            return self.compactar_pasta_zip(pasta_crua);
        }
        let pasta_rel = if pasta_crua.trim().is_empty() {
            String::new()
        } else {
            self.caminho_do_drive(pasta_crua)?
        };
        let prefixo = if pasta_rel.is_empty() {
            String::new()
        } else {
            format!("{pasta_rel}/")
        };
        let linhas: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT caminho, area_id FROM drive_arquivos WHERE apagado_em = 0 AND versao > 0",
        )
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let mut permitidos = HashSet::new();
        let mut tem_abaixo = false;
        let mut ocultos_abaixo = 0usize;
        for (caminho, area) in linhas {
            if legiveis.permite(area.as_deref()) {
                if prefixo.is_empty() || caminho.starts_with(&prefixo) {
                    tem_abaixo = true;
                }
                permitidos.insert(caminho);
            } else if !prefixo.is_empty() && caminho.starts_with(&prefixo) {
                ocultos_abaixo += 1;
            }
        }
        if !pasta_rel.is_empty() && !tem_abaixo && ocultos_abaixo > 0 {
            return Err(Recusa::nao_encontrado(format!(
                "A pasta {pasta_rel} não existe no Drive."
            )));
        }
        self.compactar_interno(pasta_crua, Some(&permitidos))
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo). Pedido de pessoa usa
    /// [`Self::detalhe_na_area`].
    pub async fn detalhe(
        &self,
        email_solicitante: &str,
        id: i64,
    ) -> Result<DetalheArquivo, Recusa> {
        let a = self.um_arquivo(id).await?;
        let listados = self.carregar_arquivos_listados(&[id]).await?;
        let arq = listados
            .into_iter()
            .next()
            .ok_or_else(|| Recusa::nao_encontrado("Arquivo não encontrado no Drive."))?;

        let rows = sqlx::query(
            "SELECT v.n, v.tamanho, v.criado_em, v.via, v.autor, p.nome AS autor_nome, \
                    f.slug AS funcionario, v.conversa_id, c.titulo, c.email AS dona, \
                    v.nota, v.restaurada_de, v.guardada \
             FROM drive_versoes v \
             LEFT JOIN pessoas p ON p.email = v.autor \
             LEFT JOIN funcionarios f ON f.id = v.funcionario_id \
             LEFT JOIN conversas c ON c.id = v.conversa_id \
             WHERE v.arquivo_id = ? ORDER BY v.n DESC LIMIT 100",
        )
        .bind(id)
        .fetch_all(&self.pool_nucleo)
        .await
        .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        let mut versoes = Vec::with_capacity(rows.len());
        for r in rows {
            let tam_i: i64 = r
                .try_get("tamanho")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let autor_nome: Option<String> = r
                .try_get("autor_nome")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let autor_email: String = r
                .try_get("autor")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let dona: Option<String> = r
                .try_get("dona")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let titulo: Option<String> = r
                .try_get("titulo")
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
            let conversa_titulo = if dona.as_deref() == Some(email_solicitante) {
                cortar_chars(titulo.as_deref().unwrap_or(""), 120, false)
            } else {
                String::new()
            };
            let autor = autor_nome
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| autor_email.split('@').next().unwrap_or("").to_owned());
            versoes.push(VersaoDetalhe {
                n: r.try_get("n")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                tamanho: u64::try_from(tam_i.max(0)).unwrap_or(0),
                quando: r
                    .try_get("criado_em")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                via: r
                    .try_get("via")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                autor,
                funcionario: r
                    .try_get::<Option<String>, _>("funcionario")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?
                    .unwrap_or_default(),
                conversa_id: r
                    .try_get("conversa_id")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                conversa_titulo,
                nota: r
                    .try_get("nota")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                restaurada_de: r
                    .try_get("restaurada_de")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
                guardada: r
                    .try_get("guardada")
                    .map_err(|e| Recusa::erro_interno(e.to_string()))?,
            });
        }
        let total_versoes: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM drive_versoes WHERE arquivo_id = ?")
                .bind(id)
                .fetch_one(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;

        Ok(DetalheArquivo {
            pasta: pasta_de(&arq.caminho).to_owned(),
            arquivo: arq,
            criado_em: a.criado_em,
            versoes,
            total_versoes,
        })
    }

    async fn conteudo_de(
        &self,
        a: &LinhaArquivo,
        v: Option<i64>,
    ) -> Result<(i64, PathBuf), Recusa> {
        let n = v.unwrap_or(a.versao);
        let guardada: Option<bool> =
            sqlx::query_scalar("SELECT guardada FROM drive_versoes WHERE arquivo_id = ? AND n = ?")
                .bind(a.id)
                .bind(n)
                .fetch_optional(&self.pool_nucleo)
                .await
                .map_err(|e| Recusa::erro_interno(e.to_string()))?;
        let Some(g) = guardada else {
            return Err(Recusa::nao_encontrado(format!(
                "{} não tem a versão {n}.",
                a.caminho
            )));
        };
        if g && let Some(copia) = self.arquivo_da_versao(a.id, n) {
            return Ok((n, copia));
        }
        if n == a.versao && a.apagado_em == 0 && self.arquivo_em_atual(&a.caminho)?.is_some() {
            return Ok((n, self.no_disco(&a.caminho)));
        }
        Err(Recusa::nova(
            410,
            format!(
                "A versão {n} de {} não está mais guardada: ficou só o registro.",
                a.caminho
            ),
        ))
    }

    /// Lê até `max_bytes` de um arquivo (via `Read::take`), decodificando UTF-8 com corte seguro
    /// em fronteira de ponto de código (nunca fatiando no meio de um caractere multibyte).
    fn ler_comeco_utf8(arquivo: &Path, max_bytes: usize) -> Result<(String, bool), Recusa> {
        let meta = fs::symlink_metadata(arquivo)
            .map_err(|_| Recusa::nao_encontrado("Arquivo ausente no disco."))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(Recusa::entrada_invalida("Arquivo inválido no Drive."));
        }
        let f = File::open(arquivo)
            .map_err(|e| Recusa::erro_interno(format!("falha ao abrir arquivo: {e}")))?;
        let mut buf = Vec::with_capacity(
            usize::try_from(meta.len())
                .unwrap_or(max_bytes)
                .min(max_bytes),
        );
        f.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| Recusa::erro_interno(format!("falha ao ler arquivo: {e}")))?;
        let cortado = buf.len() > max_bytes;
        if cortado {
            buf.truncate(max_bytes);
        }
        let texto = match std::str::from_utf8(&buf) {
            Ok(s) => s.to_owned(),
            Err(e) => {
                if cortado && e.error_len().is_none() {
                    std::str::from_utf8(&buf[..e.valid_up_to()])
                        .unwrap_or("")
                        .to_owned()
                } else {
                    String::from_utf8_lossy(&buf).into_owned()
                }
            }
        };
        Ok((texto, cortado))
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo). Pedido de pessoa usa
    /// [`Self::ler_texto_na_area`].
    pub async fn ler_texto(&self, id: i64, versao: Option<i64>) -> Result<TextoVersao, Recusa> {
        let a = self.um_arquivo(id).await?;
        if !eh_texto(&a.tipo) {
            return Err(Recusa::nova(
                415,
                format!(
                    "{} não é um arquivo de texto: baixe pra abrir.",
                    nome_de(&a.caminho)
                ),
            ));
        }
        let (n, arq) = self.conteudo_de(&a, versao).await?;
        let (texto, cortado) = Self::ler_comeco_utf8(&arq, MAX_TEXTO)?;
        Ok(TextoVersao {
            versao: n,
            texto,
            cortado,
        })
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo). Pedido de pessoa usa
    /// [`Self::diff_na_area`].
    pub async fn diff(
        &self,
        id: i64,
        de: i64,
        para: Option<i64>,
    ) -> Result<(i64, i64, ResultadoDiff), Recusa> {
        let a = self.um_arquivo(id).await?;
        if !eh_texto(&a.tipo) {
            return Err(Recusa::nova(415, "Só dá pra comparar arquivo de texto."));
        }
        let erro_grande = || {
            Recusa::nova(
                413,
                format!(
                    "Grande demais pra comparar aqui (mais de {MAX_LINHAS_DIFF} linhas ou de {}).",
                    tamanho_legivel(MAX_TEXTO as u64)
                ),
            )
        };
        let (n_de, arq_de) = self.conteudo_de(&a, Some(de)).await?;
        let (txt_de, cort_de) = Self::ler_comeco_utf8(&arq_de, MAX_TEXTO)?;
        if cort_de {
            return Err(erro_grande());
        }
        let l_de = em_linhas(&txt_de);
        if l_de.len() > MAX_LINHAS_DIFF {
            return Err(erro_grande());
        }
        let (n_para, arq_para) = self.conteudo_de(&a, para).await?;
        let (txt_para, cort_para) = Self::ler_comeco_utf8(&arq_para, MAX_TEXTO)?;
        if cort_para {
            return Err(erro_grande());
        }
        let l_para = em_linhas(&txt_para);
        if l_para.len() > MAX_LINHAS_DIFF {
            return Err(erro_grande());
        }
        Ok((n_de, n_para, diff_linhas(&l_de, &l_para, 3)))
    }

    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo). Pedido de pessoa usa
    /// [`Self::resumo_na_area`].
    pub async fn resumo(&self) -> Result<ResumoDrive, Recusa> {
        let (arquivos, lixeira, atualizado_em, _) = self.contas().await?;
        let mudou = *self.mudou_em.lock().await;
        Ok(ResumoDrive {
            arquivos,
            lixeira,
            atualizado_em: atualizado_em.max(mudou),
        })
    }

    /// Compacta uma pasta do Drive em ZIP usando `nucleo_fundacao::zip::criar_zip`, ignorando
    /// symlinks e arquivos escondidos/temporários e respeitando teto de entradas e bytes totais
    /// via leitura limitada `Read::take`.
    ///
    /// PONTO DE LIGAÇÃO (A-3b): sem área (vê tudo). Pedido de pessoa usa
    /// [`Self::compactar_pasta_zip_na_area`].
    pub fn compactar_pasta_zip(&self, pasta_crua: &str) -> Result<Vec<u8>, Recusa> {
        self.compactar_interno(pasta_crua, None)
    }

    /// `permitidos`: só estes caminhos entram (recorte por área); `None` = todos.
    fn compactar_interno(
        &self,
        pasta_crua: &str,
        permitidos: Option<&HashSet<String>>,
    ) -> Result<Vec<u8>, Recusa> {
        let pasta_rel = if pasta_crua.trim().is_empty() {
            String::new()
        } else {
            self.caminho_do_drive(pasta_crua)?
        };
        if !self.pasta_real(&pasta_rel)? {
            return Err(Recusa::nao_encontrado(format!(
                "A pasta {} não existe no Drive.",
                if pasta_rel.is_empty() {
                    "(raiz)"
                } else {
                    &pasta_rel
                }
            )));
        }

        let mut entradas_buf: Vec<(String, Vec<u8>)> = Vec::new();
        let mut bytes_totais: u64 = 0;
        let mut pilha: Vec<(String, usize)> = vec![(pasta_rel.clone(), 0)];
        let prefixo_corte = if pasta_rel.is_empty() {
            String::new()
        } else {
            format!("{pasta_rel}/")
        };

        while let Some((dir, fundo)) = pilha.pop() {
            let rd = fs::read_dir(self.no_disco(&dir))
                .map_err(|e| Recusa::erro_interno(format!("falha ao listar pasta: {e}")))?;
            let mut ents: Vec<fs::DirEntry> = rd.flatten().collect();
            ents.sort_by_key(fs::DirEntry::file_name);
            for e in ents {
                let Some(nome) = e.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if deixar_de_fora(&nome) {
                    continue;
                }
                let Ok(ft) = e.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let rel = if dir.is_empty() {
                    nome
                } else {
                    format!("{dir}/{nome}")
                };
                if !Self::nome_aceito(&rel) {
                    continue;
                }
                if ft.is_dir() {
                    if fundo < FUNDO_MAX {
                        pilha.push((rel, fundo + 1));
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if permitidos.is_some_and(|p| !p.contains(&rel)) {
                    continue;
                }
                if entradas_buf.len() >= MAX_ARQUIVOS_ZIP {
                    return Err(Recusa::nova(
                        413,
                        format!("A pasta excede o limite de {MAX_ARQUIVOS_ZIP} arquivos para ZIP."),
                    ));
                }
                let caminho_abs = self.no_disco(&rel);
                let teto_zip = MAX_BYTES_ZIP.min(self.opc.limite_bytes);
                let restante = teto_zip.saturating_sub(bytes_totais);
                let teto_arq = restante.min(self.opc.max_arquivo);
                let st = fs::symlink_metadata(&caminho_abs)
                    .map_err(|err| Recusa::erro_interno(format!("falha ao inspecionar: {err}")))?;
                if st.file_type().is_symlink() || !st.is_file() {
                    continue;
                }
                if st.len() > teto_arq {
                    return Err(Recusa::nova(
                        413,
                        format!("ZIP excede o teto de {}.", tamanho_legivel(teto_zip)),
                    ));
                }
                let f = File::open(&caminho_abs).map_err(|err| {
                    Recusa::erro_interno(format!("falha ao abrir arquivo: {err}"))
                })?;
                let mut dados = Vec::with_capacity(usize::try_from(st.len()).unwrap_or(0));
                f.take(teto_arq.saturating_add(1))
                    .read_to_end(&mut dados)
                    .map_err(|err| Recusa::erro_interno(format!("falha ao ler arquivo: {err}")))?;
                if dados.len() as u64 > teto_arq {
                    return Err(Recusa::nova(
                        413,
                        format!("ZIP excede o teto de {}.", tamanho_legivel(teto_zip)),
                    ));
                }
                bytes_totais = bytes_totais.saturating_add(dados.len() as u64);
                let nome_zip = rel.strip_prefix(&prefixo_corte).unwrap_or(&rel).to_owned();
                entradas_buf.push((nome_zip, dados));
            }
        }

        entradas_buf.sort_by(|a, b| a.0.cmp(&b.0));
        let entradas: Vec<EntradaZip<'_>> = entradas_buf
            .iter()
            .map(|(n, d)| EntradaZip {
                nome: n.as_str(),
                dados: d.as_slice(),
                mtime_ms: None,
            })
            .collect();
        criar_zip(&entradas)
    }
}
