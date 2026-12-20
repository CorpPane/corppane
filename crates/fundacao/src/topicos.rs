//! Instruções do agente em núcleo curto (`AGENTS.md`, teto de 8.000 bytes) +
//! tópicos sob demanda (`topicos/<nome>.md`) com resolução e carregamento seguros
//! contra traversal (`..`), symlinks, byte nulo e escape do diretório raiz.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::recusa::Recusa;

/// Teto em bytes do arquivo núcleo (`AGENTS.md`).
pub const TETO_NUCLEO: usize = 8_000;

/// Teto em bytes de cada arquivo de tópico (`topicos/<nome>.md`).
pub const TETO_TOPICO: usize = 256 * 1024;

/// Lista ordenada dos 20 tópicos canônicos de instrução.
pub const TOPICOS: [&str; 20] = [
    "pedido",
    "retomada",
    "subir",
    "release",
    "agendar",
    "tarefas",
    "equipe",
    "revisao",
    "subchats",
    "escopo",
    "drive",
    "wiki",
    "conectores",
    "codigo",
    "computador",
    "nuvem",
    "chrome",
    "desktop",
    "dados",
    "tela",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Topico {
    Pedido,
    Retomada,
    Subir,
    Release,
    Agendar,
    Tarefas,
    Equipe,
    Revisao,
    Subchats,
    Escopo,
    Drive,
    Wiki,
    Conectores,
    Codigo,
    Computador,
    Nuvem,
    Chrome,
    Desktop,
    Dados,
    Tela,
}

impl Topico {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pedido => "pedido",
            Self::Retomada => "retomada",
            Self::Subir => "subir",
            Self::Release => "release",
            Self::Agendar => "agendar",
            Self::Tarefas => "tarefas",
            Self::Equipe => "equipe",
            Self::Revisao => "revisao",
            Self::Subchats => "subchats",
            Self::Escopo => "escopo",
            Self::Drive => "drive",
            Self::Wiki => "wiki",
            Self::Conectores => "conectores",
            Self::Codigo => "codigo",
            Self::Computador => "computador",
            Self::Nuvem => "nuvem",
            Self::Chrome => "chrome",
            Self::Desktop => "desktop",
            Self::Dados => "dados",
            Self::Tela => "tela",
        }
    }

    pub fn de_nome(nome: &str) -> Option<Self> {
        match nome {
            "pedido" => Some(Self::Pedido),
            "retomada" => Some(Self::Retomada),
            "subir" => Some(Self::Subir),
            "release" => Some(Self::Release),
            "agendar" => Some(Self::Agendar),
            "tarefas" => Some(Self::Tarefas),
            "equipe" => Some(Self::Equipe),
            "revisao" => Some(Self::Revisao),
            "subchats" => Some(Self::Subchats),
            "escopo" => Some(Self::Escopo),
            "drive" => Some(Self::Drive),
            "wiki" => Some(Self::Wiki),
            "conectores" => Some(Self::Conectores),
            "codigo" => Some(Self::Codigo),
            "computador" => Some(Self::Computador),
            "nuvem" => Some(Self::Nuvem),
            "chrome" => Some(Self::Chrome),
            "desktop" => Some(Self::Desktop),
            "dados" => Some(Self::Dados),
            "tela" => Some(Self::Tela),
            _ => None,
        }
    }

    pub const fn sufixo_regra(self) -> &'static str {
        match self {
            Self::Pedido => " Regras: topicos/pedido.md.",
            Self::Retomada => " Regras: topicos/retomada.md.",
            Self::Subir => " Regras: topicos/subir.md.",
            Self::Release => " Regras: topicos/release.md.",
            Self::Agendar => " Regras: topicos/agendar.md.",
            Self::Tarefas => " Regras: topicos/tarefas.md.",
            Self::Equipe => " Regras: topicos/equipe.md.",
            Self::Revisao => " Regras: topicos/revisao.md.",
            Self::Subchats => " Regras: topicos/subchats.md.",
            Self::Escopo => " Regras: topicos/escopo.md.",
            Self::Drive => " Regras: topicos/drive.md.",
            Self::Wiki => " Regras: topicos/wiki.md.",
            Self::Conectores => " Regras: topicos/conectores.md.",
            Self::Codigo => " Regras: topicos/codigo.md.",
            Self::Computador => " Regras: topicos/computador.md.",
            Self::Nuvem => " Regras: topicos/nuvem.md.",
            Self::Chrome => " Regras: topicos/chrome.md.",
            Self::Desktop => " Regras: topicos/desktop.md.",
            Self::Dados => " Regras: topicos/dados.md.",
            Self::Tela => " Regras: topicos/tela.md.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinoInstrucao {
    Nucleo,
    Topico(Topico),
}

impl DestinoInstrucao {
    pub const fn sufixo(self) -> &'static str {
        match self {
            Self::Nucleo => " Regras: AGENTS.md (núcleo).",
            Self::Topico(t) => t.sufixo_regra(),
        }
    }
}

/// Mapeamento das 26 ferramentas canônicas para o núcleo ou tópico correspondente.
/// Nomes sem prefixo acoplado à marca legada (prefixos de transporte podem ser informados
/// via `topico_da_ferramenta_com_prefixo`).
pub const TOPICO_DA_FERRAMENTA: &[(&str, DestinoInstrucao)] = &[
    ("atualizar", DestinoInstrucao::Nucleo),
    ("perguntar", DestinoInstrucao::Nucleo),
    ("entregar", DestinoInstrucao::Topico(Topico::Subir)),
    ("subida", DestinoInstrucao::Topico(Topico::Subir)),
    ("fiscal_subidas", DestinoInstrucao::Topico(Topico::Subir)),
    ("agendar", DestinoInstrucao::Topico(Topico::Agendar)),
    ("rotinas", DestinoInstrucao::Topico(Topico::Agendar)),
    ("equipe", DestinoInstrucao::Topico(Topico::Equipe)),
    ("falar", DestinoInstrucao::Topico(Topico::Equipe)),
    ("memoria", DestinoInstrucao::Topico(Topico::Equipe)),
    ("revisar", DestinoInstrucao::Topico(Topico::Revisao)),
    ("abrir", DestinoInstrucao::Topico(Topico::Subchats)),
    ("mandar", DestinoInstrucao::Topico(Topico::Subchats)),
    ("conversas", DestinoInstrucao::Topico(Topico::Subchats)),
    ("ler", DestinoInstrucao::Topico(Topico::Subchats)),
    ("parar", DestinoInstrucao::Topico(Topico::Subchats)),
    ("escopo", DestinoInstrucao::Topico(Topico::Escopo)),
    ("drive", DestinoInstrucao::Topico(Topico::Drive)),
    ("wiki", DestinoInstrucao::Topico(Topico::Wiki)),
    ("conectores", DestinoInstrucao::Topico(Topico::Conectores)),
    ("usar", DestinoInstrucao::Topico(Topico::Conectores)),
    ("codigo", DestinoInstrucao::Topico(Topico::Codigo)),
    ("computador", DestinoInstrucao::Topico(Topico::Computador)),
    ("nuvem", DestinoInstrucao::Topico(Topico::Nuvem)),
    ("chrome", DestinoInstrucao::Topico(Topico::Chrome)),
    ("desktop", DestinoInstrucao::Topico(Topico::Desktop)),
];

pub fn topico_da_ferramenta(nome_canonico: &str) -> Option<DestinoInstrucao> {
    TOPICO_DA_FERRAMENTA
        .iter()
        .find_map(|&(nome, destino)| (nome == nome_canonico).then_some(destino))
}

/// Resolve o destino de instrução removendo `prefixo` (ex.: `"nucleo_"` ou `""`).
pub fn topico_da_ferramenta_com_prefixo(nome: &str, prefixo: &str) -> Option<DestinoInstrucao> {
    let base = if prefixo.is_empty() {
        nome
    } else {
        nome.strip_prefix(prefixo)?
    };
    topico_da_ferramenta(base)
}

pub fn sufixo_da_ferramenta(nome_canonico: &str) -> &'static str {
    topico_da_ferramenta(nome_canonico).map_or("", DestinoInstrucao::sufixo)
}

pub fn sufixo_da_ferramenta_com_prefixo(nome: &str, prefixo: &str) -> &'static str {
    topico_da_ferramenta_com_prefixo(nome, prefixo).map_or("", DestinoInstrucao::sufixo)
}

/// Anexa o sufixo curto de tópico à descrição da ferramenta de forma idempotente.
pub fn com_topico(nome_canonico: &str, descricao: &str) -> String {
    let sufixo = sufixo_da_ferramenta(nome_canonico);
    if !sufixo.is_empty() && !descricao.ends_with(sufixo) {
        format!("{descricao}{sufixo}")
    } else {
        descricao.to_owned()
    }
}

pub fn com_topico_com_prefixo(nome: &str, prefixo: &str, descricao: &str) -> String {
    let sufixo = sufixo_da_ferramenta_com_prefixo(nome, prefixo);
    if !sufixo.is_empty() && !descricao.ends_with(sufixo) {
        format!("{descricao}{sufixo}")
    } else {
        descricao.to_owned()
    }
}

pub fn caminho_do_nucleo(pasta_agente: &Path) -> PathBuf {
    pasta_agente.join("AGENTS.md")
}

pub fn caminho_do_topico(pasta_agente: &Path, topico: Topico) -> PathBuf {
    pasta_agente
        .join("topicos")
        .join(format!("{}.md", topico.as_str()))
}

pub fn como_agir(pasta_agente: &Path, topico: Topico) -> String {
    format!(
        "(Como agir: {})",
        caminho_do_topico(pasta_agente, topico).display()
    )
}

pub fn leia_o_nucleo(pasta_agente: &Path) -> String {
    format!(
        "(Regras do Orquestrador, se ainda não leu nesta conversa: {})",
        caminho_do_nucleo(pasta_agente).display()
    )
}

fn eh_resposta_duvida_de_rotina(texto: &str) -> bool {
    let Some(resto) = texto.strip_prefix("Resposta minha à dúvida #") else {
        return false;
    };
    let digitos = resto.bytes().take_while(u8::is_ascii_digit).count();
    if digitos == 0 {
        return false;
    }
    resto
        .as_bytes()
        .get(digitos..)
        .is_some_and(|cauda| cauda.starts_with(b" da rotina "))
}

/// Escolhe a linha de tópico para um pedido da Caixa conforme o prefixo fixo gerado pelo app.
pub fn linha_do_pedido(pasta_agente: &Path, texto: &str) -> String {
    if texto.starts_with("Toca a tarefa `") {
        como_agir(pasta_agente, Topico::Tarefas)
    } else if eh_resposta_duvida_de_rotina(texto) {
        como_agir(pasta_agente, Topico::Pedido)
    } else {
        leia_o_nucleo(pasta_agente)
    }
}

pub fn onde_ficam(pasta_agente: &Path) -> String {
    format!(
        "Regras do app: o núcleo, curto, em {} (leia inteiro, uma vez por conversa); o detalhe de cada assunto em {}/<nome>.md, que a mensagem do app e a descrição de cada ferramenta citam.",
        caminho_do_nucleo(pasta_agente).display(),
        pasta_agente.join("topicos").display()
    )
}

fn validar_nome_topico(nome: &str) -> Result<Topico, Recusa> {
    if nome.is_empty()
        || nome.contains('\0')
        || nome.contains('/')
        || nome.contains('\\')
        || nome.contains("..")
    {
        return Err(Recusa::entrada_invalida(
            "nome de tópico inválido (contém separador, '..' ou byte nulo)",
        ));
    }
    Topico::de_nome(nome)
        .ok_or_else(|| Recusa::nao_encontrado(format!("tópico desconhecido: {nome}")))
}

fn garantir_diretorio_seguro(dir: &Path) -> Result<PathBuf, Recusa> {
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        Recusa::nao_encontrado(format!(
            "diretório de instruções ausente ({}): {e}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Recusa::entrada_invalida(format!(
            "diretório de instruções recusado (symlink ou não-diretório): {}",
            dir.display()
        )));
    }
    fs::canonicalize(dir).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao canonicalizar diretório de instruções {}: {e}",
            dir.display()
        ))
    })
}

/// Resolve um tópico por nome garantindo que o arquivo existe, é regular, não é symlink
/// e permanece estritamente dentro de `<pasta_agente>/topicos`.
pub fn resolver_arquivo_topico(pasta_agente: &Path, nome: &str) -> Result<PathBuf, Recusa> {
    let topico = validar_nome_topico(nome)?;
    let _raiz_agente = garantir_diretorio_seguro(pasta_agente)?;
    let dir_topicos = pasta_agente.join("topicos");
    let raiz_topicos = garantir_diretorio_seguro(&dir_topicos)?;

    let candidato = dir_topicos.join(format!("{}.md", topico.as_str()));
    let meta = fs::symlink_metadata(&candidato).map_err(|e| {
        Recusa::nao_encontrado(format!(
            "arquivo do tópico {} ausente: {e}",
            topico.as_str()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "arquivo do tópico {} recusado (symlink ou não-arquivo)",
            topico.as_str()
        )));
    }

    let canon = fs::canonicalize(&candidato).map_err(|e| {
        Recusa::erro_interno(format!(
            "falha ao canonicalizar tópico {}: {e}",
            topico.as_str()
        ))
    })?;
    if !canon.starts_with(&raiz_topicos) {
        return Err(Recusa::entrada_invalida(format!(
            "tópico {} escapou do diretório raiz",
            topico.as_str()
        )));
    }
    Ok(canon)
}

fn ler_arquivo_limitado(caminho: &Path, rotulo: &str, teto: usize) -> Result<String, Recusa> {
    let meta = fs::symlink_metadata(caminho)
        .map_err(|e| Recusa::nao_encontrado(format!("{rotulo} ausente: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} recusado (symlink ou não-arquivo)"
        )));
    }
    if meta.len() > teto as u64 {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} excede o teto de {teto} bytes ({} bytes)",
            meta.len()
        )));
    }

    let file = File::open(caminho)
        .map_err(|e| Recusa::erro_interno(format!("falha ao abrir {rotulo}: {e}")))?;
    let fmeta = file
        .metadata()
        .map_err(|e| Recusa::erro_interno(format!("falha ao inspecionar {rotulo}: {e}")))?;
    if !fmeta.is_file() {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} recusado (não é arquivo regular)"
        )));
    }
    if fmeta.len() > teto as u64 {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} excede o teto de {teto} bytes ({} bytes)",
            fmeta.len()
        )));
    }

    let cap = usize::try_from(fmeta.len()).unwrap_or(teto).min(teto);
    let mut buf = Vec::with_capacity(cap);
    file.take((teto as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| Recusa::erro_interno(format!("falha ao ler {rotulo}: {e}")))?;
    if buf.len() > teto {
        return Err(Recusa::entrada_invalida(format!(
            "{rotulo} excede o teto de {teto} bytes"
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| Recusa::entrada_invalida(format!("{rotulo} não é UTF-8 válido: {e}")))
}

/// Carrega o conteúdo UTF-8 de um tópico após validação estrita de caminho, symlink e teto.
pub fn carregar_topico(pasta_agente: &Path, nome: &str) -> Result<String, Recusa> {
    let caminho = resolver_arquivo_topico(pasta_agente, nome)?;
    ler_arquivo_limitado(&caminho, &format!("tópico {nome}"), TETO_TOPICO)
}

/// Carrega o arquivo núcleo (`AGENTS.md`) garantindo ausência de symlink, confinamento na raiz
/// e respeito ao teto de `TETO_NUCLEO` bytes sem alocar arquivos gigantes.
pub fn carregar_nucleo(pasta_agente: &Path) -> Result<String, Recusa> {
    let raiz = garantir_diretorio_seguro(pasta_agente)?;
    let candidato = caminho_do_nucleo(pasta_agente);
    let meta = fs::symlink_metadata(&candidato)
        .map_err(|e| Recusa::nao_encontrado(format!("AGENTS.md ausente: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Recusa::entrada_invalida(
            "AGENTS.md recusado (symlink ou não-arquivo)",
        ));
    }
    let canon = fs::canonicalize(&candidato)
        .map_err(|e| Recusa::erro_interno(format!("falha ao canonicalizar AGENTS.md: {e}")))?;
    if !canon.starts_with(&raiz) {
        return Err(Recusa::entrada_invalida(
            "AGENTS.md escapou do diretório de instruções",
        ));
    }
    ler_arquivo_limitado(&canon, "AGENTS.md", TETO_NUCLEO)
}

// ------------------------------------------------------------ regras embutidas (CorpPane)

/// Núcleo das regras do CorpPane, embutido na versão (Leo). Chega ao agente pela
/// ferramenta `orq_regras`: o arquivo em `pasta_agente` não vinha na release, e mesmo vindo ficaria
/// fora da pasta da sessão (o motor não lê a pasta de dados e a tela marca "Fora da pasta").
pub const NUCLEO_EMBUTIDO: &str = include_str!("../regras/AGENTS.md");

/// Os 20 tópicos escritos para o CorpPane (Leo, parte 2), na ordem de [`TOPICOS`].
/// Mesmas restrições do núcleo: sem caminho de arquivo e só ferramentas que o MCP tem.
const TOPICOS_EMBUTIDOS: &[(Topico, &str)] = &[
    (Topico::Pedido, include_str!("../regras/topicos/pedido.md")),
    (
        Topico::Retomada,
        include_str!("../regras/topicos/retomada.md"),
    ),
    (Topico::Subir, include_str!("../regras/topicos/subir.md")),
    (
        Topico::Release,
        include_str!("../regras/topicos/release.md"),
    ),
    (
        Topico::Agendar,
        include_str!("../regras/topicos/agendar.md"),
    ),
    (
        Topico::Tarefas,
        include_str!("../regras/topicos/tarefas.md"),
    ),
    (Topico::Equipe, include_str!("../regras/topicos/equipe.md")),
    (
        Topico::Revisao,
        include_str!("../regras/topicos/revisao.md"),
    ),
    (
        Topico::Subchats,
        include_str!("../regras/topicos/subchats.md"),
    ),
    (Topico::Escopo, include_str!("../regras/topicos/escopo.md")),
    (Topico::Drive, include_str!("../regras/topicos/drive.md")),
    (Topico::Wiki, include_str!("../regras/topicos/wiki.md")),
    (
        Topico::Conectores,
        include_str!("../regras/topicos/conectores.md"),
    ),
    (Topico::Codigo, include_str!("../regras/topicos/codigo.md")),
    (
        Topico::Computador,
        include_str!("../regras/topicos/computador.md"),
    ),
    (Topico::Nuvem, include_str!("../regras/topicos/nuvem.md")),
    (Topico::Chrome, include_str!("../regras/topicos/chrome.md")),
    (
        Topico::Desktop,
        include_str!("../regras/topicos/desktop.md"),
    ),
    (Topico::Dados, include_str!("../regras/topicos/dados.md")),
    (Topico::Tela, include_str!("../regras/topicos/tela.md")),
];

/// Nome da ferramenta das regras no MCP de produção (prefixo `orq_`).
pub const FERRAMENTA_REGRAS: &str = "orq_regras";

/// Texto de um tópico embutido, se já foi escrito para o CorpPane.
pub fn topico_embutido(topico: Topico) -> Option<&'static str> {
    TOPICOS_EMBUTIDOS
        .iter()
        .find_map(|&(t, texto)| (t == topico).then_some(texto))
}

/// O que a ferramenta `regras` devolve: o núcleo (sem `topico` ou `"nucleo"`) ou o tópico.
pub fn regras_embutidas(topico: Option<&str>) -> Result<String, Recusa> {
    let nome = topico.map(str::trim).unwrap_or("");
    if nome.is_empty() || nome == "nucleo" {
        return Ok(NUCLEO_EMBUTIDO.to_owned());
    }
    let t = validar_nome_topico(nome)?;
    Ok(match topico_embutido(t) {
        Some(texto) => texto.to_owned(),
        None => format!(
            "Tópico `{}`: ainda sem texto próprio do CorpPane. Vale o núcleo ({FERRAMENTA_REGRAS} sem `topico`) e a descrição de cada ferramenta.",
            t.as_str()
        ),
    })
}

/// Linha do app que lembra o núcleo, sem caminho de arquivo.
pub fn leia_o_nucleo_embutido() -> String {
    format!(
        "(Regras do Orquestrador, se ainda não leu nesta conversa: ferramenta {FERRAMENTA_REGRAS}, sem argumento.)"
    )
}

/// `(Como agir: …)` pelo tópico embutido; sem texto do tópico, lembra o núcleo.
pub fn como_agir_embutido(topico: Topico) -> String {
    if topico_embutido(topico).is_some() {
        format!(
            "(Como agir: ferramenta {FERRAMENTA_REGRAS} com topico \"{}\".)",
            topico.as_str()
        )
    } else {
        leia_o_nucleo_embutido()
    }
}

/// [`linha_do_pedido`] com as regras embutidas.
pub fn linha_do_pedido_embutida(texto: &str) -> String {
    if texto.starts_with("Toca a tarefa `") {
        como_agir_embutido(Topico::Tarefas)
    } else if eh_resposta_duvida_de_rotina(texto) {
        como_agir_embutido(Topico::Pedido)
    } else {
        leia_o_nucleo_embutido()
    }
}

#[cfg(test)]
mod testes_embutidos {
    use super::*;

    /// O que o texto embutido não pode citar: o produto antigo, caminho de dados e arquivo de
    /// regras (o agente não lê nada fora da pasta da sessão; tudo chega pela `orq_regras`).
    const PROIBIDOS: [&str; 5] = [
        concat!("rato", "eira"),
        "/var/lib",
        "/srv/",
        ".db",
        "agents.md",
    ];

    /// Ferramentas do MCP fora das 26 de [`TOPICO_DA_FERRAMENTA`]. Lista fixa porque
    /// `nucleo-fundacao` não depende de `nucleo-mcp` (é o contrário); veio de
    /// `crates/mcp/src/mcp.rs`: `FERRAMENTAS_REGRAS`, `FERRAMENTAS_COLAB`, `FERRAMENTAS_IDEIAS`,
    /// `FERRAMENTAS_SHELL_RAPIDO` e `FERRAMENTAS_SERVIDORES`. Ferramenta nova citada num tópico
    /// entra aqui junto com o catálogo.
    const OUTRAS_DO_CATALOGO: [&str; 13] = [
        "regras",
        "colab",
        "ideias",
        "shell_executar",
        "shell_lote",
        "shell_sessao",
        "servidores_listar",
        "servidor_sondar",
        "servidor_executar",
        "servidor_tarefa",
        "servidor_arquivos",
        "servidor_tunel",
        "servidor_gerenciar",
    ];

    /// Os nomes `orq_<x>` citados no texto (o `<x>` sem o prefixo).
    fn ferramentas_citadas(texto: &str) -> Vec<&str> {
        texto
            .match_indices("orq_")
            .filter_map(|(i, _)| {
                let resto = &texto[i + 4..];
                let fim = resto
                    .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
                    .unwrap_or(resto.len());
                let nome = &resto[..fim];
                (!nome.is_empty()).then_some(nome)
            })
            .collect()
    }

    #[test]
    fn os_vinte_topicos_existem_cabem_e_so_citam_o_que_existe() {
        assert_eq!(TOPICOS_EMBUTIDOS.len(), TOPICOS.len());
        for (i, &nome) in TOPICOS.iter().enumerate() {
            let t = Topico::de_nome(nome).unwrap_or(Topico::Pedido);
            assert_eq!(t.as_str(), nome);
            assert_eq!(TOPICOS_EMBUTIDOS[i].0, t, "ordem de TOPICOS em {nome}");
            let texto = topico_embutido(t).unwrap_or_default();
            assert!(!texto.trim().is_empty(), "tópico {nome} vazio");
            assert!(texto.starts_with("# "), "tópico {nome} sem título");
            assert!(
                texto.len() <= TETO_NUCLEO,
                "tópico {nome}: {} bytes",
                texto.len()
            );
            let minusculo = texto.to_lowercase();
            for proibido in PROIBIDOS {
                assert!(!minusculo.contains(proibido), "{nome}: {proibido}");
            }
            for citada in ferramentas_citadas(texto) {
                let existe =
                    topico_da_ferramenta(citada).is_some() || OUTRAS_DO_CATALOGO.contains(&citada);
                assert!(existe, "{nome} cita orq_{citada}, que o MCP não tem");
            }
            let pela_ferramenta = regras_embutidas(Some(nome)).unwrap_or_default();
            assert_eq!(pela_ferramenta, texto, "{nome} pela orq_regras");
            assert!(
                como_agir_embutido(t).contains(&format!("\"{nome}\"")),
                "{nome}"
            );
        }
    }

    #[test]
    fn ferramentas_citadas_le_o_nome_inteiro() {
        assert_eq!(
            ferramentas_citadas("use `orq_fiscal_subidas`, depois orq_atualizar. E orq_."),
            vec!["fiscal_subidas", "atualizar"]
        );
    }

    #[test]
    fn nucleo_embutido_cabe_e_nao_aponta_para_o_antigo() {
        assert!(
            NUCLEO_EMBUTIDO.len() <= TETO_NUCLEO,
            "{}",
            NUCLEO_EMBUTIDO.len()
        );
        let minusculo = NUCLEO_EMBUTIDO.to_lowercase();
        for proibido in PROIBIDOS {
            assert!(!minusculo.contains(proibido), "{proibido}");
        }
        assert!(NUCLEO_EMBUTIDO.contains(FERRAMENTA_REGRAS));
        for t in TOPICOS {
            assert!(
                NUCLEO_EMBUTIDO.contains(&format!("`{t}`")),
                "tópico {t} no índice"
            );
        }
    }

    #[test]
    fn regras_pela_ferramenta_sem_caminho() {
        assert_eq!(
            regras_embutidas(None).ok().as_deref(),
            Some(NUCLEO_EMBUTIDO)
        );
        assert_eq!(
            regras_embutidas(Some(" nucleo ")).ok().as_deref(),
            Some(NUCLEO_EMBUTIDO)
        );
        let sub = regras_embutidas(Some("subir")).unwrap_or_default();
        assert_eq!(Some(sub.as_str()), topico_embutido(Topico::Subir));
        assert!(
            sub.contains("orq_entregar") && sub.contains("orq_subida"),
            "{sub}"
        );
        assert!(!sub.contains("ainda sem texto"), "{sub}");
        for ruim in ["../AGENTS", "x/y", "nao-existe", "a\0b"] {
            assert!(regras_embutidas(Some(ruim)).is_err(), "{ruim}");
        }
        for linha in [
            leia_o_nucleo_embutido(),
            como_agir_embutido(Topico::Subir),
            linha_do_pedido_embutida("Toca a tarefa `x`"),
            linha_do_pedido_embutida("Resposta minha à dúvida #12 da rotina y"),
            linha_do_pedido_embutida("faz o deploy"),
        ] {
            assert!(!linha.contains('/'), "sem caminho: {linha}");
            assert!(linha.contains(FERRAMENTA_REGRAS), "{linha}");
        }
    }
}
