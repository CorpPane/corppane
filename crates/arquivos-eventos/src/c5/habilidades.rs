#![forbid(unsafe_code)]
//! Catálogo de habilidades em 3 camadas, 6 habilidades de fábrica limpas, quarentena obrigatória,
//! inspeção estática de segurança e instalação controlada (`C5-31..C5-34`, `HAB-01..16`, `D6`).
//!
//! - Sem loja comunitária na v1 (`D6`): apenas 3 origens controladas (`pasta`, `arquivo`, `repositorio`).
//! - Tetos rígidos anti-zip-bomb: `<= 60 MiB` (`62_914_560` bytes) e `<= 2.000` arquivos (`413`).
//! - Anti-zip-slip estrito: recusa `..`, caminho absoluto, `\`, NUL, symlinks e hardlinks.
//! - Guarda SSRF `R12` para URLs `https://` de repositórios sem credenciais nem hosts privados.
//! - Parser de frontmatter YAML de `SKILL.md`, detecção de executáveis (extensão + magic bytes),
//!   padrões de risco (`sudo`, rede/URLs, leitura de env/chaves, escrita fora da pasta) e sinais `M-73`.
//! - `inspecao_id` CSPRNG `>= 128 bits` (TTL `1.800 s`), `resumo_sha256` determinístico verificado
//!   em tempo constante, preservação de edições manuais na atualização (`HAB-08`) e manifesto local
//!   `.nucleo-habilidade.json` com `terceiro: true`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

pub use crate::c5::arquivos_e_previas::EscopoAparelho;
use crate::c5::versoes::{ClassificacaoCaminho, classificar_caminho_relativo};
use crate::c5::{
    AnomaliaUnicodeM73, ErroC5, PapelConta, TipoAtor, TipoSinalTexto, classificar_unicode_m73,
    contem_controle_ou_m73, eh_nome_reservado_windows, gerar_token_csprng_hex,
    igualdade_tempo_constante, normalizar_nfc_basico, sha256_hex, validar_id_area,
    validar_url_https_r12,
};
use crate::texto::{bytes_para_hex, sem_acento_minusculo};

/// Lista fechada dos 6 slugs das habilidades de fábrica limpas do núcleo (`C5-31.1`).
pub const SLUGS_FABRICA: [&str; 6] = [
    "nucleo-navegador",
    "nucleo-video-pesado",
    "nucleo-buscar-web",
    "nucleo-publicar",
    "nucleo-playground",
    "nucleo-criar-app",
];

/// Teto rígido de tamanho descompactado de um pacote/repositório de habilidade (`60 MiB`, `C5-33.2`).
pub const LIMITE_BYTES_HABILIDADE: u64 = 62_914_560;

/// Teto rígido de quantidade de arquivos por habilidade (`2.000`, `C5-33.2`).
pub const LIMITE_ARQUIVOS_HABILIDADE: usize = 2_000;

/// TTL obrigatório da sessão de quarentena pré-instalação (`30 min = 1.800 s`, `C5-34.1`).
pub const TTL_QUARENTENA_SEGUNDOS: i64 = 1_800;

/// Entropia mínima do `inspecao_id` (`16` bytes = `128` bits CSPRNG, `C5-34.1`).
pub const BYTES_ENTROPIA_INSPECAO_ID: usize = 16;

/// Nome canônico do manifesto local de proveniência gravado na pasta instalada (`C5-34.2`).
pub const NOME_MANIFESTO_HABILIDADE: &str = ".nucleo-habilidade.json";

/// Teto de tamanho do campo `description` no `SKILL.md`.
pub const MAX_DESCRICAO_SKILL_CHARS: usize = 1_024;

/// Teto de registros detalhados acumulados por arquivo em `anomalias_m73` e `padroes_risco`.
pub const MAX_ACHADOS_POR_ARQUIVO: usize = 200;

/// Teto total de registros detalhados acumulados em `anomalias_m73` e `padroes_risco`.
pub const MAX_ACHADOS_TOTAL: usize = 1_000;

/// Lista fechada de identificadores SPDX permissivos aprovados sem bloqueio (`C5-34.1-bis`).
pub const LICENCAS_SPDX_APROVADAS: [&str; 7] = [
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "CC0-1.0",
];

/// Sentinela canônico SPDX quando a licença está ausente ou não identificável (`C5-34.1-bis`).
pub const LICENCA_SPDX_NOASSERTION: &str = "NOASSERTION";

/// Motivo fechado de bloqueio para licenças copyleft fortes (`AGPL-*`/`GPL-*`, `C5-34.1-bis`).
pub const MOTIVO_BLOQUEIO_LICENCA_VEDADA: &str = "licenca_vedada";

/// Motivo fechado de bloqueio para licenças não-permissivas que exigem aceite Nível 3 (`C5-34.1-bis`).
pub const MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE: &str = "licenca_requer_aceite";

/// Teto de leitura de `.nucleo-habilidade.json` em disco durante checagem de integridade (`4 MiB`).
pub const MAX_TAMANHO_MANIFESTO_DISCO_BYTES: u64 = 4 * 1024 * 1024;

/// Profundidade máxima de subdiretórios percorridos na leitura de integridade e coleta de órfãos (`C5-34.3`).
pub const MAX_PROFUNDIDADE_HABILIDADE: usize = 32;

/// Teto de comprimento de `autor_origem`.
pub const MAX_AUTOR_ORIGEM_CHARS: usize = 256;

const EXTENSOES_SCRIPTS_EXECUTAVEIS: [&str; 17] = [
    ".sh", ".bash", ".zsh", ".mjs", ".js", ".cjs", ".ts", ".py", ".rb", ".pl", ".ps1", ".bat",
    ".cmd", ".exe", ".dll", ".so", ".dylib",
];

// =========================================================================
// 1. Modelo das 3 camadas, busca e regras de catálogo (C5-31, C5-32)
// =========================================================================

/// Camadas do catálogo de habilidades (`C5-31.1` / §8.1 `habilidades_instaladas`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CamadaHabilidade {
    Fabrica,
    Area,
    Pasta,
    Pessoal,
}

impl CamadaHabilidade {
    const fn ordem_precedencia(self) -> u8 {
        match self {
            Self::Fabrica => 0,
            Self::Area => 1,
            Self::Pasta => 2,
            Self::Pessoal => 3,
        }
    }
}

/// Origem persistida no catálogo (`habilidades_instaladas.origem`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemHabilidade {
    Fabrica,
    Local,
    Pasta,
    Arquivo,
    Repositorio,
}

/// Origens controladas aceitas na instalação sem loja comunitária (`C5-33.2`, `D6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemInstalacaoHabilidade {
    Pasta,
    Arquivo,
    Repositorio,
}

impl From<OrigemInstalacaoHabilidade> for OrigemHabilidade {
    fn from(orig: OrigemInstalacaoHabilidade) -> Self {
        match orig {
            OrigemInstalacaoHabilidade::Pasta => Self::Pasta,
            OrigemInstalacaoHabilidade::Arquivo => Self::Arquivo,
            OrigemInstalacaoHabilidade::Repositorio => Self::Repositorio,
        }
    }
}

/// Modo de sessão de quarentena pré-instalação (`C5-33.3`, `habilidades_quarentena.modo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoQuarentenaHabilidade {
    Unica,
    Pacote,
}

impl ModoQuarentenaHabilidade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unica => "unica",
            Self::Pacote => "pacote",
        }
    }
}

/// Escopo alvo informado na inspeção e instalação (`C5-34.1`, `habilidades_quarentena`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAlvoHabilidade {
    Pessoal,
    Equipe,
    Pasta,
}

impl EscopoAlvoHabilidade {
    pub const fn camada_destino(self) -> CamadaHabilidade {
        match self {
            Self::Pessoal => CamadaHabilidade::Pessoal,
            Self::Equipe => CamadaHabilidade::Area,
            Self::Pasta => CamadaHabilidade::Pasta,
        }
    }
}

/// Retorna `true` se `slug` pertence à lista fechada das 6 habilidades de fábrica (`C5-31.1`).
pub fn eh_slug_fabrica(slug: &str) -> bool {
    SLUGS_FABRICA.contains(&slug)
}

/// Valida um slug de habilidade contra `^[a-z0-9][a-z0-9-]{0,62}$` (`C5-34.1`).
pub fn validar_slug_habilidade(slug: &str) -> Result<(), ErroC5> {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(ErroC5::improprio(
            "habilidade.slug_invalido",
            "Slug de habilidade deve ter entre 1 e 63 caracteres.",
        ));
    }
    let primeiro_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let resto_ok = bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !primeiro_ok || !resto_ok {
        return Err(ErroC5::improprio(
            "habilidade.slug_invalido",
            format!("Slug de habilidade '{slug}' não casa com ^[a-z0-9][a-z0-9-]{{0,62}}$."),
        ));
    }
    Ok(())
}

/// Entrada do catálogo consolidado de habilidades (`C5-31`, `C5-32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCatalogoHabilidade {
    pub id: String,
    pub slug: String,
    pub nome: String,
    pub descricao: String,
    pub camada: CamadaHabilidade,
    pub origem: OrigemHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pessoa: Option<String>,
    pub terceiro: bool,
    pub ligada: bool,
}

/// Filtros combinados aceitos por `GET /api/v1/habilidades` (`C5-32.1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiltroCatalogoHabilidade {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camada: Option<CamadaHabilidade>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origem: Option<OrigemHabilidade>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ligada: Option<bool>,
}

/// Resposta de consulta do catálogo de habilidades (`C5-31.3`, `C5-32.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaCatalogoHabilidade {
    pub itens: Vec<ItemCatalogoHabilidade>,
    /// Presente exclusivamente para `administrador` (`HAB-16`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pessoais_qtd: Option<usize>,
}

/// Consulta o catálogo aplicando privacidade por camada, busca multi-palavra sem acento e
/// case-insensitive (`C5-32.1`), filtros combinados e `pessoais_qtd` apenas para `administrador`
/// (`HAB-16`).
pub fn consultar_catalogo_habilidades(
    itens: &[ItemCatalogoHabilidade],
    pessoa_atual: &str,
    papel: PapelConta,
    filtro: &FiltroCatalogoHabilidade,
) -> RespostaCatalogoHabilidade {
    let palavras_busca: Vec<String> = filtro
        .q
        .as_deref()
        .map(|q| {
            sem_acento_minusculo(q)
                .split_whitespace()
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut pessoais_visiveis_admin: usize = 0;
    let mut filtrados: Vec<ItemCatalogoHabilidade> = Vec::new();

    for item in itens {
        // Isolamento de visibilidade por camada (`C5-31.1`):
        match item.camada {
            CamadaHabilidade::Fabrica => {}
            CamadaHabilidade::Area | CamadaHabilidade::Pasta => {
                if let Some(area_req) = filtro.area_id.as_deref()
                    && item.area_id.as_deref() != Some(area_req)
                {
                    continue;
                }
            }
            CamadaHabilidade::Pessoal => {
                if item.pessoa.as_deref() != Some(pessoa_atual) {
                    continue;
                }
                pessoais_visiveis_admin = pessoais_visiveis_admin.saturating_add(1);
            }
        }

        if let Some(cam) = filtro.camada
            && item.camada != cam
        {
            continue;
        }
        if let Some(orig) = filtro.origem
            && item.origem != orig
        {
            continue;
        }
        if let Some(lig) = filtro.ligada
            && item.ligada != lig
        {
            continue;
        }

        if !palavras_busca.is_empty() {
            let corpus = sem_acento_minusculo(&format!(
                "{} {} {} {}",
                item.nome,
                item.slug,
                item.descricao,
                item.pasta_rel.as_deref().unwrap_or("")
            ));
            if !palavras_busca.iter().all(|p| corpus.contains(p.as_str())) {
                continue;
            }
        }

        filtrados.push(item.clone());
    }

    filtrados.sort_by(|a, b| {
        a.camada
            .ordem_precedencia()
            .cmp(&b.camada.ordem_precedencia())
            .then_with(|| a.slug.cmp(&b.slug))
            .then_with(|| a.id.cmp(&b.id))
    });

    let pessoais_qtd = if papel.eh_administrador() {
        Some(pessoais_visiveis_admin)
    } else {
        None
    };

    RespostaCatalogoHabilidade {
        itens: filtrados,
        pessoais_qtd,
    }
}

/// Plano determinístico de promoção de habilidade `pessoal -> area` sem duplicar (`C5-32.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoPromocaoHabilidade {
    pub habilidade_id: String,
    pub slug: String,
    pub camada_origem: CamadaHabilidade,
    pub camada_destino: CamadaHabilidade,
    pub area_destino: String,
    pub mover_sem_duplicar: bool,
}

/// Avalia a promoção `pessoal -> area` (`C5-32.4`): exige `administrador + tipo_ator == pessoa`,
/// verifica titularidade da habilidade pessoal (`ator_pessoa == habilidade.pessoa`), recusa
/// habilidades de fábrica (`403`), exige camada `pessoal` (`400`) e recusa colisão de `slug`
/// na área (`409`).
pub fn avaliar_promocao_habilidade(
    habilidade: &ItemCatalogoHabilidade,
    area_destino: &str,
    slugs_existentes_na_area: &[String],
    ator_pessoa: &str,
    papel: PapelConta,
    tipo_ator: TipoAtor,
) -> Result<PlanoPromocaoHabilidade, ErroC5> {
    if tipo_ator != TipoAtor::Pessoa || !papel.eh_administrador() {
        return Err(ErroC5::proibido(
            "habilidade.promocao_proibida",
            "Promover habilidade para a área exige administrador humano.",
        ));
    }
    if habilidade.camada == CamadaHabilidade::Fabrica || eh_slug_fabrica(&habilidade.slug) {
        return Err(ErroC5::proibido(
            "habilidade.fabrica_imutavel",
            "Habilidades de fábrica não podem ser promovidas nem alteradas.",
        ));
    }
    if habilidade.camada != CamadaHabilidade::Pessoal {
        return Err(ErroC5::invalido(
            "habilidade.camada_invalida_promocao",
            "Apenas habilidades na camada pessoal podem ser promovidas para a área.",
        ));
    }
    if habilidade.pessoa.as_deref() != Some(ator_pessoa) {
        return Err(ErroC5::proibido(
            "habilidade.promocao_alheia",
            "Não é permitido promover habilidade pessoal pertencente a outro titular.",
        ));
    }
    validar_id_area(area_destino)?;
    if slugs_existentes_na_area
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&habilidade.slug))
    {
        return Err(ErroC5::conflito(
            "habilidade.colisao_slug",
            format!(
                "Já existe uma habilidade com slug '{}' na área '{area_destino}'.",
                habilidade.slug
            ),
        ));
    }
    Ok(PlanoPromocaoHabilidade {
        habilidade_id: habilidade.id.clone(),
        slug: habilidade.slug.clone(),
        camada_origem: CamadaHabilidade::Pessoal,
        camada_destino: CamadaHabilidade::Area,
        area_destino: area_destino.to_owned(),
        mover_sem_duplicar: true,
    })
}

/// Avalia a remoção de uma habilidade (`C5-32` / `C5-34.3` / §5.2): recusa `tipo_ator == servico`
/// (`403`), recusa `camada == fabrica` (`403`) e exige titular (em `pessoal`), `administrador`
/// (em `area`) ou `administrador` / `operador` autorizado da área (em `pasta`, nunca `somente_leitura`).
pub fn avaliar_remocao_habilidade_com_operador(
    habilidade: &ItemCatalogoHabilidade,
    ator_pessoa: &str,
    papel: PapelConta,
    tipo_ator: TipoAtor,
    operador_area: bool,
) -> Result<(), ErroC5> {
    if tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "habilidade.somente_pessoa",
            "Remoção de habilidade exige ação humana.",
        ));
    }
    if habilidade.camada == CamadaHabilidade::Fabrica || eh_slug_fabrica(&habilidade.slug) {
        return Err(ErroC5::proibido(
            "habilidade.fabrica_imutavel",
            "Habilidades de fábrica não podem ser removidas.",
        ));
    }
    match habilidade.camada {
        CamadaHabilidade::Fabrica => Err(ErroC5::proibido(
            "habilidade.fabrica_imutavel",
            "Habilidades de fábrica não podem ser removidas.",
        )),
        CamadaHabilidade::Pessoal => {
            if habilidade.pessoa.as_deref() == Some(ator_pessoa) {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "habilidade.sem_permissao",
                    "Apenas o titular pode remover uma habilidade pessoal.",
                ))
            }
        }
        CamadaHabilidade::Area => {
            if papel.eh_administrador() {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "habilidade.sem_permissao",
                    "Apenas administrador pode remover habilidade de área.",
                ))
            }
        }
        CamadaHabilidade::Pasta => {
            if papel.eh_administrador() || operador_area {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "habilidade.sem_permissao",
                    "Remover habilidade de pasta exige administrador ou operador autorizado da área.",
                ))
            }
        }
    }
}

/// Avalia a remoção de uma habilidade (`C5-32` / §5.2): atalho conservador sem papel de operador.
pub fn avaliar_remocao_habilidade(
    habilidade: &ItemCatalogoHabilidade,
    ator_pessoa: &str,
    papel: PapelConta,
    tipo_ator: TipoAtor,
) -> Result<(), ErroC5> {
    avaliar_remocao_habilidade_com_operador(habilidade, ator_pessoa, papel, tipo_ator, false)
}

/// Avalia ligar/desligar habilidade (`PATCH /api/v1/habilidades/{id}`, `C5-32.3`).
pub fn avaliar_alternar_habilidade(
    habilidade: &ItemCatalogoHabilidade,
    ator_pessoa: &str,
    papel: PapelConta,
    tipo_ator: TipoAtor,
    operador_area: bool,
) -> Result<(), ErroC5> {
    if tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "habilidade.somente_pessoa",
            "Alterar estado de habilidade exige ação humana.",
        ));
    }
    match habilidade.camada {
        CamadaHabilidade::Pessoal => {
            if habilidade.pessoa.as_deref() == Some(ator_pessoa) {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "habilidade.sem_permissao",
                    "Apenas o titular pode ligar ou desligar habilidade pessoal.",
                ))
            }
        }
        CamadaHabilidade::Area | CamadaHabilidade::Pasta => {
            if papel.eh_administrador() || operador_area {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "habilidade.sem_permissao",
                    "Ligar ou desligar habilidade da área exige administrador ou operador autorizado.",
                ))
            }
        }
        CamadaHabilidade::Fabrica => {
            if papel.eh_administrador() {
                Ok(())
            } else {
                Err(ErroC5::proibido(
                    "habilidade.sem_permissao",
                    "Apenas administrador pode alterar o estado global de habilidade de fábrica.",
                ))
            }
        }
    }
}

// =========================================================================
// 2. Validação anti-zip-slip, tetos 60 MiB / 2.000 arquivos e URL R12
// =========================================================================

/// Tipo de entrada em um pacote/pasta/repositório submetido à quarentena (`C5-33.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEntradaPacote {
    Arquivo,
    Diretorio,
    Symlink,
    Hardlink,
}

/// Entrada individual de pacote/repositório avaliada durante a inspeção em quarentena.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaArquivoPacote {
    pub caminho_rel: String,
    pub tipo: TipoEntradaPacote,
    pub conteudo: Vec<u8>,
    #[serde(default)]
    pub tamanho_declarado: Option<u64>,
}

/// Valida um caminho relativo dentro de um pacote de habilidade contra zip-slip (`C5-33.2`):
/// recusa `..`, `.`, caminho absoluto, `:` em qualquer posição, `\`, controles (`\0`, `\n`, `\t`,
/// C0/DEL/C1), anomalias `M-73`, ponto/espaço final, nomes reservados Windows, `.git` e
/// `.nucleo-habilidade.json`.
pub fn validar_caminho_entrada_pacote(caminho: &str) -> Result<String, ErroC5> {
    if caminho.is_empty() || caminho.len() > 1_024 {
        return Err(ErroC5::invalido(
            "habilidade.caminho_invalido",
            "Caminho de entrada no pacote vazio ou acima de 1.024 bytes.",
        ));
    }
    if caminho.starts_with('/')
        || caminho.contains('\\')
        || caminho.contains(':')
        || contem_controle_ou_m73(caminho)
    {
        return Err(ErroC5::invalido(
            "habilidade.zip_slip",
            "Caminho inválido no pacote (absoluto, barra invertida, ':', controle ou anomalia Unicode).",
        ));
    }

    let mut normalizados = Vec::new();
    for seg in caminho.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ErroC5::invalido(
                "habilidade.zip_slip",
                "Caminho do pacote contém segmento proibido ('..', '.' ou vazio).",
            ));
        }
        if seg.len() > 255 {
            return Err(ErroC5::invalido(
                "habilidade.caminho_invalido",
                "Componente de caminho no pacote excede 255 bytes.",
            ));
        }
        if seg.ends_with('.') || seg.ends_with(' ') || eh_nome_reservado_windows(seg) {
            return Err(ErroC5::invalido(
                "habilidade.caminho_invalido",
                "Componente de caminho terminado em ponto/espaço ou nome reservado de dispositivo.",
            ));
        }
        if seg.eq_ignore_ascii_case(".git") {
            return Err(ErroC5::invalido(
                "habilidade.git_proibido",
                "Diretório/arquivo .git não é permitido dentro de pacote de habilidade.",
            ));
        }
        if seg.eq_ignore_ascii_case(NOME_MANIFESTO_HABILIDADE) {
            return Err(ErroC5::invalido(
                "habilidade.manifesto_reservado",
                "Pacote não pode embutir arquivo reservado '.nucleo-habilidade.json'.",
            ));
        }
        normalizados.push(seg);
    }
    if normalizados.len() > 64 {
        return Err(ErroC5::invalido(
            "habilidade.caminho_invalido",
            "Profundidade de caminho no pacote excede 64 níveis.",
        ));
    }
    Ok(normalizados.join("/"))
}

/// Valida um caminho relativo de item selecionado em pacote (`itens_rel`, `C5-33.3` / `C5-05` / `C5-06`).
/// Recusa `..`, `.`, caminho absoluto, `\`, NUL, controles, anomalias `M-73`, `.git`,
/// `.nucleo-habilidade.json` e sequências percent-encoded de escape (`%2e%2e`, `%2f`, `%5c`, `%00`).
pub fn validar_caminho_item_pacote(caminho: &str) -> Result<String, ErroC5> {
    let norm = validar_caminho_entrada_pacote(caminho)?;
    // C5-05, falha fechada: os escapes proibidos são recusados já no texto cru, antes de
    // decodificar. Um nome literal com `%2f` (`a%2fb`) também é recusado.
    let cru = norm.to_ascii_lowercase();
    if cru.contains("%2e%2e") || cru.contains("%2f") || cru.contains("%5c") || cru.contains("%00") {
        return Err(ErroC5::invalido(
            "habilidade.item_rel_invalido",
            "Caminho de item no pacote contém escape percent-encoded proibido (C5-05).",
        ));
    }
    if norm.contains('%') {
        let decodificado = decodificar_percent_unico_estrito(&norm)?;
        let _ = validar_caminho_entrada_pacote(&decodificado)?;
        let low = decodificado.to_ascii_lowercase();
        if low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00")
        {
            return Err(ErroC5::invalido(
                "habilidade.item_rel_invalido",
                "Caminho de item no pacote contém escape percent-encoded proibido (C5-05).",
            ));
        }
    }
    Ok(norm)
}

fn decodificar_percent_unico_estrito(entrada: &str) -> Result<String, ErroC5> {
    let bytes = entrada.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(&h1) = bytes.get(i + 1) else {
                return Err(ErroC5::invalido(
                    "habilidade.item_rel_invalido",
                    "Escape '%' incompleto em caminho de item no pacote.",
                ));
            };
            let Some(&h2) = bytes.get(i + 2) else {
                return Err(ErroC5::invalido(
                    "habilidade.item_rel_invalido",
                    "Escape '%' incompleto em caminho de item no pacote.",
                ));
            };
            let Some(v1) = hex_nibble(h1) else {
                return Err(ErroC5::invalido(
                    "habilidade.item_rel_invalido",
                    "Escape '%XX' inválido em caminho de item no pacote.",
                ));
            };
            let Some(v2) = hex_nibble(h2) else {
                return Err(ErroC5::invalido(
                    "habilidade.item_rel_invalido",
                    "Escape '%XX' inválido em caminho de item no pacote.",
                ));
            };
            out.push((v1 << 4) | v2);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        ErroC5::invalido(
            "habilidade.item_rel_invalido",
            "Caminho de item no pacote decodifica para bytes UTF-8 inválidos.",
        )
    })
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Valida a lista explícita e não vazia `itens_rel` de um pacote multi-item (`C5-33.3`),
/// recusando lista vazia, caminhos inválidos, duplicados (inclusive case-insensitive/NFC) e
/// caminhos sobrepostos (ancestral/descendente).
pub fn validar_lista_itens_rel(itens_rel: &[String]) -> Result<Vec<String>, ErroC5> {
    if itens_rel.is_empty() {
        return Err(ErroC5::invalido(
            "habilidade.itens_rel_vazio",
            "Pacote multi-item exige lista explícita e não vazia em 'itens_rel' (C5-33.3).",
        ));
    }
    if itens_rel.len() > LIMITE_ARQUIVOS_HABILIDADE {
        return Err(ErroC5::grande_demais(
            "habilidade.muitos_itens",
            format!(
                "Lista 'itens_rel' excede o teto máximo de {LIMITE_ARQUIVOS_HABILIDADE} itens."
            ),
        ));
    }
    let mut normalizados: Vec<String> = Vec::with_capacity(itens_rel.len());
    let mut vistos_lower: BTreeSet<String> = BTreeSet::new();
    for cru in itens_rel {
        let norm = validar_caminho_item_pacote(cru)?;
        let chave_lower = normalizar_nfc_basico(&norm).to_lowercase();
        if !vistos_lower.insert(chave_lower) {
            return Err(ErroC5::invalido(
                "habilidade.item_rel_duplicado",
                format!("Caminho duplicado em 'itens_rel': '{norm}'."),
            ));
        }
        normalizados.push(norm);
    }

    // Rejeita quaisquer caminhos sobrepostos (ancestral/descendente), inclusive não adjacentes
    // em ordem lexicográfica ASCII (ex.: `["skills/a", "skills/a-b", "skills/a/sub"]`).
    for chave in &vistos_lower {
        for (idx, b) in chave.bytes().enumerate() {
            if b == b'/' {
                let ancestral = &chave[..idx];
                if vistos_lower.contains(ancestral) {
                    return Err(ErroC5::invalido(
                        "habilidade.item_rel_sobreposto",
                        format!(
                            "Caminhos sobrepostos em 'itens_rel' não são permitidos: '{ancestral}' e '{chave}'."
                        ),
                    ));
                }
            }
        }
    }

    Ok(normalizados)
}

/// Valida URL de repositório de habilidade (`C5-33.2`, `C5-34.1-bis`): exclusivamente `https://`,
/// sem credenciais nem `@` em qualquer posição (fail-closed) e conforme guarda SSRF `R12`.
pub fn validar_url_repositorio_habilidade(url: &str) -> Result<String, ErroC5> {
    validar_url_https_r12(url, true, "habilidade.repositorio_url_invalida")
}

/// Valida `origem_url` de proveniência (`C5-34.1-bis`): exclusivamente `https://` válida sob
/// guarda SSRF `R12`, recusando fail-closed qualquer userinfo ou `@`.
pub fn validar_origem_url_habilidade(url: &str) -> Result<String, ErroC5> {
    validar_url_https_r12(url, true, "habilidade.origem_url_invalida")
}

/// Valida `commit_sha` de proveniência (`C5-34.1-bis` / Nota B1): 7..=64 dígitos hexadecimais ASCII.
pub fn validar_commit_sha_habilidade(sha: &str) -> Result<String, ErroC5> {
    if contem_controle_ou_m73(sha) {
        return Err(ErroC5::invalido(
            "habilidade.commit_sha_invalido",
            "commit_sha contém caracteres de controle ou anomalias Unicode.",
        ));
    }
    let limpo = sha.trim();
    if limpo.len() < 7 || limpo.len() > 64 || !limpo.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ErroC5::invalido(
            "habilidade.commit_sha_invalido",
            "commit_sha deve conter entre 7 e 64 dígitos hexadecimais ASCII.",
        ));
    }
    Ok(limpo.to_ascii_lowercase())
}

/// Valida `autor_origem` (`C5-34.1-bis`): sem controles nem anomalias `M-73`, até 256 caracteres.
pub fn validar_autor_origem_habilidade(autor: &str) -> Result<String, ErroC5> {
    if contem_controle_ou_m73(autor) {
        return Err(ErroC5::invalido(
            "habilidade.autor_origem_invalido",
            "autor_origem contém caracteres de controle ou anomalias Unicode.",
        ));
    }
    let limpo = autor.trim();
    if limpo.chars().count() > MAX_AUTOR_ORIGEM_CHARS {
        return Err(ErroC5::invalido(
            "habilidade.autor_origem_invalido",
            format!("autor_origem excede o limite de {MAX_AUTOR_ORIGEM_CHARS} caracteres."),
        ));
    }
    Ok(limpo.to_owned())
}

fn inferir_autor_de_url_https(url: &str) -> Option<String> {
    let sem_esq = url.strip_prefix("https://")?;
    let mut partes = sem_esq.split('/');
    let _host = partes.next()?;
    let dono = partes.next()?.trim();
    if dono.is_empty()
        || dono.len() > 128
        || dono.contains('@')
        || dono.contains('?')
        || dono.contains('#')
        || contem_controle_ou_m73(dono)
    {
        return None;
    }
    Some(dono.to_owned())
}

// =========================================================================
// 2-bis. Classificação SPDX e extração de licença por item (C5-34.1-bis)
// =========================================================================

/// Classificação fail-closed de uma licença SPDX (`C5-34.1-bis`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificacaoLicencaSpdx {
    /// Uma das 7 licenças permissivas aprovadas (`MIT`, `Apache-2.0`, `BSD-2-Clause`,
    /// `BSD-3-Clause`, `ISC`, `0BSD`, `CC0-1.0`).
    Aprovada,
    /// Licença não-permissiva, desconhecida ou `NOASSERTION`: bloqueada por padrão (`422`),
    /// exigindo aceite explícito Nível 3 + aparelho `admin` + `administrador` + `pessoa`.
    RequerAceite,
    /// Copyleft forte (`AGPL-*` ou `GPL-*`, inclusive em expressões compostas; exceto `LGPL-*`):
    /// sempre vedada (`422`), sem opção de aceite.
    Vedada,
}

/// Resultado determinístico da normalização e classificação de uma licença SPDX (`C5-34.1-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoLicencaSpdx {
    pub licenca_spdx: String,
    pub classificacao: ClassificacaoLicencaSpdx,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bloqueado_motivo: Option<String>,
}

/// Classificação individual de um item inspecionado (`C5-34.1-bis`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificacaoItemPacote {
    Aprovado,
    BloqueadoLicenca,
    BloqueadoVedada,
    Invalido,
}

fn remover_controles_e_m73_compacto(texto: &str) -> String {
    texto
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            !(cp <= 0x1F || (0x7F..=0x9F).contains(&cp) || classificar_unicode_m73(c).is_some())
        })
        .collect()
}

fn normalizar_palavras_ascii_upper(texto: &str) -> String {
    let mut out = String::with_capacity(texto.len());
    let mut em_espaco = true;
    for ch in texto.chars() {
        let cp = ch as u32;
        if cp <= 0x1F || (0x7F..=0x9F).contains(&cp) || classificar_unicode_m73(ch).is_some() {
            if !em_espaco {
                out.push(' ');
                em_espaco = true;
            }
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            em_espaco = false;
        } else if !em_espaco {
            out.push(' ');
            em_espaco = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn contem_sigla_licenca_token(upper: &str, token: &str) -> bool {
    let bytes = upper.as_bytes();
    let tlen = token.len();
    let mut pos = 0;
    while pos + tlen <= bytes.len() {
        let Some(rel) = upper.get(pos..).and_then(|s| s.find(token)) else {
            break;
        };
        let idx = pos + rel;
        let antes_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphabetic();
        let fim = idx + tlen;
        let depois_ok = fim == bytes.len() || !bytes[fim].is_ascii_alphabetic();
        if antes_ok && depois_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn contem_token_gpl_forte_explicito(upper: &str) -> bool {
    let sem_lgpl = upper.replace("LGPL", "L_PL");
    for padrao in [
        "GPL-1", "GPL-2", "GPL-3", "GPLV1", "GPLV2", "GPLV3", "GPL V1", "GPL V2", "GPL V3",
    ] {
        let bytes = sem_lgpl.as_bytes();
        let plen = padrao.len();
        let mut pos = 0;
        while pos + plen <= bytes.len() {
            let Some(rel) = sem_lgpl.get(pos..).and_then(|s| s.find(padrao)) else {
                break;
            };
            let idx = pos + rel;
            let antes_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphabetic();
            if antes_ok {
                return true;
            }
            pos = idx + 1;
        }
    }
    false
}

fn contem_nome_gnu_copyleft_forte(norm_palavras: &str) -> bool {
    if norm_palavras.contains("GNU AFFERO")
        || norm_palavras.contains("AFFERO GENERAL PUBLIC LICENSE")
        || norm_palavras.contains("AFFERO GENERAL PUBLIC LICENCE")
    {
        return true;
    }
    let sem_lgpl = norm_palavras
        .replace("GNU LESSER GENERAL PUBLIC", "GNU_L_GPL")
        .replace("GNU LIBRARY GENERAL PUBLIC", "GNU_L_GPL");
    sem_lgpl.contains("GNU GENERAL PUBLIC")
}

fn contem_copyleft_forte_vedada(texto: &str) -> bool {
    // 1. Texto original (ex.: AGPL-3.0, GPL-3.0-only, MIT/GPL-3.0-only, MIT+AGPL-3.0).
    let upper = texto.to_ascii_uppercase();
    if upper.contains("AGPL") || upper.replace("LGPL", "L_PL").contains("GPL") {
        return true;
    }
    // 2. Após remover controles e invisíveis/bidi M-73 sem inserir espaço
    //    (ex.: "G\tPL-3.0-only", "A\nGPL-3.0-only", "G\u{200B}PL-3.0-only").
    let compacto_upper = remover_controles_e_m73_compacto(texto).to_ascii_uppercase();
    if compacto_upper.contains("AGPL") || compacto_upper.replace("LGPL", "L_PL").contains("GPL") {
        return true;
    }
    // 3. Nomes por extenso (ex.: "GNU General Public License v3.0",
    //    "GNU Affero General Public License v3.0", exceto Lesser/Library).
    let norm_palavras = normalizar_palavras_ascii_upper(texto);
    if contem_nome_gnu_copyleft_forte(&norm_palavras) {
        return true;
    }
    let norm_compacto = normalizar_palavras_ascii_upper(&compacto_upper);
    contem_nome_gnu_copyleft_forte(&norm_compacto)
}

fn sanitizar_linha_para_relatorio(cru: &str) -> String {
    cru.chars()
        .map(|c| {
            let cp = c as u32;
            if cp <= 0x1F || (0x7F..=0x9F).contains(&cp) || classificar_unicode_m73(c).is_some() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn canonicalizar_rotulo_vedada(licenca_crua: &str) -> String {
    let compacto = remover_controles_e_m73_compacto(licenca_crua);
    let compacto_trim = compacto.trim();
    let compacto_up = compacto_trim.to_ascii_uppercase();
    if compacto_up.contains("AFFERO") || compacto_up.contains("AGPL") {
        if compacto_up.contains("AGPL") && !contem_controle_ou_m73(compacto_trim) {
            return compacto_trim.to_owned();
        }
        return if compacto_up.contains("VERSION 1") || compacto_up.contains("V1") {
            "AGPL-1.0-only".to_owned()
        } else {
            "AGPL-3.0-only".to_owned()
        };
    }
    if compacto_up.replace("LGPL", "L_PL").contains("GPL") && !contem_controle_ou_m73(compacto_trim)
    {
        return compacto_trim.to_owned();
    }
    let limpa = sanitizar_linha_para_relatorio(licenca_crua);
    let limpa_up = limpa.to_ascii_uppercase();
    if limpa_up.contains("VERSION 3") || limpa_up.contains("V3") || limpa_up.contains("3.0") {
        "GPL-3.0-only".to_owned()
    } else if limpa_up.contains("VERSION 2") || limpa_up.contains("V2") || limpa_up.contains("2.0")
    {
        "GPL-2.0-only".to_owned()
    } else if limpa_up.contains("VERSION 1") || limpa_up.contains("V1") || limpa_up.contains("1.0")
    {
        "GPL-1.0-only".to_owned()
    } else if !limpa.is_empty() && limpa_up.replace("LGPL", "L_PL").contains("GPL") {
        limpa
    } else {
        "GPL-3.0-only".to_owned()
    }
}

/// Normaliza e classifica uma expressão/identificador de licença SPDX de forma estritamente
/// fail-closed (`C5-34.1-bis`, alinhado aos `CHECK`s da Seção 8.1):
/// - `AGPL-*` / `GPL-*` (inclusive em expressões compostas com `/`, `+`, `OR`, `AND`, parênteses,
///   formas por extenso `"GNU General Public License"` / `"GNU Affero General Public License"`, ou
///   quebradas por controles/`M-73`; exceto `LGPL-*` / `Lesser`/`Library`) -> `Vedada`
///   (`bloqueado_motivo = "licenca_vedada"`).
/// - Qualquer controle (`\t`, `\n`, `\r`, C0/DEL/C1) ou anomalia `M-73` não vedada ->
///   normaliza para `"NOASSERTION"` (`RequerAceite`, nunca aprovada automaticamente).
/// - Exatamente uma das 7 aprovadas (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`,
///   `0BSD`, `CC0-1.0`) -> `Aprovada` (canônica, `bloqueado_motivo = None`).
/// - Vazia, `"NOASSERTION"`, `CC-BY-SA-*`, `LGPL-*`, `MPL-*`, composta permissiva ou desconhecida ->
///   `RequerAceite` (`bloqueado_motivo = "licenca_requer_aceite"`).
pub fn classificar_licenca_spdx(licenca_crua: &str) -> ResultadoLicencaSpdx {
    if contem_copyleft_forte_vedada(licenca_crua) {
        return ResultadoLicencaSpdx {
            licenca_spdx: canonicalizar_rotulo_vedada(licenca_crua),
            classificacao: ClassificacaoLicencaSpdx::Vedada,
            bloqueado_motivo: Some(MOTIVO_BLOQUEIO_LICENCA_VEDADA.to_owned()),
        };
    }

    if contem_controle_ou_m73(licenca_crua) {
        return ResultadoLicencaSpdx {
            licenca_spdx: LICENCA_SPDX_NOASSERTION.to_owned(),
            classificacao: ClassificacaoLicencaSpdx::RequerAceite,
            bloqueado_motivo: Some(MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE.to_owned()),
        };
    }

    let trimmed = licenca_crua.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case(LICENCA_SPDX_NOASSERTION)
        || trimmed.chars().count() > 128
    {
        return ResultadoLicencaSpdx {
            licenca_spdx: LICENCA_SPDX_NOASSERTION.to_owned(),
            classificacao: ClassificacaoLicencaSpdx::RequerAceite,
            bloqueado_motivo: Some(MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE.to_owned()),
        };
    }

    for aprovada in LICENCAS_SPDX_APROVADAS {
        if trimmed.eq_ignore_ascii_case(aprovada) {
            return ResultadoLicencaSpdx {
                licenca_spdx: aprovada.to_owned(),
                classificacao: ClassificacaoLicencaSpdx::Aprovada,
                bloqueado_motivo: None,
            };
        }
    }

    ResultadoLicencaSpdx {
        licenca_spdx: trimmed.to_owned(),
        classificacao: ClassificacaoLicencaSpdx::RequerAceite,
        bloqueado_motivo: Some(MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE.to_owned()),
    }
}

/// Combina múltiplos resultados de licença em modo estritamente fail-closed:
/// `Vedada > RequerAceite > consenso único de Aprovada`.
fn combinar_resultados_licenca(candidatos: &[ResultadoLicencaSpdx]) -> ResultadoLicencaSpdx {
    if candidatos.is_empty() {
        return classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION);
    }
    if let Some(vedada) = candidatos
        .iter()
        .find(|c| c.classificacao == ClassificacaoLicencaSpdx::Vedada)
    {
        return vedada.clone();
    }
    if let Some(req) = candidatos
        .iter()
        .find(|c| c.classificacao == ClassificacaoLicencaSpdx::RequerAceite)
    {
        return req.clone();
    }
    let mut unicos: BTreeSet<String> = BTreeSet::new();
    for c in candidatos {
        unicos.insert(c.licenca_spdx.clone());
    }
    if unicos.len() == 1
        && let Some(primeiro) = candidatos.first()
    {
        return primeiro.clone();
    }
    let combinada: Vec<String> = unicos.into_iter().collect();
    classificar_licenca_spdx(&combinada.join(" AND "))
}

/// Retorna `true` se o basename de `caminho_ou_nome` corresponde a arquivo de licença (`LICENSE*`,
/// `LICENCE*` ou `COPYING*`, insensível a maiúsculas) em qualquer profundidade do item.
pub fn eh_nome_arquivo_licenca(caminho_ou_nome: &str) -> bool {
    let nome_arquivo = caminho_ou_nome
        .rsplit('/')
        .next()
        .unwrap_or(caminho_ou_nome);
    if nome_arquivo.is_empty() {
        return false;
    }
    let up = nome_arquivo.to_ascii_uppercase();
    up == "LICENSE"
        || up.starts_with("LICENSE.")
        || up.starts_with("LICENSE-")
        || up.starts_with("LICENSE_")
        || up == "LICENCE"
        || up.starts_with("LICENCE.")
        || up.starts_with("LICENCE-")
        || up.starts_with("LICENCE_")
        || up == "COPYING"
        || up.starts_with("COPYING.")
        || up.starts_with("COPYING-")
        || up.starts_with("COPYING_")
}

/// Detecta identificador SPDX a partir do conteúdo textual de um arquivo `LICENSE*`/`COPYING*`
/// (`C5-34.1-bis`). **Nunca** retorna cedo apenas pelo cabeçalho `SPDX-License-Identifier:` —
/// varre o corpo inteiro em busca de copyleft forte (`AGPL`/`GPL`) e cláusulas restritivas ou
/// não aprovadas (`BSL`, `Commons Clause`, `SSPL`, `BSD-4-Clause`, `NonCommercial`, etc.),
/// combinando todas as evidências de forma fail-closed. Retorna `None` quando o texto não é
/// identificável com segurança (mapeado para `"NOASSERTION"` pelo chamador).
pub fn detectar_licenca_de_texto_license(texto: &str) -> Option<String> {
    let trimmed = texto.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut candidatos: Vec<ResultadoLicencaSpdx> = Vec::new();
    let mut tem_header_spdx = false;

    for linha in texto.lines() {
        let l = linha.trim();
        let lower = l.to_ascii_lowercase();
        if let Some(pos) = lower.find("spdx-license-identifier:") {
            let resto = l
                .get(pos + "spdx-license-identifier:".len()..)
                .unwrap_or("")
                .trim()
                .trim_end_matches("*/")
                .trim_end_matches("-->")
                .trim();
            if !resto.is_empty() {
                tem_header_spdx = true;
                candidatos.push(classificar_licenca_spdx(resto));
            }
        }
    }

    // Arquivo de linha única declarando diretamente o identificador ou expressão SPDX.
    if !tem_header_spdx
        && !trimmed.contains('\n')
        && !trimmed.contains('\r')
        && trimmed.chars().count() <= 128
    {
        if contem_copyleft_forte_vedada(trimmed) {
            return Some(classificar_licenca_spdx(trimmed).licenca_spdx);
        }
        for aprovada in LICENCAS_SPDX_APROVADAS {
            if trimmed.eq_ignore_ascii_case(aprovada) {
                return Some(aprovada.to_owned());
            }
        }
        let up_single = trimmed.to_ascii_uppercase();
        if up_single.starts_with("CC-BY")
            || up_single.starts_with("LGPL")
            || up_single.starts_with("MPL")
            || up_single.starts_with("EPL")
            || up_single.starts_with("EUPL")
            || up_single.starts_with("CDDL")
            || up_single.starts_with("BUSL")
            || up_single.starts_with("SSPL")
            || up_single.starts_with("BSD-4")
            || up_single == "NOASSERTION"
            || up_single == "UNLICENSED"
        {
            return Some(trimmed.to_owned());
        }
    }

    let upper = trimmed.to_ascii_uppercase();
    let compacto_upper = remover_controles_e_m73_compacto(trimmed).to_ascii_uppercase();
    let norm_palavras = normalizar_palavras_ascii_upper(trimmed);

    // 1. Copyleft forte (`AGPL` / `GPL`) e `LGPL` varridos no corpo inteiro (sem retorno precoce).
    if norm_palavras.contains("GNU AFFERO")
        || norm_palavras.contains("AFFERO GENERAL PUBLIC LICENSE")
        || norm_palavras.contains("AFFERO GENERAL PUBLIC LICENCE")
        || contem_sigla_licenca_token(&upper, "AGPL")
        || contem_sigla_licenca_token(&compacto_upper, "AGPL")
    {
        let id = if upper.contains("VERSION 1") || upper.contains("AGPL-1") {
            "AGPL-1.0-only"
        } else {
            "AGPL-3.0-only"
        };
        candidatos.push(classificar_licenca_spdx(id));
    }

    let eh_lgpl = norm_palavras.contains("GNU LESSER GENERAL PUBLIC")
        || norm_palavras.contains("GNU LIBRARY GENERAL PUBLIC")
        || contem_sigla_licenca_token(&upper, "LGPL");
    if eh_lgpl {
        let id = if upper.contains("VERSION 3") || upper.contains("LGPL-3") {
            "LGPL-3.0-only"
        } else if upper.contains("VERSION 2.1") || upper.contains("LGPL-2.1") {
            "LGPL-2.1-only"
        } else if upper.contains("VERSION 2") || upper.contains("LGPL-2.0") {
            "LGPL-2.0-only"
        } else {
            "LGPL-3.0-only"
        };
        candidatos.push(classificar_licenca_spdx(id));
    }

    let norm_sem_lgpl = norm_palavras
        .replace("GNU LESSER GENERAL PUBLIC", "GNU_L_GPL")
        .replace("GNU LIBRARY GENERAL PUBLIC", "GNU_L_GPL");
    let upper_sem_lgpl = upper.replace("LGPL", "L_PL");
    let compacto_sem_lgpl = compacto_upper.replace("LGPL", "L_PL");
    let linha_cabecalho_gpl = texto.lines().any(|l| {
        let n = normalizar_palavras_ascii_upper(l)
            .replace("GNU LESSER GENERAL PUBLIC", "GNU_L_GPL")
            .replace("GNU LIBRARY GENERAL PUBLIC", "GNU_L_GPL");
        n.starts_with("GNU GENERAL PUBLIC")
    });
    let tem_gpl_forte = contem_token_gpl_forte_explicito(&upper)
        || contem_token_gpl_forte_explicito(&compacto_upper)
        || linha_cabecalho_gpl
        || norm_sem_lgpl.contains("GNU GENERAL PUBLIC")
        || contem_sigla_licenca_token(&upper_sem_lgpl, "GPL")
        || contem_sigla_licenca_token(&compacto_sem_lgpl, "GPL");
    if tem_gpl_forte {
        let id = if upper.contains("VERSION 3")
            || upper.contains("GPL-3")
            || upper.contains("GPLV3")
        {
            "GPL-3.0-only"
        } else if upper.contains("VERSION 2") || upper.contains("GPL-2") || upper.contains("GPLV2")
        {
            "GPL-2.0-only"
        } else if upper.contains("VERSION 1") || upper.contains("GPL-1") || upper.contains("GPLV1")
        {
            "GPL-1.0-only"
        } else {
            "GPL-3.0-only"
        };
        candidatos.push(classificar_licenca_spdx(id));
    }

    // 2. Licenças e cláusulas restritivas ou fora das 7 aprovadas (impedem promoção fail-open).
    if norm_palavras.contains("BUSINESS SOURCE LICENSE")
        || norm_palavras.contains("BSL 1 1")
        || upper.contains("BUSL-1.1")
        || upper.contains("BSL-1.1")
    {
        candidatos.push(classificar_licenca_spdx("BUSL-1.1"));
    }
    if norm_palavras.contains("COMMONS CLAUSE") {
        candidatos.push(classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION));
    }
    if norm_palavras.contains("SERVER SIDE PUBLIC LICENSE")
        || contem_sigla_licenca_token(&upper, "SSPL")
    {
        candidatos.push(classificar_licenca_spdx("SSPL-1.0"));
    }
    if norm_palavras.contains("ELASTIC LICENSE") {
        candidatos.push(classificar_licenca_spdx("Elastic-2.0"));
    }
    if norm_palavras.contains("FUNCTIONAL SOURCE LICENSE")
        || norm_palavras.contains("FAIR SOURCE LICENSE")
        || upper.contains("FSL-1.1")
    {
        candidatos.push(classificar_licenca_spdx("FSL-1.1"));
    }
    if norm_palavras.contains("POLYFORM") {
        candidatos.push(classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION));
    }
    // BSD-4-Clause (cláusula de propaganda, fora das 7 aprovadas).
    let eh_bsd_4 = norm_palavras.contains("ALL ADVERTISING MATERIALS MENTIONING FEATURES OR USE")
        || upper.contains("BSD-4-CLAUSE")
        || norm_palavras.contains("4 CLAUSE BSD");
    if eh_bsd_4 {
        candidatos.push(classificar_licenca_spdx("BSD-4-Clause"));
    }
    if norm_palavras.contains("CREATIVE COMMONS")
        && (norm_palavras.contains("ATTRIBUTION SHAREALIKE")
            || norm_palavras.contains("SHAREALIKE")
            || upper.contains("CC-BY-SA")
            || upper.contains("BY-SA"))
    {
        let id = if upper.contains("3.0") {
            "CC-BY-SA-3.0"
        } else if upper.contains("2.0") {
            "CC-BY-SA-2.0"
        } else {
            "CC-BY-SA-4.0"
        };
        candidatos.push(classificar_licenca_spdx(id));
    }
    if norm_palavras.contains("CREATIVE COMMONS")
        && (norm_palavras.contains("NONCOMMERCIAL") || upper.contains("BY-NC"))
    {
        candidatos.push(classificar_licenca_spdx("CC-BY-NC-4.0"));
    }
    if norm_palavras.contains("CREATIVE COMMONS")
        && (norm_palavras.contains("NODERIVS") || upper.contains("BY-ND"))
    {
        candidatos.push(classificar_licenca_spdx("CC-BY-ND-4.0"));
    }
    if norm_palavras.contains("NONCOMMERCIAL")
        || norm_palavras.contains("NON COMMERCIAL")
        || norm_palavras.contains("NOT FOR COMMERCIAL USE")
        || norm_palavras.contains("COMMERCIAL USE IS PROHIBITED")
        || norm_palavras.contains("NOT AN OPEN SOURCE LICENSE")
        || norm_palavras.contains("SOURCE AVAILABLE")
        || norm_palavras.contains("PROPRIETARY LICENSE")
        || norm_palavras.contains("PROPRIETARY SOFTWARE")
        || norm_palavras.contains("NO LICENSE GRANTED")
        || norm_palavras.contains("INTERNAL USE ONLY")
        || norm_palavras.contains("DO NOT DISTRIBUTE")
        || contem_sigla_licenca_token(&upper, "UNLICENSED")
    {
        candidatos.push(classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION));
    }
    if norm_palavras.contains("MOZILLA PUBLIC LICENSE")
        || upper.contains("MPL-2.0")
        || upper.contains("MPL-1.1")
    {
        let id = if upper.contains("1.1") {
            "MPL-1.1"
        } else {
            "MPL-2.0"
        };
        candidatos.push(classificar_licenca_spdx(id));
    }
    if norm_palavras.contains("ECLIPSE PUBLIC LICENSE")
        || upper.contains("EPL-2.0")
        || upper.contains("EPL-1.0")
    {
        let id = if upper.contains("1.0") {
            "EPL-1.0"
        } else {
            "EPL-2.0"
        };
        candidatos.push(classificar_licenca_spdx(id));
    }
    if norm_palavras.contains("EUROPEAN UNION PUBLIC LICENCE") || upper.contains("EUPL-") {
        candidatos.push(classificar_licenca_spdx("EUPL-1.2"));
    }
    if norm_palavras.contains("COMMON DEVELOPMENT AND DISTRIBUTION LICENSE")
        || upper.contains("CDDL-")
    {
        candidatos.push(classificar_licenca_spdx("CDDL-1.0"));
    }
    if norm_palavras.contains("APACHE LICENSE")
        && (norm_palavras.contains("VERSION 1 1") || norm_palavras.contains("VERSION 1 0"))
    {
        candidatos.push(classificar_licenca_spdx("Apache-1.1"));
    }

    // 3. As 7 licenças permissivas aprovadas (coleta TODAS sem retorno precoce).
    if norm_palavras.contains("CC0 1 0 UNIVERSAL")
        || (norm_palavras.contains("CREATIVE COMMONS")
            && norm_palavras.contains("CC0")
            && norm_palavras.contains("PUBLIC DOMAIN"))
    {
        candidatos.push(classificar_licenca_spdx("CC0-1.0"));
    }
    if norm_palavras.contains("ZERO CLAUSE BSD") || norm_palavras.contains("BSD ZERO CLAUSE") {
        candidatos.push(classificar_licenca_spdx("0BSD"));
    }
    if (norm_palavras.contains("APACHE LICENSE") && norm_palavras.contains("VERSION 2 0"))
        || upper.contains("APACHE.ORG/LICENSES/LICENSE-2.0")
    {
        candidatos.push(classificar_licenca_spdx("Apache-2.0"));
    }
    if norm_palavras.contains("ISC LICENSE")
        || (norm_palavras.contains(
            "PERMISSION TO USE COPY MODIFY AND OR DISTRIBUTE THIS SOFTWARE FOR ANY PURPOSE WITH OR WITHOUT FEE IS HEREBY GRANTED",
        ) && norm_palavras.contains("PROVIDED THAT THE ABOVE COPYRIGHT NOTICE"))
    {
        candidatos.push(classificar_licenca_spdx("ISC"));
    }
    if norm_palavras.contains("MIT LICENSE")
        || (norm_palavras
            .contains("PERMISSION IS HEREBY GRANTED FREE OF CHARGE TO ANY PERSON OBTAINING A COPY")
            && norm_palavras.contains("THE SOFTWARE IS PROVIDED"))
    {
        candidatos.push(classificar_licenca_spdx("MIT"));
    }
    if !eh_bsd_4
        && norm_palavras.contains(
            "REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS WITH OR WITHOUT MODIFICATION ARE PERMITTED PROVIDED THAT THE FOLLOWING CONDITIONS ARE MET",
        )
    {
        if norm_palavras.contains("NEITHER THE NAME OF")
            || norm_palavras.contains("ENDORSE OR PROMOTE")
            || norm_palavras.contains("3 CLAUSE")
        {
            candidatos.push(classificar_licenca_spdx("BSD-3-Clause"));
        } else {
            candidatos.push(classificar_licenca_spdx("BSD-2-Clause"));
        }
    }

    if candidatos.is_empty() {
        return None;
    }
    Some(combinar_resultados_licenca(&candidatos).licenca_spdx)
}

fn extrair_licenca_valor_package_json(campo: &serde_json::Value) -> String {
    if let Some(lic) = campo.as_str() {
        return if !lic.trim().is_empty() {
            lic.to_owned()
        } else {
            LICENCA_SPDX_NOASSERTION.to_owned()
        };
    }
    if let Some(obj) = campo.as_object() {
        if let Some(lic) = obj.get("type").and_then(|v| v.as_str())
            && !lic.trim().is_empty()
        {
            return lic.to_owned();
        }
        return LICENCA_SPDX_NOASSERTION.to_owned();
    }
    LICENCA_SPDX_NOASSERTION.to_owned()
}

fn extrair_licenca_de_package_json(bytes: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let mut candidatos: Vec<ResultadoLicencaSpdx> = Vec::new();
    if let Some(campo) = val.get("license") {
        let lic = extrair_licenca_valor_package_json(campo);
        candidatos.push(classificar_licenca_spdx(&lic));
    }
    if let Some(lista) = val.get("licenses") {
        match lista.as_array() {
            Some(itens) if !itens.is_empty() => {
                for item in itens {
                    let lic = extrair_licenca_valor_package_json(item);
                    candidatos.push(classificar_licenca_spdx(&lic));
                }
            }
            _ => {
                candidatos.push(classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION));
            }
        }
    }
    if candidatos.is_empty() {
        None
    } else {
        Some(combinar_resultados_licenca(&candidatos).licenca_spdx)
    }
}

/// Resolve a licença SPDX efetiva de um item segundo `C5-34.1-bis`:
/// - Frontmatter `SKILL.md` e/ou arquivo(s) `LICENSE*`/`COPYING*` do próprio item prevalecem sempre.
/// - Herança da raiz ocorre **somente** quando o item não declara licença no frontmatter nem
///   possui arquivo `LICENSE*`/`COPYING*` próprio.
/// - Conflito entre fontes do item (ex.: frontmatter `MIT` + `LICENSE` `GPL`/`CC-BY-SA`) falha
///   fechado para a classificação mais restritiva (`Vedada` > `RequerAceite`).
/// - Licença ausente ou não identificável normaliza para `"NOASSERTION"` (`RequerAceite`).
pub fn resolver_licenca_item(
    frontmatter_licenca: Option<&str>,
    arquivos_licenca_item: &[(&str, &[u8])],
    licenca_raiz: Option<&ResultadoLicencaSpdx>,
) -> ResultadoLicencaSpdx {
    let fm_presente = frontmatter_licenca.is_some();
    let arquivos_presentes = !arquivos_licenca_item.is_empty();

    if !fm_presente && !arquivos_presentes {
        return match licenca_raiz {
            Some(raiz) => raiz.clone(),
            None => classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION),
        };
    }

    let mut candidatos: Vec<ResultadoLicencaSpdx> = Vec::new();
    if let Some(fm) = frontmatter_licenca {
        candidatos.push(classificar_licenca_spdx(fm));
    }

    for &(_nome, bytes) in arquivos_licenca_item {
        let resultado = match std::str::from_utf8(bytes) {
            Ok(txt) => match detectar_licenca_de_texto_license(txt) {
                Some(spdx) => classificar_licenca_spdx(&spdx),
                None => classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION),
            },
            Err(_) => classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION),
        };
        candidatos.push(resultado);
    }

    combinar_resultados_licenca(&candidatos)
}

fn extrair_licenca_raiz_pacote(
    arquivos_raiz_licenca: &[(&str, &[u8])],
    package_json_raiz: Option<&[u8]>,
) -> Option<ResultadoLicencaSpdx> {
    let mut candidatos: Vec<ResultadoLicencaSpdx> = Vec::new();
    for &(_nome, bytes) in arquivos_raiz_licenca {
        let res = match std::str::from_utf8(bytes) {
            Ok(txt) => match detectar_licenca_de_texto_license(txt) {
                Some(spdx) => classificar_licenca_spdx(&spdx),
                None => classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION),
            },
            Err(_) => classificar_licenca_spdx(LICENCA_SPDX_NOASSERTION),
        };
        candidatos.push(res);
    }
    if let Some(pkg_bytes) = package_json_raiz
        && let Some(pkg_lic) = extrair_licenca_de_package_json(pkg_bytes)
    {
        candidatos.push(classificar_licenca_spdx(&pkg_lic));
    }
    if candidatos.is_empty() {
        None
    } else {
        Some(combinar_resultados_licenca(&candidatos))
    }
}

// =========================================================================
// 3. Parser de SKILL.md, executáveis, riscos, M-73 e quarentena (C5-34.1)
// =========================================================================

/// Metadados extraídos do frontmatter YAML de `SKILL.md` (`C5-34.1`, `C5-34.1-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosSkillMd {
    pub slug: String,
    pub descricao: String,
    pub versao: String,
    pub corpo_md: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenca_spdx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autor_origem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origem_url: Option<String>,
}

fn decodificar_escalar_yaml(valor_cru: &str) -> Result<String, ErroC5> {
    let v = valor_cru.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    if let Some(resto) = v.strip_prefix('\'') {
        let Some(interno) = resto.strip_suffix('\'') else {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                "String com aspas simples não fechada no frontmatter de SKILL.md.",
            ));
        };
        return Ok(interno.replace("''", "'"));
    }
    if let Some(resto) = v.strip_prefix('"') {
        let Some(interno) = resto.strip_suffix('"') else {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                "String com aspas duplas não fechada no frontmatter de SKILL.md.",
            ));
        };
        let mut out = String::with_capacity(interno.len());
        let mut esc = false;
        for ch in interno.chars() {
            if esc {
                match ch {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    _ => {
                        return Err(ErroC5::improprio(
                            "habilidade.skill_md_invalido",
                            "Escape YAML não suportado no frontmatter de SKILL.md.",
                        ));
                    }
                }
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else {
                out.push(ch);
            }
        }
        if esc {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                "Escape incompleto em string no frontmatter de SKILL.md.",
            ));
        }
        return Ok(out);
    }
    Ok(v.to_owned())
}

fn eh_indicador_escalar_bloco_yaml(v_trim: &str) -> bool {
    let Some(resto) = v_trim
        .strip_prefix('|')
        .or_else(|| v_trim.strip_prefix('>'))
    else {
        return false;
    };
    resto
        .bytes()
        .all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9'))
}

fn contar_indentacao_yaml(linha: &str) -> usize {
    linha
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

/// Faz o parsing estrito do frontmatter YAML entre `---` de um `SKILL.md`, validando `slug`/`name`
/// em `^[a-z0-9][a-z0-9-]{0,62}$` e `description` obrigatória (`C5-34.1`).
pub fn parsear_skill_md(conteudo: &str) -> Result<MetadadosSkillMd, ErroC5> {
    let linhas: Vec<&str> = conteudo
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if linhas.first().copied() != Some("---") {
        return Err(ErroC5::improprio(
            "habilidade.skill_md_invalido",
            "SKILL.md deve começar com frontmatter YAML delimitado por '---'.",
        ));
    }

    let Some(idx_fim) = linhas.iter().skip(1).position(|&l| l == "---") else {
        return Err(ErroC5::improprio(
            "habilidade.skill_md_invalido",
            "Frontmatter YAML de SKILL.md não possui delimitador de fechamento '---'.",
        ));
    };
    let fim_front = idx_fim + 1;
    let bloco_front = &linhas[1..fim_front];
    let corpo_md = if fim_front + 1 < linhas.len() {
        linhas[fim_front + 1..].join("\n")
    } else {
        String::new()
    };

    let mut campos: BTreeMap<String, String> = BTreeMap::new();
    let mut subcampos_metadata: BTreeMap<String, String> = BTreeMap::new();
    let mut i = 0;
    while i < bloco_front.len() {
        let linha = bloco_front[i];
        let trimmed = linha.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if linha.starts_with(' ') || linha.starts_with('\t') {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                format!(
                    "Indentação inesperada fora de bloco multilinha no frontmatter (linha {}).",
                    i + 2
                ),
            ));
        }
        let Some((chave_crua, val_cru)) = linha.split_once(':') else {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                format!(
                    "Linha inválida no frontmatter YAML de SKILL.md (linha {}).",
                    i + 2
                ),
            ));
        };
        let chave = chave_crua.trim().to_ascii_lowercase();
        if chave.is_empty()
            || !chave
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                format!("Chave YAML inválida no frontmatter: '{chave}'."),
            ));
        }
        if campos.contains_key(&chave) {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                format!("Chave duplicada '{chave}' no frontmatter de SKILL.md."),
            ));
        }

        let v_trim = val_cru.trim();
        let valor = if chave == "metadata" {
            if !v_trim.is_empty() {
                return Err(ErroC5::improprio(
                    "habilidade.skill_md_invalido",
                    "Campo 'metadata' no frontmatter de SKILL.md não aceita valor inline ou escalar em bloco.",
                ));
            }
            i += 1;
            let mut linhas_sub = Vec::new();
            let mut indent_base: Option<usize> = None;
            while i < bloco_front.len() {
                let l_sub = bloco_front[i];
                if l_sub.starts_with(' ') || l_sub.starts_with('\t') {
                    let sub_t = l_sub.trim();
                    if !sub_t.is_empty() && !sub_t.starts_with('#') {
                        let ind = contar_indentacao_yaml(l_sub);
                        if let Some(base) = indent_base {
                            if ind != base {
                                return Err(ErroC5::improprio(
                                    "habilidade.skill_md_invalido",
                                    format!(
                                        "Indentação inconsistente ou sub-bloco aninhado não suportado em 'metadata' (linha {}).",
                                        i + 2
                                    ),
                                ));
                            }
                        } else {
                            indent_base = Some(ind);
                        }
                        let Some((sk, sv)) = sub_t.split_once(':') else {
                            return Err(ErroC5::improprio(
                                "habilidade.skill_md_invalido",
                                format!(
                                    "Linha inválida sem ':' em 'metadata' no frontmatter de SKILL.md (linha {}).",
                                    i + 2
                                ),
                            ));
                        };
                        let sk_low = sk.trim().to_ascii_lowercase();
                        if sk_low.is_empty()
                            || !sk_low.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || b == b'_'
                                    || b == b'-'
                            })
                        {
                            return Err(ErroC5::improprio(
                                "habilidade.skill_md_invalido",
                                format!(
                                    "Chave YAML inválida em 'metadata' no frontmatter: '{sk_low}'."
                                ),
                            ));
                        }
                        if subcampos_metadata.contains_key(&sk_low) {
                            return Err(ErroC5::improprio(
                                "habilidade.skill_md_invalido",
                                format!(
                                    "Chave duplicada 'metadata.{sk_low}' no frontmatter de SKILL.md."
                                ),
                            ));
                        }
                        let sv_trim = sv.trim();
                        if sv_trim.is_empty()
                            || eh_indicador_escalar_bloco_yaml(sv_trim)
                            || sv_trim.starts_with('{')
                            || sv_trim.starts_with('[')
                        {
                            return Err(ErroC5::improprio(
                                "habilidade.skill_md_invalido",
                                format!(
                                    "Valor composto, vazio ou escalar multilinha não suportado em 'metadata.{sk_low}' no frontmatter de SKILL.md."
                                ),
                            ));
                        }
                        subcampos_metadata.insert(sk_low, decodificar_escalar_yaml(sv_trim)?);
                        linhas_sub.push(sub_t);
                    }
                    i += 1;
                } else if l_sub.trim().is_empty() {
                    i += 1;
                } else {
                    break;
                }
            }
            linhas_sub.join("\n")
        } else if matches!(v_trim, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            let dobrado = v_trim.starts_with('>');
            let mut partes = Vec::new();
            i += 1;
            while i < bloco_front.len() {
                let l_sub = bloco_front[i];
                if l_sub.starts_with(' ') || l_sub.starts_with('\t') {
                    partes.push(l_sub.trim());
                    i += 1;
                } else if l_sub.trim().is_empty() {
                    partes.push("");
                    i += 1;
                } else {
                    break;
                }
            }
            if dobrado {
                partes.join(" ").trim().to_owned()
            } else {
                partes.join("\n").trim().to_owned()
            }
        } else if v_trim.is_empty()
            && bloco_front
                .get(i + 1)
                .is_some_and(|prox| prox.starts_with(' ') || prox.starts_with('\t'))
        {
            // Sub-bloco YAML indentado não-metadata (ex.: lista `tags:`).
            i += 1;
            let mut linhas_sub = Vec::new();
            while i < bloco_front.len() {
                let l_sub = bloco_front[i];
                if l_sub.starts_with(' ') || l_sub.starts_with('\t') {
                    let sub_t = l_sub.trim();
                    if !sub_t.is_empty() && !sub_t.starts_with('#') {
                        linhas_sub.push(sub_t);
                    }
                    i += 1;
                } else if l_sub.trim().is_empty() {
                    i += 1;
                } else {
                    break;
                }
            }
            linhas_sub.join("\n")
        } else {
            i += 1;
            decodificar_escalar_yaml(v_trim)?
        };
        campos.insert(chave, valor);
    }

    let slug = match (campos.get("slug"), campos.get("name")) {
        (Some(s), Some(n)) => {
            if s != n {
                return Err(ErroC5::improprio(
                    "habilidade.skill_md_invalido",
                    "Frontmatter de SKILL.md informa 'slug' e 'name' divergentes.",
                ));
            }
            s.clone()
        }
        (Some(s), None) => s.clone(),
        (None, Some(n)) => n.clone(),
        (None, None) => {
            return Err(ErroC5::improprio(
                "habilidade.skill_md_invalido",
                "SKILL.md deve declarar 'slug' ou 'name' no frontmatter.",
            ));
        }
    };
    validar_slug_habilidade(&slug)?;

    let descricao = campos
        .get("description")
        .or_else(|| campos.get("descricao"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if descricao.is_empty() || descricao.chars().count() > MAX_DESCRICAO_SKILL_CHARS {
        return Err(ErroC5::improprio(
            "habilidade.skill_md_invalido",
            "SKILL.md deve declarar 'description' não vazia (até 1.024 caracteres).",
        ));
    }

    let versao = match campos
        .get("version")
        .or_else(|| campos.get("versao"))
        .or_else(|| subcampos_metadata.get("version"))
        .or_else(|| subcampos_metadata.get("versao"))
    {
        Some(v_crua) => {
            if contem_controle_ou_m73(v_crua) {
                return Err(ErroC5::improprio(
                    "habilidade.skill_md_invalido",
                    "Campo 'version' de SKILL.md contém controles, quebra de linha ou anomalia Unicode.",
                ));
            }
            let limpo = v_crua.trim();
            if limpo.is_empty() || limpo.chars().count() > 64 {
                return Err(ErroC5::improprio(
                    "habilidade.skill_md_invalido",
                    "Campo 'version' de SKILL.md deve ter entre 1 e 64 caracteres.",
                ));
            }
            limpo.to_owned()
        }
        None => "1.0.0".to_owned(),
    };

    const CHAVES_LICENCA_FRONTMATTER: [&str; 5] = [
        "license",
        "licenca",
        "licenca_spdx",
        "spdx-license-identifier",
        "spdx_license_identifier",
    ];
    let mut declaracoes_licenca: Vec<ResultadoLicencaSpdx> = Vec::new();
    for chave_lic in CHAVES_LICENCA_FRONTMATTER {
        if let Some(val) = campos.get(chave_lic) {
            declaracoes_licenca.push(classificar_licenca_spdx(val));
        }
        if let Some(val) = subcampos_metadata.get(chave_lic) {
            declaracoes_licenca.push(classificar_licenca_spdx(val));
        }
    }
    let licenca_spdx = if declaracoes_licenca.is_empty() {
        None
    } else {
        Some(combinar_resultados_licenca(&declaracoes_licenca).licenca_spdx)
    };

    let autor_origem = match campos
        .get("author")
        .or_else(|| campos.get("autor"))
        .or_else(|| campos.get("autor_origem"))
        .or_else(|| subcampos_metadata.get("author"))
        .or_else(|| subcampos_metadata.get("autor"))
        .or_else(|| subcampos_metadata.get("autor_origem"))
    {
        Some(a_cru) if !a_cru.trim().is_empty() => Some(validar_autor_origem_habilidade(a_cru)?),
        _ => None,
    };

    let origem_url = campos
        .get("origem_url")
        .or_else(|| campos.get("source_url"))
        .or_else(|| campos.get("repository"))
        .or_else(|| campos.get("homepage"))
        .or_else(|| subcampos_metadata.get("origem_url"))
        .or_else(|| subcampos_metadata.get("source_url"))
        .or_else(|| subcampos_metadata.get("repository"))
        .filter(|s| !s.trim().is_empty())
        .cloned();

    Ok(MetadadosSkillMd {
        slug,
        descricao,
        versao,
        corpo_md,
        licenca_spdx,
        autor_origem,
        origem_url,
    })
}

/// Motivo pelo qual um arquivo foi sinalizado como script ou binário executável (`C5-34.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoExecutavel {
    Extensao,
    MagicElf,
    MagicPeMz,
    MagicShebang,
    MagicMacho,
}

/// Arquivo executável ou script destacado na inspeção da quarentena (`C5-34.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptExecutavelDetectado {
    pub caminho_rel: String,
    pub motivos: Vec<MotivoExecutavel>,
}

/// Detecta se um arquivo é script ou binário executável por extensão e/ou magic bytes (`C5-34.1`).
pub fn detectar_motivos_executavel(caminho_rel: &str, conteudo: &[u8]) -> Vec<MotivoExecutavel> {
    let mut motivos = Vec::new();
    let nome_lower = caminho_rel
        .rsplit('/')
        .next()
        .unwrap_or(caminho_rel)
        .to_ascii_lowercase();
    let nome_limpo = nome_lower.trim_end_matches(['.', ' ']);
    if EXTENSOES_SCRIPTS_EXECUTAVEIS
        .iter()
        .any(|ext| nome_limpo.len() > ext.len() && nome_limpo.ends_with(ext))
    {
        motivos.push(MotivoExecutavel::Extensao);
    }
    if conteudo.starts_with(b"\x7fELF") {
        motivos.push(MotivoExecutavel::MagicElf);
    }
    if conteudo.starts_with(b"MZ") {
        motivos.push(MotivoExecutavel::MagicPeMz);
    }
    if conteudo.starts_with(b"#!") {
        motivos.push(MotivoExecutavel::MagicShebang);
    }
    if let Some(h) = conteudo.get(..4)
        && (h == [0xFE, 0xED, 0xFA, 0xCE]
            || h == [0xFE, 0xED, 0xFA, 0xCF]
            || h == [0xCE, 0xFA, 0xED, 0xFE]
            || h == [0xCF, 0xFA, 0xED, 0xFE]
            || h == [0xCA, 0xFE, 0xBA, 0xBE])
    {
        motivos.push(MotivoExecutavel::MagicMacho);
    }
    motivos
}

/// Categorias de risco estático reportadas pela inspeção de quarentena (`C5-34.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoRiscoHabilidade {
    Sudo,
    AcessoRede,
    LeituraEnvOuChaves,
    EscritaForaPasta,
    ConteudoNaoUtf8,
}

/// Achado individual de risco em arquivo inspecionado na quarentena.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PadraoRiscoDetectado {
    pub caminho_rel: String,
    pub linha: usize,
    pub tipo: TipoRiscoHabilidade,
    pub detalhe: String,
}

/// Anomalia Unicode `M-73` contextualizada com o arquivo do pacote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomaliaArquivoM73 {
    pub caminho_rel: String,
    pub anomalia: AnomaliaUnicodeM73,
}

fn contem_palavra_ascii(texto_lower: &str, palavra: &str) -> bool {
    let bytes = texto_lower.as_bytes();
    let plen = palavra.len();
    let mut pos = 0;
    while pos + plen <= bytes.len() {
        if let Some(rel) = texto_lower.get(pos..).and_then(|s| s.find(palavra)) {
            let idx = pos + rel;
            let antes_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            let fim = idx + plen;
            let depois_ok =
                fim == bytes.len() || !(bytes[fim].is_ascii_alphanumeric() || bytes[fim] == b'_');
            if antes_ok && depois_ok {
                return true;
            }
            pos = idx + 1;
        } else {
            break;
        }
    }
    false
}

fn coletar_padroes_risco_limitado(
    caminho_rel: &str,
    texto: &str,
    max_por_arquivo: usize,
    max_total: usize,
    saida: &mut Vec<PadraoRiscoDetectado>,
    contagem_arquivo: &mut usize,
) {
    if *contagem_arquivo >= max_por_arquivo || saida.len() >= max_total {
        return;
    }
    let mut empurrar = |linha: usize, tipo: TipoRiscoHabilidade, detalhe: &str| -> bool {
        if *contagem_arquivo >= max_por_arquivo || saida.len() >= max_total {
            return false;
        }
        saida.push(PadraoRiscoDetectado {
            caminho_rel: caminho_rel.to_owned(),
            linha,
            tipo,
            detalhe: detalhe.to_owned(),
        });
        *contagem_arquivo += 1;
        *contagem_arquivo < max_por_arquivo && saida.len() < max_total
    };

    for (idx, linha_crua) in texto.lines().enumerate() {
        let num = idx + 1;
        let lower = linha_crua.to_ascii_lowercase();

        if (contem_palavra_ascii(&lower, "sudo")
            || contem_palavra_ascii(&lower, "pkexec")
            || contem_palavra_ascii(&lower, "doas"))
            && !empurrar(
                num,
                TipoRiscoHabilidade::Sudo,
                "Possível elevação de privilégio (sudo/pkexec/doas).",
            )
        {
            break;
        }

        if (lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("ws://")
            || lower.contains("wss://")
            || contem_palavra_ascii(&lower, "curl")
            || contem_palavra_ascii(&lower, "wget")
            || lower.contains("fetch(")
            || lower.contains("requests.")
            || lower.contains("urllib")
            || lower.contains("reqwest")
            || lower.contains("http.request")
            || lower.contains("net.connect")
            || lower.contains("socket.connect"))
            && !empurrar(
                num,
                TipoRiscoHabilidade::AcessoRede,
                "Referência a URL externa ou chamada de rede.",
            )
        {
            break;
        }

        if (lower.contains("process.env")
            || lower.contains("std::env::var")
            || lower.contains("os.environ")
            || lower.contains("os.getenv")
            || contem_palavra_ascii(&lower, "printenv")
            || lower.contains(".secrets")
            || lower.contains("id_rsa")
            || lower.contains("id_ed25519")
            || lower.contains("orq-chave")
            || contem_palavra_ascii(&lower, ".env"))
            && !empurrar(
                num,
                TipoRiscoHabilidade::LeituraEnvOuChaves,
                "Possível leitura de variáveis de ambiente, chaves ou segredos.",
            )
        {
            break;
        }

        if (lower.contains("../")
            || lower.contains("/etc/")
            || lower.contains("/usr/")
            || lower.contains("/var/")
            || lower.contains("/root/")
            || lower.contains("/tmp/")
            || lower.contains("~/.")
            || lower.contains("$home/")
            || lower.contains("${home}/")
            || lower.contains("chmod ")
            || lower.contains("chown "))
            && !empurrar(
                num,
                TipoRiscoHabilidade::EscritaForaPasta,
                "Acesso ou escrita em caminho fora da pasta da habilidade.",
            )
        {
            break;
        }
    }
}

/// Analisa linhas de texto de um arquivo em quarentena em busca de padrões de risco (`C5-34.1`).
pub fn detectar_padroes_risco_texto(caminho_rel: &str, texto: &str) -> Vec<PadraoRiscoDetectado> {
    let mut riscos = Vec::new();
    let mut contagem_arquivo = 0;
    coletar_padroes_risco_limitado(
        caminho_rel,
        texto,
        usize::MAX,
        usize::MAX,
        &mut riscos,
        &mut contagem_arquivo,
    );
    riscos
}

/// Calcula o hash canônico `resumo_sha256` sobre pares `(caminho_rel, sha256_arquivo)` ordenados
/// deterministicamente com enquadramento de domínio fixo e prefixo de comprimento (`C5-34.1`).
pub fn calcular_resumo_sha256(arquivos_sha256: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nucleo-habilidade-resumo-v1\0");
    hasher.update((arquivos_sha256.len() as u64).to_be_bytes());
    for (caminho, hash_arq) in arquivos_sha256 {
        hasher.update((caminho.len() as u64).to_be_bytes());
        hasher.update(caminho.as_bytes());
        hasher.update((hash_arq.len() as u64).to_be_bytes());
        hasher.update(hash_arq.as_bytes());
    }
    bytes_para_hex(hasher.finalize().as_slice())
}

/// Calcula o hash canônico `resumo_sha256` de uma sessão de quarentena em modo `pacote`
/// (`C5-33.3` / `C5-34.2-bis`), amarrando a lista ordenada `itens_selecionados` e os hashes
/// de cada item selecionado com enquadramento de domínio fixo.
pub fn calcular_resumo_pacote_sha256(
    itens_selecionados: &[String],
    arquivos_por_item: &BTreeMap<String, BTreeMap<String, String>>,
) -> String {
    let mut ordenados: Vec<&str> = itens_selecionados.iter().map(String::as_str).collect();
    ordenados.sort_unstable();

    let mut hasher = Sha256::new();
    hasher.update(b"nucleo-habilidade-pacote-resumo-v1\0");
    hasher.update((ordenados.len() as u64).to_be_bytes());
    for item_rel in ordenados {
        hasher.update((item_rel.len() as u64).to_be_bytes());
        hasher.update(item_rel.as_bytes());
        if let Some(arqs) = arquivos_por_item.get(item_rel) {
            hasher.update((arqs.len() as u64).to_be_bytes());
            for (caminho, hash_arq) in arqs {
                hasher.update((caminho.len() as u64).to_be_bytes());
                hasher.update(caminho.as_bytes());
                hasher.update((hash_arq.len() as u64).to_be_bytes());
                hasher.update(hash_arq.as_bytes());
            }
        } else {
            hasher.update(0u64.to_be_bytes());
        }
    }
    bytes_para_hex(hasher.finalize().as_slice())
}

/// Pedido de inspeção em quarentena (`POST /api/v1/habilidades/inspecionar`, `C5-34.1`, `C5-34.1-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoInspecaoHabilidade {
    pub ator_pessoa: String,
    pub tipo_ator: TipoAtor,
    pub origem: OrigemInstalacaoHabilidade,
    pub origem_ref: String,
    pub escopo_alvo: EscopoAlvoHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autor_origem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origem_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Pedido de inspeção seletiva de pacote multi-item (`POST /api/v1/habilidades/pacote/inspecionar`,
/// `C5-33.3`, `C5-34.1-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoInspecaoPacoteHabilidades {
    pub ator_pessoa: String,
    pub tipo_ator: TipoAtor,
    pub origem: OrigemInstalacaoHabilidade,
    pub origem_ref: String,
    pub itens_rel: Vec<String>,
    pub escopo_alvo: EscopoAlvoHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autor_origem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origem_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Relatório estático devolvido ao humano para decisão de instalação (`C5-34.1`, `C5-34.1-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioInspecaoHabilidade {
    pub slug: String,
    pub descricao: String,
    pub versao: String,
    pub terceiro: bool,
    pub licenca_spdx: String,
    pub classificacao_licenca: ClassificacaoLicencaSpdx,
    pub classificacao: ClassificacaoItemPacote,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bloqueado_motivo: Option<String>,
    #[serde(default)]
    pub autor_origem: String,
    #[serde(default)]
    pub origem_url: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caminho_no_pacote: Option<String>,
    pub total_arquivos: usize,
    pub total_bytes: u64,
    pub arquivos: Vec<String>,
    pub scripts_executaveis: Vec<ScriptExecutavelDetectado>,
    pub padroes_risco: Vec<PadraoRiscoDetectado>,
    pub sinais_texto: Vec<TipoSinalTexto>,
    pub anomalias_m73: Vec<AnomaliaArquivoM73>,
}

/// Item individual inspecionado dentro de um pacote multi-item (`C5-33.3`, `C5-34.1-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemInspecaoPacoteHabilidade {
    pub caminho_no_pacote: String,
    pub classificacao: ClassificacaoItemPacote,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bloqueado_motivo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erro_detalhe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versao: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descricao: Option<String>,
    pub terceiro: bool,
    pub licenca_spdx: String,
    pub classificacao_licenca: ClassificacaoLicencaSpdx,
    #[serde(default)]
    pub autor_origem: String,
    #[serde(default)]
    pub origem_url: String,
    #[serde(default)]
    pub commit_sha: String,
    pub tem_scripts: bool,
    pub resumo_sha256: String,
    pub arquivos_sha256: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relatorio: Option<RelatorioInspecaoHabilidade>,
}

/// Registro de sessão de quarentena pré-instalação única (`habilidades_quarentena`, `modo = 'unica'`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarentenaHabilidade {
    pub inspecao_id: String,
    pub pessoa: String,
    pub modo: ModoQuarentenaHabilidade,
    pub origem: OrigemInstalacaoHabilidade,
    pub origem_ref: String,
    pub escopo_alvo: EscopoAlvoHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    pub slug: String,
    pub versao: String,
    pub descricao: String,
    pub terceiro: bool,
    pub licenca_spdx: String,
    pub autor_origem: String,
    pub origem_url: String,
    pub commit_sha: String,
    pub resumo_sha256: String,
    pub arquivos_sha256: BTreeMap<String, String>,
    pub tem_scripts: bool,
    pub relatorio: RelatorioInspecaoHabilidade,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
}

/// Registro de sessão de quarentena pré-instalação de pacote multi-item (`habilidades_quarentena`,
/// `modo = 'pacote'`, `C5-33.3`, `C5-34.1-bis`, `C5-34.2-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarentenaPacoteHabilidades {
    pub inspecao_id: String,
    pub pessoa: String,
    pub modo: ModoQuarentenaHabilidade,
    pub origem: OrigemInstalacaoHabilidade,
    pub origem_ref: String,
    pub itens_selecionados: Vec<String>,
    pub escopo_alvo: EscopoAlvoHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    pub resumo_sha256: String,
    pub tem_scripts: bool,
    pub total_arquivos_pacote: usize,
    pub total_bytes_pacote: u64,
    pub itens: Vec<ItemInspecaoPacoteHabilidade>,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumido_em: Option<i64>,
}

fn validar_caminho_pasta_c5_07(pasta: &str) -> Result<ClassificacaoCaminho, ErroC5> {
    let _ = validar_caminho_entrada_pacote(pasta)?;
    let classe = classificar_caminho_relativo(pasta)?;
    match classe {
        ClassificacaoCaminho::OcultoGit | ClassificacaoCaminho::Trancado => Err(ErroC5::proibido(
            "habilidade.caminho_proibido",
            "Pasta de destino/origem recai em caminho oculto (.git) ou trancado (C5-07).",
        )),
        ClassificacaoCaminho::Comum | ClassificacaoCaminho::ExecucaoAutomatica => Ok(classe),
    }
}

fn eh_binario_puro_conhecido(conteudo: &[u8]) -> bool {
    if conteudo.starts_with(b"\x89PNG")
        || conteudo.starts_with(b"\xff\xd8\xff")
        || conteudo.starts_with(b"GIF8")
        || conteudo.starts_with(b"%PDF-")
        || conteudo.starts_with(b"PK\x03\x04")
        || conteudo.starts_with(b"PK\x05\x06")
        || conteudo.starts_with(b"PK\x07\x08")
        || conteudo.starts_with(b"\x1f\x8b")
        || conteudo.starts_with(b"\x7fELF")
        || conteudo.starts_with(b"MZ")
    {
        return true;
    }
    if conteudo.starts_with(b"RIFF") && conteudo.get(8..12) == Some(b"WEBP") {
        return true;
    }
    if let Some(h) = conteudo.get(..4)
        && (h == [0xFE, 0xED, 0xFA, 0xCE]
            || h == [0xFE, 0xED, 0xFA, 0xCF]
            || h == [0xCE, 0xFA, 0xED, 0xFE]
            || h == [0xCF, 0xFA, 0xED, 0xFE]
            || h == [0xCA, 0xFE, 0xBA, 0xBE])
    {
        return true;
    }
    conteudo.contains(&0)
}

fn coletar_m73_limitado(
    caminho_rel: &str,
    texto: &str,
    anomalias_m73: &mut Vec<AnomaliaArquivoM73>,
    sinais_set: &mut BTreeSet<TipoSinalTexto>,
) {
    let mut linha: usize = 1;
    let mut coluna: usize = 1;
    let mut por_arquivo: usize = 0;

    for ch in texto.chars() {
        if let Some(tipo) = classificar_unicode_m73(ch) {
            sinais_set.insert(tipo);
            if por_arquivo < MAX_ACHADOS_POR_ARQUIVO && anomalias_m73.len() < MAX_ACHADOS_TOTAL {
                let cp = ch as u32;
                anomalias_m73.push(AnomaliaArquivoM73 {
                    caminho_rel: caminho_rel.to_owned(),
                    anomalia: AnomaliaUnicodeM73 {
                        tipo,
                        codepoint: format!("U+{cp:04X}"),
                        linha,
                        coluna,
                    },
                });
                por_arquivo += 1;
            } else if sinais_set.len() == 3 {
                break;
            }
        }
        if ch == '\n' {
            linha = linha.saturating_add(1);
            coluna = 1;
        } else {
            coluna = coluna.saturating_add(1);
        }
    }
}

fn eh_extensao_textual_ou_script(caminho_rel: &str, conteudo: &[u8]) -> bool {
    if conteudo.starts_with(b"#!") {
        return true;
    }
    let nome_lower = caminho_rel
        .rsplit('/')
        .next()
        .unwrap_or(caminho_rel)
        .to_ascii_lowercase();
    let nome_limpo = nome_lower.trim_end_matches(['.', ' ']);
    const EXTS_TEXTO: [&str; 22] = [
        ".sh", ".bash", ".zsh", ".mjs", ".js", ".cjs", ".ts", ".py", ".rb", ".pl", ".ps1", ".bat",
        ".cmd", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".env",
    ];
    EXTS_TEXTO
        .iter()
        .any(|ext| nome_limpo.len() > ext.len() && nome_limpo.ends_with(ext))
}

fn validar_escopo_alvo_campos(
    escopo_alvo: EscopoAlvoHabilidade,
    area_id: Option<&str>,
    pasta_rel: Option<&str>,
) -> Result<(), ErroC5> {
    match escopo_alvo {
        EscopoAlvoHabilidade::Pessoal => {
            if area_id.is_some() || pasta_rel.is_some() {
                return Err(ErroC5::invalido(
                    "habilidade.escopo_invalido",
                    "Escopo 'pessoal' não deve informar area_id nem pasta_rel.",
                ));
            }
        }
        EscopoAlvoHabilidade::Equipe => {
            let Some(area) = area_id else {
                return Err(ErroC5::invalido(
                    "habilidade.escopo_invalido",
                    "Escopo 'equipe' exige area_id.",
                ));
            };
            validar_id_area(area)?;
            if pasta_rel.is_some() {
                return Err(ErroC5::invalido(
                    "habilidade.escopo_invalido",
                    "Escopo 'equipe' não deve informar pasta_rel.",
                ));
            }
        }
        EscopoAlvoHabilidade::Pasta => {
            let Some(area) = area_id else {
                return Err(ErroC5::invalido(
                    "habilidade.escopo_invalido",
                    "Escopo 'pasta' exige area_id.",
                ));
            };
            validar_id_area(area)?;
            let Some(pasta) = pasta_rel else {
                return Err(ErroC5::invalido(
                    "habilidade.escopo_invalido",
                    "Escopo 'pasta' exige pasta_rel não vazia.",
                ));
            };
            let _ = validar_caminho_pasta_c5_07(pasta)?;
        }
    }
    Ok(())
}

fn validar_origem_ref_instalacao(
    origem: OrigemInstalacaoHabilidade,
    origem_ref: &str,
) -> Result<String, ErroC5> {
    match origem {
        OrigemInstalacaoHabilidade::Repositorio => validar_url_repositorio_habilidade(origem_ref),
        OrigemInstalacaoHabilidade::Pasta => {
            let norm = validar_caminho_entrada_pacote(origem_ref)?;
            let _ = validar_caminho_pasta_c5_07(&norm)?;
            Ok(norm)
        }
        OrigemInstalacaoHabilidade::Arquivo => {
            if contem_controle_ou_m73(origem_ref) {
                return Err(ErroC5::invalido(
                    "habilidade.origem_invalida",
                    "Referência de upload de arquivo contém controles ou anomalias Unicode.",
                ));
            }
            let r = origem_ref.trim();
            if r.is_empty() || r.len() > 256 {
                return Err(ErroC5::invalido(
                    "habilidade.origem_invalida",
                    "Referência de upload de arquivo inválida.",
                ));
            }
            Ok(r.to_owned())
        }
    }
}

struct ArquivoValidadoPacote<'a> {
    caminho_rel: String,
    conteudo: &'a [u8],
    tam_efetivo: u64,
    sha256: String,
}

struct PacoteBrutoValidado<'a> {
    arquivos: Vec<ArquivoValidadoPacote<'a>>,
    total_arquivos: usize,
    total_bytes: u64,
}

/// Valida todas as entradas de um pacote/pasta/repositório contra zip-slip, links proibidos,
/// duplicatas case-insensitive/NFC e tetos globais (`<= 60 MiB`, `<= 2.000` entradas, `C5-33.2/33.3`).
fn validar_entradas_brutas_pacote<'a>(
    entradas: &'a [EntradaArquivoPacote],
) -> Result<PacoteBrutoValidado<'a>, ErroC5> {
    let mut caminhos_vistos: BTreeSet<String> = BTreeSet::new();
    let mut caminhos_lower: BTreeSet<String> = BTreeSet::new();
    let mut arquivos: Vec<ArquivoValidadoPacote<'a>> = Vec::new();
    let mut total_entradas: usize = 0;
    let mut total_arquivos: usize = 0;
    let mut total_bytes: u64 = 0;

    for ent in entradas {
        match ent.tipo {
            TipoEntradaPacote::Symlink | TipoEntradaPacote::Hardlink => {
                return Err(ErroC5::invalido(
                    "habilidade.link_nao_permitido",
                    format!(
                        "Link simbólico ou hardlink recusado no pacote: '{}'.",
                        ent.caminho_rel
                    ),
                ));
            }
            TipoEntradaPacote::Diretorio => {
                total_entradas = total_entradas.saturating_add(1);
                if total_entradas > LIMITE_ARQUIVOS_HABILIDADE {
                    return Err(ErroC5::grande_demais(
                        "habilidade.muitos_arquivos",
                        format!(
                            "Pacote excede o limite máximo de {LIMITE_ARQUIVOS_HABILIDADE} entradas/arquivos."
                        ),
                    ));
                }
                let dir_sem_barra = ent
                    .caminho_rel
                    .strip_suffix('/')
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&ent.caminho_rel);
                let _ = validar_caminho_entrada_pacote(dir_sem_barra)?;
                continue;
            }
            TipoEntradaPacote::Arquivo => {}
        }

        let norm = validar_caminho_entrada_pacote(&ent.caminho_rel)?;
        let norm_lower = normalizar_nfc_basico(&norm).to_lowercase();
        if !caminhos_vistos.insert(norm.clone()) || !caminhos_lower.insert(norm_lower) {
            return Err(ErroC5::invalido(
                "habilidade.caminho_duplicado",
                format!(
                    "Caminho duplicado (inclusive sem distinção de maiúsculas) no pacote: '{norm}'."
                ),
            ));
        }

        total_entradas = total_entradas.saturating_add(1);
        total_arquivos = total_arquivos.saturating_add(1);
        if total_entradas > LIMITE_ARQUIVOS_HABILIDADE {
            return Err(ErroC5::grande_demais(
                "habilidade.muitos_arquivos",
                format!(
                    "Pacote excede o limite máximo de {LIMITE_ARQUIVOS_HABILIDADE} entradas/arquivos."
                ),
            ));
        }

        let tam_efetivo = (ent.conteudo.len() as u64).max(ent.tamanho_declarado.unwrap_or(0));
        total_bytes = total_bytes.saturating_add(tam_efetivo);
        if total_bytes > LIMITE_BYTES_HABILIDADE {
            return Err(ErroC5::grande_demais(
                "habilidade.pacote_grande_demais",
                format!(
                    "Pacote descompactado excede o teto rígido de {LIMITE_BYTES_HABILIDADE} bytes (60 MiB)."
                ),
            ));
        }

        arquivos.push(ArquivoValidadoPacote {
            caminho_rel: norm,
            conteudo: ent.conteudo.as_slice(),
            tam_efetivo,
            sha256: sha256_hex(&ent.conteudo),
        });
    }

    Ok(PacoteBrutoValidado {
        arquivos,
        total_arquivos,
        total_bytes,
    })
}

struct ResultadoAnaliseArquivosItem {
    arquivos_sha256: BTreeMap<String, String>,
    total_arquivos: usize,
    total_bytes: u64,
    skill_md_bytes: Option<Vec<u8>>,
    arquivos_licenca: Vec<(String, Vec<u8>)>,
    scripts_executaveis: Vec<ScriptExecutavelDetectado>,
    padroes_risco: Vec<PadraoRiscoDetectado>,
    anomalias_m73: Vec<AnomaliaArquivoM73>,
    sinais_texto: Vec<TipoSinalTexto>,
}

fn analisar_arquivos_item<'a>(
    arquivos: impl Iterator<Item = (String, &'a [u8], u64, String)>,
) -> ResultadoAnaliseArquivosItem {
    let mut arquivos_sha256: BTreeMap<String, String> = BTreeMap::new();
    let mut total_arquivos: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut skill_md_bytes: Option<Vec<u8>> = None;
    let mut arquivos_licenca: Vec<(String, Vec<u8>)> = Vec::new();
    let mut scripts_executaveis: Vec<ScriptExecutavelDetectado> = Vec::new();
    let mut padroes_risco: Vec<PadraoRiscoDetectado> = Vec::new();
    let mut anomalias_m73: Vec<AnomaliaArquivoM73> = Vec::new();
    let mut sinais_set: BTreeSet<TipoSinalTexto> = BTreeSet::new();

    for (rel, conteudo, tam_efetivo, hash_arq) in arquivos {
        total_arquivos = total_arquivos.saturating_add(1);
        total_bytes = total_bytes.saturating_add(tam_efetivo);
        arquivos_sha256.insert(rel.clone(), hash_arq);

        if rel == "SKILL.md" {
            skill_md_bytes = Some(conteudo.to_vec());
        } else if eh_nome_arquivo_licenca(&rel) {
            arquivos_licenca.push((rel.clone(), conteudo.to_vec()));
        }

        let motivos_exec = detectar_motivos_executavel(&rel, conteudo);
        if !motivos_exec.is_empty() {
            scripts_executaveis.push(ScriptExecutavelDetectado {
                caminho_rel: rel.clone(),
                motivos: motivos_exec,
            });
        }

        let eh_textual_ou_script = eh_extensao_textual_ou_script(&rel, conteudo);
        let utf8_valido = std::str::from_utf8(conteudo).is_ok();
        let eh_binario_puro = eh_binario_puro_conhecido(conteudo);

        let mut riscos_arquivo: usize = 0;
        if !utf8_valido
            && eh_textual_ou_script
            && riscos_arquivo < MAX_ACHADOS_POR_ARQUIVO
            && padroes_risco.len() < MAX_ACHADOS_TOTAL
        {
            padroes_risco.push(PadraoRiscoDetectado {
                caminho_rel: rel.clone(),
                linha: 1,
                tipo: TipoRiscoHabilidade::ConteudoNaoUtf8,
                detalhe: "Bytes não-UTF-8 em arquivo textual ou script (possível tentativa de ofuscação)."
                    .to_owned(),
            });
            riscos_arquivo += 1;
        }

        if eh_textual_ou_script || (utf8_valido && !eh_binario_puro) {
            let texto_lossy = String::from_utf8_lossy(conteudo);
            coletar_m73_limitado(&rel, &texto_lossy, &mut anomalias_m73, &mut sinais_set);
            coletar_padroes_risco_limitado(
                &rel,
                &texto_lossy,
                MAX_ACHADOS_POR_ARQUIVO,
                MAX_ACHADOS_TOTAL,
                &mut padroes_risco,
                &mut riscos_arquivo,
            );
        }
    }

    scripts_executaveis.sort_by(|a, b| a.caminho_rel.cmp(&b.caminho_rel));
    padroes_risco.sort_by(|a, b| {
        a.caminho_rel
            .cmp(&b.caminho_rel)
            .then_with(|| a.linha.cmp(&b.linha))
            .then_with(|| a.tipo.cmp(&b.tipo))
    });
    anomalias_m73.sort_by(|a, b| {
        a.caminho_rel
            .cmp(&b.caminho_rel)
            .then_with(|| a.anomalia.linha.cmp(&b.anomalia.linha))
            .then_with(|| a.anomalia.coluna.cmp(&b.anomalia.coluna))
    });
    arquivos_licenca.sort_by(|a, b| a.0.cmp(&b.0));

    ResultadoAnaliseArquivosItem {
        arquivos_sha256,
        total_arquivos,
        total_bytes,
        skill_md_bytes,
        arquivos_licenca,
        scripts_executaveis,
        padroes_risco,
        anomalias_m73,
        sinais_texto: sinais_set.into_iter().collect(),
    }
}

fn resolver_proveniencia_item(
    origem: OrigemInstalacaoHabilidade,
    origem_ref_validada: &str,
    pedido_autor: Option<&str>,
    pedido_origem_url: Option<&str>,
    pedido_commit_sha: Option<&str>,
    meta: &MetadadosSkillMd,
    resumo_fallback_sha: &str,
) -> Result<(String, String, String), ErroC5> {
    let origem_url = if let Some(u_req) = pedido_origem_url {
        validar_origem_url_habilidade(u_req)?
    } else if origem == OrigemInstalacaoHabilidade::Repositorio {
        origem_ref_validada.to_owned()
    } else if let Some(u_fm) = meta.origem_url.as_deref() {
        validar_origem_url_habilidade(u_fm)?
    } else {
        String::new()
    };

    let autor_origem = if let Some(a_fm) = meta.autor_origem.as_deref() {
        validar_autor_origem_habilidade(a_fm)?
    } else if let Some(a_req) = pedido_autor {
        validar_autor_origem_habilidade(a_req)?
    } else if !origem_url.is_empty() {
        inferir_autor_de_url_https(&origem_url).unwrap_or_default()
    } else {
        String::new()
    };

    let commit_sha = if let Some(sha_req) = pedido_commit_sha {
        validar_commit_sha_habilidade(sha_req)?
    } else {
        resumo_fallback_sha.to_owned()
    };

    Ok((autor_origem, origem_url, commit_sha))
}

const fn classificacao_item_por_licenca(cls: ClassificacaoLicencaSpdx) -> ClassificacaoItemPacote {
    match cls {
        ClassificacaoLicencaSpdx::Aprovada => ClassificacaoItemPacote::Aprovado,
        ClassificacaoLicencaSpdx::RequerAceite => ClassificacaoItemPacote::BloqueadoLicenca,
        ClassificacaoLicencaSpdx::Vedada => ClassificacaoItemPacote::BloqueadoVedada,
    }
}

/// Executa a inspeção estática em quarentena única (`C5-33`, `C5-34.1`, `C5-34.1-bis`) sobre um
/// pacote/pasta/repositório sem jamais executar qualquer script ou binário.
pub fn inspecionar_pacote_habilidade(
    pedido: &PedidoInspecaoHabilidade,
    entradas: &[EntradaArquivoPacote],
    agora_s: i64,
) -> Result<QuarentenaHabilidade, ErroC5> {
    if pedido.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "habilidade.somente_pessoa",
            "Inspeção de habilidade exige ação humana.",
        ));
    }
    if pedido.ator_pessoa.trim().is_empty() {
        return Err(ErroC5::invalido(
            "habilidade.pessoa_invalida",
            "Titular da inspeção não pode ser vazio.",
        ));
    }
    validar_escopo_alvo_campos(
        pedido.escopo_alvo,
        pedido.area_id.as_deref(),
        pedido.pasta_rel.as_deref(),
    )?;

    let origem_ref_validada = validar_origem_ref_instalacao(pedido.origem, &pedido.origem_ref)?;
    let pedido_origem_url_ok = match pedido.origem_url.as_deref() {
        Some(u) if !u.trim().is_empty() => Some(validar_origem_url_habilidade(u)?),
        Some(_) => {
            return Err(ErroC5::invalido(
                "habilidade.origem_url_invalida",
                "origem_url não pode ser vazia quando informada.",
            ));
        }
        None => None,
    };
    let pedido_commit_ok = match pedido.commit_sha.as_deref() {
        Some(s) => Some(validar_commit_sha_habilidade(s)?),
        None => None,
    };
    let pedido_autor_ok = match pedido.autor_origem.as_deref() {
        Some(a) => Some(validar_autor_origem_habilidade(a)?),
        None => None,
    };

    let bruto = validar_entradas_brutas_pacote(entradas)?;
    let analise = analisar_arquivos_item(
        bruto
            .arquivos
            .into_iter()
            .map(|a| (a.caminho_rel, a.conteudo, a.tam_efetivo, a.sha256)),
    );

    let Some(skill_bytes) = analise.skill_md_bytes else {
        return Err(ErroC5::improprio(
            "habilidade.skill_md_ausente",
            "Pacote de habilidade deve conter 'SKILL.md' na raiz.",
        ));
    };
    let skill_texto = std::str::from_utf8(&skill_bytes).map_err(|_| {
        ErroC5::improprio(
            "habilidade.skill_md_invalido",
            "SKILL.md deve ser UTF-8 válido.",
        )
    })?;
    let meta = parsear_skill_md(skill_texto)?;

    let lic_refs: Vec<(&str, &[u8])> = analise
        .arquivos_licenca
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let lic_res = resolver_licenca_item(meta.licenca_spdx.as_deref(), &lic_refs, None);
    let classificacao_item = classificacao_item_por_licenca(lic_res.classificacao);

    let tem_scripts = !analise.scripts_executaveis.is_empty();
    let resumo_sha256 = calcular_resumo_sha256(&analise.arquivos_sha256);
    let (autor_origem, origem_url, commit_sha) = resolver_proveniencia_item(
        pedido.origem,
        &origem_ref_validada,
        pedido_autor_ok.as_deref(),
        pedido_origem_url_ok.as_deref(),
        pedido_commit_ok.as_deref(),
        &meta,
        &resumo_sha256,
    )?;

    let inspecao_id = format!(
        "ins_{}",
        gerar_token_csprng_hex(BYTES_ENTROPIA_INSPECAO_ID)?
    );
    let arquivos_lista: Vec<String> = analise.arquivos_sha256.keys().cloned().collect();

    let relatorio = RelatorioInspecaoHabilidade {
        slug: meta.slug.clone(),
        descricao: meta.descricao.clone(),
        versao: meta.versao.clone(),
        terceiro: true,
        licenca_spdx: lic_res.licenca_spdx.clone(),
        classificacao_licenca: lic_res.classificacao,
        classificacao: classificacao_item,
        bloqueado_motivo: lic_res.bloqueado_motivo,
        autor_origem: autor_origem.clone(),
        origem_url: origem_url.clone(),
        commit_sha: commit_sha.clone(),
        caminho_no_pacote: None,
        total_arquivos: analise.total_arquivos,
        total_bytes: analise.total_bytes,
        arquivos: arquivos_lista,
        scripts_executaveis: analise.scripts_executaveis,
        padroes_risco: analise.padroes_risco,
        sinais_texto: analise.sinais_texto,
        anomalias_m73: analise.anomalias_m73,
    };

    Ok(QuarentenaHabilidade {
        inspecao_id,
        pessoa: pedido.ator_pessoa.clone(),
        modo: ModoQuarentenaHabilidade::Unica,
        origem: pedido.origem,
        origem_ref: origem_ref_validada,
        escopo_alvo: pedido.escopo_alvo,
        area_id: pedido.area_id.clone(),
        pasta_rel: pedido.pasta_rel.clone(),
        slug: meta.slug,
        versao: meta.versao,
        descricao: meta.descricao,
        terceiro: true,
        licenca_spdx: lic_res.licenca_spdx,
        autor_origem,
        origem_url,
        commit_sha,
        resumo_sha256,
        arquivos_sha256: analise.arquivos_sha256,
        tem_scripts,
        relatorio,
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(TTL_QUARENTENA_SEGUNDOS),
        consumido_em: None,
    })
}

/// Executa a inspeção seletiva estática de um pacote multi-item em quarentena (`C5-33.3`,
/// `C5-34.1-bis`):
/// - aceita exclusivamente `origem IN ('arquivo', 'repositorio')` e lista explícita não vazia
///   `itens_rel` validada por `C5-05`/`C5-06`;
/// - aplica tetos globais (`<= 60 MiB`, `<= 2.000` entradas) e anti-zip-slip / bloqueio de symlinks
///   ao pacote **antes** da seleção;
/// - extrai licença SPDX e proveniência individualmente por item (herdando da raiz somente quando
///   o item não declara licença própria) e classifica cada item em
///   `aprovado | bloqueado_licenca | bloqueado_vedada | invalido`.
pub fn inspecionar_pacote_seletivo_habilidades(
    pedido: &PedidoInspecaoPacoteHabilidades,
    entradas: &[EntradaArquivoPacote],
    agora_s: i64,
) -> Result<QuarentenaPacoteHabilidades, ErroC5> {
    if pedido.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "habilidade.somente_pessoa",
            "Inspeção seletiva de pacote exige ação humana.",
        ));
    }
    if pedido.ator_pessoa.trim().is_empty() {
        return Err(ErroC5::invalido(
            "habilidade.pessoa_invalida",
            "Titular da inspeção não pode ser vazio.",
        ));
    }
    if !matches!(
        pedido.origem,
        OrigemInstalacaoHabilidade::Arquivo | OrigemInstalacaoHabilidade::Repositorio
    ) {
        return Err(ErroC5::invalido(
            "habilidade.origem_pacote_invalida",
            "Modo 'pacote' aceita exclusivamente origem 'arquivo' ou 'repositorio' (C5-33.3).",
        ));
    }
    validar_escopo_alvo_campos(
        pedido.escopo_alvo,
        pedido.area_id.as_deref(),
        pedido.pasta_rel.as_deref(),
    )?;

    let itens_selecionados = validar_lista_itens_rel(&pedido.itens_rel)?;
    let origem_ref_validada = validar_origem_ref_instalacao(pedido.origem, &pedido.origem_ref)?;
    let pedido_origem_url_ok = match pedido.origem_url.as_deref() {
        Some(u) if !u.trim().is_empty() => Some(validar_origem_url_habilidade(u)?),
        Some(_) => {
            return Err(ErroC5::invalido(
                "habilidade.origem_url_invalida",
                "origem_url não pode ser vazia quando informada.",
            ));
        }
        None => None,
    };
    let pedido_commit_ok = match pedido.commit_sha.as_deref() {
        Some(s) => Some(validar_commit_sha_habilidade(s)?),
        None => None,
    };
    let pedido_autor_ok = match pedido.autor_origem.as_deref() {
        Some(a) => Some(validar_autor_origem_habilidade(a)?),
        None => None,
    };

    // Validação estrutural e tetos globais (<= 60 MiB e <= 2.000 arquivos) ANTES da seleção (`C5-33.3`).
    let bruto = validar_entradas_brutas_pacote(entradas)?;

    // Licença raiz do pacote (herdada apenas quando o item não declarar licença própria).
    let mut arquivos_licenca_raiz: Vec<(&str, &[u8])> = Vec::new();
    let mut package_json_raiz: Option<&[u8]> = None;
    for arq in &bruto.arquivos {
        if !arq.caminho_rel.contains('/') {
            if eh_nome_arquivo_licenca(&arq.caminho_rel) {
                arquivos_licenca_raiz.push((arq.caminho_rel.as_str(), arq.conteudo));
            } else if arq.caminho_rel.eq_ignore_ascii_case("package.json") {
                package_json_raiz = Some(arq.conteudo);
            }
        }
    }
    arquivos_licenca_raiz.sort_by(|a, b| a.0.cmp(b.0));
    let licenca_raiz = extrair_licenca_raiz_pacote(&arquivos_licenca_raiz, package_json_raiz);

    let mut itens_inspecionados: Vec<ItemInspecaoPacoteHabilidade> =
        Vec::with_capacity(itens_selecionados.len());
    let mut arquivos_por_item: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut tem_scripts_pacote = false;

    for item_rel in &itens_selecionados {
        let prefixo = format!("{item_rel}/");
        let arquivos_do_item: Vec<(String, &[u8], u64, String)> = bruto
            .arquivos
            .iter()
            .filter_map(|a| {
                a.caminho_rel
                    .strip_prefix(&prefixo)
                    .map(|sub| (sub.to_owned(), a.conteudo, a.tam_efetivo, a.sha256.clone()))
            })
            .collect();

        if arquivos_do_item.is_empty() {
            arquivos_por_item.insert(item_rel.clone(), BTreeMap::new());
            itens_inspecionados.push(ItemInspecaoPacoteHabilidade {
                caminho_no_pacote: item_rel.clone(),
                classificacao: ClassificacaoItemPacote::Invalido,
                bloqueado_motivo: Some("item_sem_arquivos".to_owned()),
                erro_detalhe: Some(format!(
                    "Nenhum arquivo encontrado dentro de '{item_rel}' no pacote."
                )),
                slug: None,
                versao: None,
                descricao: None,
                terceiro: true,
                licenca_spdx: LICENCA_SPDX_NOASSERTION.to_owned(),
                classificacao_licenca: ClassificacaoLicencaSpdx::RequerAceite,
                autor_origem: pedido_autor_ok.clone().unwrap_or_default(),
                origem_url: pedido_origem_url_ok.clone().unwrap_or_else(|| {
                    if pedido.origem == OrigemInstalacaoHabilidade::Repositorio {
                        origem_ref_validada.clone()
                    } else {
                        String::new()
                    }
                }),
                commit_sha: pedido_commit_ok.clone().unwrap_or_default(),
                tem_scripts: false,
                resumo_sha256: calcular_resumo_sha256(&BTreeMap::new()),
                arquivos_sha256: BTreeMap::new(),
                relatorio: None,
            });
            continue;
        }

        let analise = analisar_arquivos_item(arquivos_do_item.into_iter());
        let resumo_item = calcular_resumo_sha256(&analise.arquivos_sha256);
        let tem_scripts_item = !analise.scripts_executaveis.is_empty();
        if tem_scripts_item {
            tem_scripts_pacote = true;
        }
        arquivos_por_item.insert(item_rel.clone(), analise.arquivos_sha256.clone());

        let lic_refs: Vec<(&str, &[u8])> = analise
            .arquivos_licenca
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();

        let skill_meta_res: Result<MetadadosSkillMd, (String, String)> =
            match analise.skill_md_bytes.as_deref() {
                None => Err((
                    "skill_md_ausente".to_owned(),
                    format!("Item '{item_rel}' não contém 'SKILL.md' na raiz."),
                )),
                Some(bytes) => match std::str::from_utf8(bytes) {
                    Err(_) => Err((
                        "skill_md_invalido".to_owned(),
                        format!("SKILL.md em '{item_rel}' não é UTF-8 válido."),
                    )),
                    Ok(txt) => parsear_skill_md(txt)
                        .map_err(|e| ("skill_md_invalido".to_owned(), e.mensagem)),
                },
            };

        let meta = match skill_meta_res {
            Ok(m) => m,
            Err((motivo, detalhe)) => {
                let lic_parcial = resolver_licenca_item(None, &lic_refs, licenca_raiz.as_ref());
                itens_inspecionados.push(ItemInspecaoPacoteHabilidade {
                    caminho_no_pacote: item_rel.clone(),
                    classificacao: ClassificacaoItemPacote::Invalido,
                    bloqueado_motivo: Some(motivo),
                    erro_detalhe: Some(detalhe),
                    slug: None,
                    versao: None,
                    descricao: None,
                    terceiro: true,
                    licenca_spdx: lic_parcial.licenca_spdx,
                    classificacao_licenca: lic_parcial.classificacao,
                    autor_origem: pedido_autor_ok.clone().unwrap_or_default(),
                    origem_url: pedido_origem_url_ok.clone().unwrap_or_else(|| {
                        if pedido.origem == OrigemInstalacaoHabilidade::Repositorio {
                            origem_ref_validada.clone()
                        } else {
                            String::new()
                        }
                    }),
                    commit_sha: pedido_commit_ok
                        .clone()
                        .unwrap_or_else(|| resumo_item.clone()),
                    tem_scripts: tem_scripts_item,
                    resumo_sha256: resumo_item,
                    arquivos_sha256: analise.arquivos_sha256,
                    relatorio: None,
                });
                continue;
            }
        };

        let lic_res = resolver_licenca_item(
            meta.licenca_spdx.as_deref(),
            &lic_refs,
            licenca_raiz.as_ref(),
        );

        let prov_res = resolver_proveniencia_item(
            pedido.origem,
            &origem_ref_validada,
            pedido_autor_ok.as_deref(),
            pedido_origem_url_ok.as_deref(),
            pedido_commit_ok.as_deref(),
            &meta,
            &resumo_item,
        );

        let (autor_origem, origem_url, commit_sha) = match prov_res {
            Ok(t) => t,
            Err(e) => {
                itens_inspecionados.push(ItemInspecaoPacoteHabilidade {
                    caminho_no_pacote: item_rel.clone(),
                    classificacao: ClassificacaoItemPacote::Invalido,
                    bloqueado_motivo: Some("proveniencia_invalida".to_owned()),
                    erro_detalhe: Some(e.mensagem),
                    slug: Some(meta.slug),
                    versao: Some(meta.versao),
                    descricao: Some(meta.descricao),
                    terceiro: true,
                    licenca_spdx: lic_res.licenca_spdx,
                    classificacao_licenca: lic_res.classificacao,
                    autor_origem: String::new(),
                    origem_url: String::new(),
                    commit_sha: resumo_item.clone(),
                    tem_scripts: tem_scripts_item,
                    resumo_sha256: resumo_item,
                    arquivos_sha256: analise.arquivos_sha256,
                    relatorio: None,
                });
                continue;
            }
        };

        let (classificacao, bloqueado_motivo, erro_detalhe) = if eh_slug_fabrica(&meta.slug) {
            (
                ClassificacaoItemPacote::Invalido,
                Some("slug_fabrica_reservado".to_owned()),
                Some(format!(
                    "Slug '{}' é reservado a habilidade de fábrica.",
                    meta.slug
                )),
            )
        } else {
            (
                classificacao_item_por_licenca(lic_res.classificacao),
                lic_res.bloqueado_motivo.clone(),
                None,
            )
        };

        let arquivos_lista: Vec<String> = analise.arquivos_sha256.keys().cloned().collect();
        let relatorio = RelatorioInspecaoHabilidade {
            slug: meta.slug.clone(),
            descricao: meta.descricao.clone(),
            versao: meta.versao.clone(),
            terceiro: true,
            licenca_spdx: lic_res.licenca_spdx.clone(),
            classificacao_licenca: lic_res.classificacao,
            classificacao,
            bloqueado_motivo: bloqueado_motivo.clone(),
            autor_origem: autor_origem.clone(),
            origem_url: origem_url.clone(),
            commit_sha: commit_sha.clone(),
            caminho_no_pacote: Some(item_rel.clone()),
            total_arquivos: analise.total_arquivos,
            total_bytes: analise.total_bytes,
            arquivos: arquivos_lista,
            scripts_executaveis: analise.scripts_executaveis,
            padroes_risco: analise.padroes_risco,
            sinais_texto: analise.sinais_texto,
            anomalias_m73: analise.anomalias_m73,
        };

        itens_inspecionados.push(ItemInspecaoPacoteHabilidade {
            caminho_no_pacote: item_rel.clone(),
            classificacao,
            bloqueado_motivo,
            erro_detalhe,
            slug: Some(meta.slug),
            versao: Some(meta.versao),
            descricao: Some(meta.descricao),
            terceiro: true,
            licenca_spdx: lic_res.licenca_spdx,
            classificacao_licenca: lic_res.classificacao,
            autor_origem,
            origem_url,
            commit_sha,
            tem_scripts: tem_scripts_item,
            resumo_sha256: resumo_item,
            arquivos_sha256: analise.arquivos_sha256,
            relatorio: Some(relatorio),
        });
    }

    let resumo_sha256 = calcular_resumo_pacote_sha256(&itens_selecionados, &arquivos_por_item);
    let inspecao_id = format!(
        "ins_{}",
        gerar_token_csprng_hex(BYTES_ENTROPIA_INSPECAO_ID)?
    );

    Ok(QuarentenaPacoteHabilidades {
        inspecao_id,
        pessoa: pedido.ator_pessoa.clone(),
        modo: ModoQuarentenaHabilidade::Pacote,
        origem: pedido.origem,
        origem_ref: origem_ref_validada,
        itens_selecionados,
        escopo_alvo: pedido.escopo_alvo,
        area_id: pedido.area_id.clone(),
        pasta_rel: pedido.pasta_rel.clone(),
        resumo_sha256,
        tem_scripts: tem_scripts_pacote,
        total_arquivos_pacote: bruto.total_arquivos,
        total_bytes_pacote: bruto.total_bytes,
        itens: itens_inspecionados,
        criado_em: agora_s,
        expira_em: agora_s.saturating_add(TTL_QUARENTENA_SEGUNDOS),
        consumido_em: None,
    })
}

// =========================================================================
// 4. Validador de instalação (única e pacote), HAB-08 e manifesto (C5-34.2)
// =========================================================================

/// Manifesto local `.nucleo-habilidade.json` gravado na pasta da habilidade instalada
/// (`C5-34.2`, `C5-34.2-bis`, `P10-Habilidades`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestoHabilidadeLocal {
    pub slug: String,
    pub origem: OrigemInstalacaoHabilidade,
    pub origem_ref: String,
    pub versao: String,
    pub terceiro: bool,
    #[serde(default)]
    pub licenca_spdx: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenca_aceite_por: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenca_aceite_em: Option<i64>,
    #[serde(default)]
    pub autor_origem: String,
    #[serde(default)]
    pub origem_url: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caminho_no_pacote: Option<String>,
    pub sha256_arquivos: BTreeMap<String, String>,
    pub resumo_sha256: String,
    pub instalada_em: i64,
}

/// Serializa deterministicamente o manifesto local `.nucleo-habilidade.json` (`C5-34.2`).
pub fn serializar_manifesto_habilidade_local(
    manifesto: &ManifestoHabilidadeLocal,
) -> Result<String, ErroC5> {
    serde_json::to_string_pretty(manifesto).map_err(|_| {
        ErroC5::interno(
            "habilidade.serializacao_manifesto",
            "Falha ao serializar manifesto local '.nucleo-habilidade.json'.",
        )
    })
}

/// Calcula o SHA-256 canônico do manifesto local `.nucleo-habilidade.json` (`C5-34.3`).
pub fn calcular_manifesto_sha256(manifesto: &ManifestoHabilidadeLocal) -> Result<String, ErroC5> {
    let texto = serializar_manifesto_habilidade_local(manifesto)?;
    Ok(sha256_hex(texto.as_bytes()))
}

/// Pedido de confirmação de instalação única (`POST /api/v1/habilidades/instalar`, `C5-34.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoInstalacaoHabilidade {
    pub inspecao_id: String,
    pub resumo_sha256: String,
    #[serde(default)]
    pub sobrescrever: bool,
    #[serde(default)]
    pub aceitar_licenca_bloqueada: bool,
}

/// Pedido de confirmação de instalação seletiva em pacote (`POST /api/v1/habilidades/pacote/instalar`,
/// `C5-34.2-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoInstalacaoPacoteHabilidades {
    pub inspecao_id: String,
    pub resumo_sha256: String,
    pub itens_rel: Vec<String>,
    #[serde(default)]
    pub sobrescrever: bool,
    #[serde(default)]
    pub aceitar_licenca_bloqueada: bool,
}

/// Estado de uma instalação prévia no mesmo destino, para controle de colisão (`HAB-09`) e
/// preservação de arquivos editados manualmente na atualização (`HAB-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalacaoExistenteHabilidade {
    pub manifesto_anterior: ManifestoHabilidadeLocal,
    /// Mapa `(caminho_rel -> sha256)` atualmente observado em disco no destino.
    pub estado_disco_sha256: BTreeMap<String, String>,
}

/// Contexto autenticado do ator e ambiente para avaliar a instalação única (`C5-04.1.5`, `C5-34.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoInstalacaoHabilidade {
    pub ator_pessoa: String,
    pub papel: PapelConta,
    pub tipo_ator: TipoAtor,
    pub escopo_aparelho: EscopoAparelho,
    pub nivel3_ok: bool,
    pub pode_escrever_area: bool,
    pub agora_s: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instalacao_existente: Option<InstalacaoExistenteHabilidade>,
}

/// Contexto autenticado do ator e ambiente para avaliar a instalação seletiva de pacote (`C5-34.2-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoInstalacaoPacoteHabilidades {
    pub ator_pessoa: String,
    pub papel: PapelConta,
    pub tipo_ator: TipoAtor,
    pub escopo_aparelho: EscopoAparelho,
    pub nivel3_ok: bool,
    pub pode_escrever_area: bool,
    pub agora_s: i64,
    /// Instalações prévias já existentes no destino, indexadas por `slug`.
    #[serde(default)]
    pub instalacoes_existentes: BTreeMap<String, InstalacaoExistenteHabilidade>,
}

/// Divergência registrada quando um arquivo local foi editado manualmente pela pessoa (`HAB-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenciaAtualizacaoHabilidade {
    pub caminho_rel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_manifesto_anterior: Option<String>,
    pub sha256_disco: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_novo: Option<String>,
}

/// Plano determinístico de atualização preservando arquivos editados manualmente (`HAB-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoAtualizacaoHabilidade {
    pub arquivos_atualizar: Vec<String>,
    pub arquivos_preservar_editados: Vec<String>,
    pub arquivos_remover_obsoletos: Vec<String>,
    pub divergencias: Vec<DivergenciaAtualizacaoHabilidade>,
}

/// Plano aprovado pronto para materialização no disco e registro em `habilidades_instaladas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoInstalacaoHabilidade {
    pub inspecao_id: String,
    pub slug: String,
    pub camada_destino: CamadaHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    pub criar_backup_anterior: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plano_atualizacao: Option<PlanoAtualizacaoHabilidade>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub divergencias_hab08: Vec<DivergenciaAtualizacaoHabilidade>,
    pub manifesto_sha256: String,
    pub manifesto: ManifestoHabilidadeLocal,
}

/// Divergências `HAB-08` agrupadas por item na atualização de pacote multi-item (`C5-34.2-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenciaHab08ItemPacote {
    pub slug: String,
    pub caminho_no_pacote: String,
    pub divergencias: Vec<DivergenciaAtualizacaoHabilidade>,
}

/// Plano completo e pré-validado de instalação seletiva em lote (`C5-34.2-bis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoInstalacaoPacoteHabilidades {
    pub inspecao_id: String,
    pub resumo_sha256: String,
    pub camada_destino: CamadaHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    pub itens: Vec<PlanoInstalacaoHabilidade>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub divergencias_hab08: Vec<DivergenciaHab08ItemPacote>,
}

/// Planeja a atualização de uma habilidade já instalada segundo `HAB-08`:
/// - arquivos cujo `SHA-256` local coincide com o manifesto anterior são atualizados (ou removidos
///   se não existirem mais no pacote novo);
/// - arquivos editados manualmente pela pessoa (ou criados manualmente no destino) são preservados
///   com relatório explícito em `divergencias`.
pub fn planejar_atualizacao_habilidade(
    existente: &InstalacaoExistenteHabilidade,
    novos_arquivos_sha256: &BTreeMap<String, String>,
) -> PlanoAtualizacaoHabilidade {
    let anterior = &existente.manifesto_anterior.sha256_arquivos;
    let disco = &existente.estado_disco_sha256;

    let mut arquivos_atualizar = Vec::new();
    let mut arquivos_preservar_editados = Vec::new();
    let mut arquivos_remover_obsoletos = Vec::new();
    let mut divergencias = Vec::new();

    for (caminho, hash_novo) in novos_arquivos_sha256 {
        match disco.get(caminho) {
            None => {
                arquivos_atualizar.push(caminho.clone());
            }
            Some(hash_disco) => {
                let hash_ant = anterior.get(caminho);
                let inalterado_pela_pessoa = hash_ant.is_some_and(|h| h == hash_disco);
                if inalterado_pela_pessoa || hash_disco == hash_novo {
                    arquivos_atualizar.push(caminho.clone());
                } else {
                    arquivos_preservar_editados.push(caminho.clone());
                    divergencias.push(DivergenciaAtualizacaoHabilidade {
                        caminho_rel: caminho.clone(),
                        sha256_manifesto_anterior: hash_ant.cloned(),
                        sha256_disco: hash_disco.clone(),
                        sha256_novo: Some(hash_novo.clone()),
                    });
                }
            }
        }
    }

    for (caminho, hash_ant) in anterior {
        if novos_arquivos_sha256.contains_key(caminho) {
            continue;
        }
        if let Some(hash_disco) = disco.get(caminho) {
            if hash_disco == hash_ant {
                arquivos_remover_obsoletos.push(caminho.clone());
            } else {
                arquivos_preservar_editados.push(caminho.clone());
                divergencias.push(DivergenciaAtualizacaoHabilidade {
                    caminho_rel: caminho.clone(),
                    sha256_manifesto_anterior: Some(hash_ant.clone()),
                    sha256_disco: hash_disco.clone(),
                    sha256_novo: None,
                });
            }
        }
    }

    arquivos_atualizar.sort();
    arquivos_preservar_editados.sort();
    arquivos_remover_obsoletos.sort();
    divergencias.sort_by(|a, b| a.caminho_rel.cmp(&b.caminho_rel));

    PlanoAtualizacaoHabilidade {
        arquivos_atualizar,
        arquivos_preservar_editados,
        arquivos_remover_obsoletos,
        divergencias,
    }
}

fn verificar_nivel3_administrativo_c5_04(
    tipo_ator: TipoAtor,
    papel: PapelConta,
    escopo_aparelho: EscopoAparelho,
    nivel3_ok: bool,
    codigo_erro: &str,
    mensagem: &str,
) -> Result<(), ErroC5> {
    if tipo_ator == TipoAtor::Pessoa
        && papel.eh_administrador()
        && escopo_aparelho == EscopoAparelho::Admin
        && nivel3_ok
    {
        Ok(())
    } else {
        Err(ErroC5::proibido(codigo_erro, mensagem).com_detalhes(json!({
            "exige_administrador": true,
            "exige_aparelho_admin": true,
            "exige_nivel3": true,
        })))
    }
}

#[allow(clippy::too_many_arguments)]
fn avaliar_licenca_para_instalacao(
    licenca_crua: &str,
    aceitar_licenca_bloqueada: bool,
    ator_pessoa: &str,
    tipo_ator: TipoAtor,
    papel: PapelConta,
    escopo_aparelho: EscopoAparelho,
    nivel3_ok: bool,
    agora_s: i64,
) -> Result<(String, Option<String>, Option<i64>), ErroC5> {
    let cls = classificar_licenca_spdx(licenca_crua);
    match cls.classificacao {
        ClassificacaoLicencaSpdx::Vedada => Err(ErroC5::improprio(
            "habilidade.licenca_vedada",
            format!(
                "Licença copyleft forte '{}' é vedada em qualquer caso (C5-34.1-bis).",
                cls.licenca_spdx
            ),
        )
        .com_detalhes(json!({
            "licenca_spdx": cls.licenca_spdx,
            "bloqueado_motivo": MOTIVO_BLOQUEIO_LICENCA_VEDADA,
        }))),
        ClassificacaoLicencaSpdx::Aprovada => Ok((cls.licenca_spdx, None, None)),
        ClassificacaoLicencaSpdx::RequerAceite => {
            if !aceitar_licenca_bloqueada {
                return Err(ErroC5::improprio(
                    "habilidade.licenca_requer_aceite",
                    format!(
                        "Licença '{}' não é permissiva aprovada e exige aceite explícito (aceitar_licenca_bloqueada: true) com administrador, aparelho admin e Nível 3 (C5-34.1-bis).",
                        cls.licenca_spdx
                    ),
                )
                .com_detalhes(json!({
                    "licenca_spdx": cls.licenca_spdx,
                    "bloqueado_motivo": MOTIVO_BLOQUEIO_LICENCA_REQUER_ACEITE,
                    "exige_nivel3": true,
                })));
            }
            verificar_nivel3_administrativo_c5_04(
                tipo_ator,
                papel,
                escopo_aparelho,
                nivel3_ok,
                "habilidade.licenca_aceite_requer_nivel3",
                "Aceitar licença não-permissiva exige administrador humano, aparelho com escopo admin (CM-13) e confirmação Nível 3 (CM-27).",
            )?;
            if agora_s <= 0 {
                return Err(ErroC5::invalido(
                    "habilidade.timestamp_invalido",
                    "Timestamp de aceite de licença deve ser positivo.",
                ));
            }
            Ok((
                cls.licenca_spdx,
                Some(ator_pessoa.to_owned()),
                Some(agora_s),
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validar_escopo_e_scripts_instalacao(
    escopo_alvo: EscopoAlvoHabilidade,
    pasta_rel: Option<&str>,
    tem_scripts_efetivo: bool,
    tipo_ator: TipoAtor,
    papel: PapelConta,
    escopo_aparelho: EscopoAparelho,
    nivel3_ok: bool,
    pode_escrever_area: bool,
) -> Result<(), ErroC5> {
    match escopo_alvo {
        EscopoAlvoHabilidade::Pessoal => Ok(()),
        EscopoAlvoHabilidade::Equipe => {
            if !papel.eh_administrador() {
                return Err(ErroC5::proibido(
                    "habilidade.equipe_requer_admin",
                    "Instalação de habilidade em escopo equipe exige papel administrador.",
                ));
            }
            if tem_scripts_efetivo {
                verificar_nivel3_administrativo_c5_04(
                    tipo_ator,
                    papel,
                    escopo_aparelho,
                    nivel3_ok,
                    "habilidade.equipe_scripts_requer_nivel3",
                    "Habilidade com scripts executáveis para a equipe exige administrador, aparelho admin e confirmação Nível 3.",
                )
                .map_err(|_| {
                    ErroC5::proibido(
                        "habilidade.equipe_scripts_requer_nivel3",
                        "Habilidade com scripts executáveis para a equipe exige administrador, aparelho admin e confirmação Nível 3.",
                    )
                    .com_detalhes(json!({
                        "tem_scripts": true,
                        "exige_aparelho_admin": true,
                        "exige_nivel3": true,
                    }))
                })?;
            }
            Ok(())
        }
        EscopoAlvoHabilidade::Pasta => {
            let Some(pasta) = pasta_rel else {
                return Err(ErroC5::invalido(
                    "habilidade.escopo_invalido",
                    "Escopo 'pasta' exige pasta_rel não vazia.",
                ));
            };
            let classe_pasta = validar_caminho_pasta_c5_07(pasta)?;
            if classe_pasta == ClassificacaoCaminho::ExecucaoAutomatica {
                verificar_nivel3_administrativo_c5_04(
                    tipo_ator,
                    papel,
                    escopo_aparelho,
                    nivel3_ok,
                    "habilidade.execucao_automatica_requer_nivel3",
                    "Instalação em pasta de execução automática (C5-07.4) exige administrador humano, aparelho admin e Nível 3.",
                )?;
            }
            if !pode_escrever_area {
                return Err(ErroC5::proibido(
                    "habilidade.area_sem_escrita",
                    "Instalação em pasta da área exige permissão de escrita na área.",
                ));
            }
            Ok(())
        }
    }
}

/// Avalia integralmente a autorização, licença SPDX, proveniência e integridade da instalação
/// única a partir da quarentena (`C5-04.1.5`, `C5-34.1-bis`, `C5-34.2`):
/// - exige `tipo_ator == pessoa` (`403` para `servico`) e aparelho diferente de `leitura` (`403`);
/// - exige `modo == unica`, `inspecao_id` coincidente, mesmo titular, ativo (não consumido, não
///   expirado em `30 min` e sem recuo de relógio, `409`);
/// - exige igualdade em tempo constante de `resumo_sha256` (`409`);
/// - aplica política fail-closed de licença SPDX (`AGPL`/`GPL` sempre `422`; não-permissiva /
///   `NOASSERTION` exige `aceitar_licenca_bloqueada: true` + `administrador` + `pessoa` + aparelho
///   `admin` + Nível 3 em qualquer escopo);
/// - exige `administrador` (+ aparelho `admin` + Nível 3 se houver scripts) para `equipe`;
/// - exige permissão de escrita na área para `pasta`;
/// - recusa colisão com `409 habilidade.ja_existe` sem `sobrescrever: true`;
/// - com `sobrescrever: true`, gera backup prévio (`HAB-09`) e plano de preservação (`HAB-08`);
/// - produz `.nucleo-habilidade.json` com proveniência completa e `terceiro: true`.
pub fn avaliar_instalacao_habilidade(
    quarentena: &QuarentenaHabilidade,
    pedido: &PedidoInstalacaoHabilidade,
    contexto: &ContextoInstalacaoHabilidade,
) -> Result<PlanoInstalacaoHabilidade, ErroC5> {
    if contexto.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "habilidade.somente_pessoa",
            "Instalação de habilidade exige decisão humana (serviços são recusados).",
        ));
    }
    if contexto.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5::proibido(
            "habilidade.aparelho_somente_leitura",
            "Aparelho com escopo 'leitura' não pode instalar habilidades (CM-13).",
        ));
    }
    if quarentena.modo != ModoQuarentenaHabilidade::Unica {
        return Err(ErroC5::invalido(
            "habilidade.modo_quarentena_invalido",
            "Sessão de quarentena em modo 'pacote' deve usar a rota de instalação de pacote.",
        ));
    }
    if quarentena.inspecao_id != pedido.inspecao_id {
        return Err(ErroC5::conflito(
            "habilidade.inspecao_divergente",
            "Identificador de inspeção não corresponde à sessão de quarentena.",
        ));
    }
    if quarentena.pessoa != contexto.ator_pessoa {
        return Err(ErroC5::proibido(
            "habilidade.quarentena_alheia",
            "Sessão de quarentena pertence a outro titular.",
        ));
    }
    if quarentena.consumido_em.is_some()
        || contexto.agora_s < quarentena.criado_em
        || contexto.agora_s >= quarentena.expira_em
        || contexto.agora_s.saturating_sub(quarentena.criado_em) >= TTL_QUARENTENA_SEGUNDOS
    {
        return Err(ErroC5::conflito(
            "habilidade.inspecao_expirada",
            "Sessão de quarentena já foi consumida, expirou (TTL de 30 minutos) ou sofreu recuo de relógio.",
        ));
    }
    let resumo_pedido = pedido.resumo_sha256.trim();
    let resumo_calculado = calcular_resumo_sha256(&quarentena.arquivos_sha256);
    if quarentena.resumo_sha256.len() != 64
        || resumo_pedido.len() != 64
        || !igualdade_tempo_constante(
            quarentena.resumo_sha256.as_bytes(),
            resumo_calculado.as_bytes(),
        )
        || !igualdade_tempo_constante(
            quarentena.resumo_sha256.as_bytes(),
            resumo_pedido.as_bytes(),
        )
    {
        return Err(ErroC5::conflito(
            "habilidade.resumo_divergente",
            "resumo_sha256 não coincide com o pacote inspecionado na quarentena.",
        ));
    }
    if eh_slug_fabrica(&quarentena.slug) {
        return Err(ErroC5::proibido(
            "habilidade.slug_fabrica_reservado",
            "Não é permitido instalar ou sobrescrever um slug reservado de habilidade de fábrica.",
        ));
    }

    // Se o pedido marcou `aceitar_licenca_bloqueada: true`, exige Nível 3 + admin + aparelho admin (C5-04.1.5).
    if pedido.aceitar_licenca_bloqueada {
        verificar_nivel3_administrativo_c5_04(
            contexto.tipo_ator,
            contexto.papel,
            contexto.escopo_aparelho,
            contexto.nivel3_ok,
            "habilidade.licenca_aceite_requer_nivel3",
            "Aceitar licença não-permissiva exige administrador humano, aparelho com escopo admin (CM-13) e confirmação Nível 3 (CM-27).",
        )?;
    }

    let (licenca_spdx, licenca_aceite_por, licenca_aceite_em) = avaliar_licenca_para_instalacao(
        &quarentena.licenca_spdx,
        pedido.aceitar_licenca_bloqueada,
        &contexto.ator_pessoa,
        contexto.tipo_ator,
        contexto.papel,
        contexto.escopo_aparelho,
        contexto.nivel3_ok,
        contexto.agora_s,
    )?;

    let commit_sha = validar_commit_sha_habilidade(&quarentena.commit_sha)?;
    let origem_url = if quarentena.origem == OrigemInstalacaoHabilidade::Repositorio
        || !quarentena.origem_url.is_empty()
    {
        validar_origem_url_habilidade(&quarentena.origem_url)?
    } else {
        String::new()
    };
    let autor_origem = validar_autor_origem_habilidade(&quarentena.autor_origem)?;

    let tem_scripts_efetivo =
        quarentena.tem_scripts || !quarentena.relatorio.scripts_executaveis.is_empty();
    validar_escopo_e_scripts_instalacao(
        quarentena.escopo_alvo,
        quarentena.pasta_rel.as_deref(),
        tem_scripts_efetivo,
        contexto.tipo_ator,
        contexto.papel,
        contexto.escopo_aparelho,
        contexto.nivel3_ok,
        contexto.pode_escrever_area,
    )?;

    let (criar_backup_anterior, plano_atualizacao, divergencias_hab08, sha256_manifesto) =
        if let Some(existente) = &contexto.instalacao_existente {
            if existente.manifesto_anterior.slug != quarentena.slug {
                return Err(ErroC5::conflito(
                    "habilidade.slug_divergente",
                    "Instalação existente informada pertence a outro slug de habilidade.",
                ));
            }
            if !pedido.sobrescrever {
                return Err(ErroC5::conflito(
                    "habilidade.ja_existe",
                    format!(
                        "Habilidade '{}' já existe no destino; confirme sobrescrever: true para atualizar.",
                        quarentena.slug
                    ),
                ));
            }
            let plano = planejar_atualizacao_habilidade(existente, &quarentena.arquivos_sha256);
            let mut hashes_finais = quarentena.arquivos_sha256.clone();
            for div in &plano.divergencias {
                if let Some(h_ant) = &div.sha256_manifesto_anterior {
                    hashes_finais.insert(div.caminho_rel.clone(), h_ant.clone());
                } else {
                    hashes_finais.remove(&div.caminho_rel);
                }
            }
            let divs = plano.divergencias.clone();
            (true, Some(plano), divs, hashes_finais)
        } else {
            (false, None, Vec::new(), quarentena.arquivos_sha256.clone())
        };

    let manifesto = ManifestoHabilidadeLocal {
        slug: quarentena.slug.clone(),
        origem: quarentena.origem,
        origem_ref: quarentena.origem_ref.clone(),
        versao: quarentena.versao.clone(),
        terceiro: true,
        licenca_spdx,
        licenca_aceite_por,
        licenca_aceite_em,
        autor_origem,
        origem_url,
        commit_sha,
        caminho_no_pacote: None,
        sha256_arquivos: sha256_manifesto,
        resumo_sha256: quarentena.resumo_sha256.clone(),
        instalada_em: contexto.agora_s,
    };
    let manifesto_sha256 = calcular_manifesto_sha256(&manifesto)?;

    Ok(PlanoInstalacaoHabilidade {
        inspecao_id: quarentena.inspecao_id.clone(),
        slug: quarentena.slug.clone(),
        camada_destino: quarentena.escopo_alvo.camada_destino(),
        area_id: quarentena.area_id.clone(),
        pasta_rel: quarentena.pasta_rel.clone(),
        criar_backup_anterior,
        plano_atualizacao,
        divergencias_hab08,
        manifesto_sha256,
        manifesto,
    })
}

/// Avalia integralmente e em modo fail-closed o lote `itens_rel` de uma instalação seletiva de
/// pacote (`C5-34.2-bis`): valida 100% dos itens (quarentena `modo == 'pacote'`, titular, TTL,
/// `resumo_sha256` em tempo constante, subconjunto exato da inspeção, zero itens inválidos/vedados,
/// licença SPDX + aceite N3+admin quando aplicável, scripts em equipe, colisões e `HAB-08`) **antes**
/// de retornar qualquer plano individual.
pub fn avaliar_instalacao_pacote_habilidades(
    quarentena: &QuarentenaPacoteHabilidades,
    pedido: &PedidoInstalacaoPacoteHabilidades,
    contexto: &ContextoInstalacaoPacoteHabilidades,
) -> Result<PlanoInstalacaoPacoteHabilidades, ErroC5> {
    if contexto.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "habilidade.somente_pessoa",
            "Instalação seletiva de pacote exige decisão humana (serviços são recusados).",
        ));
    }
    if contexto.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5::proibido(
            "habilidade.aparelho_somente_leitura",
            "Aparelho com escopo 'leitura' não pode instalar habilidades (CM-13).",
        ));
    }
    if quarentena.modo != ModoQuarentenaHabilidade::Pacote {
        return Err(ErroC5::invalido(
            "habilidade.modo_quarentena_invalido",
            "Sessão de quarentena em modo 'unica' deve usar a rota de instalação única.",
        ));
    }
    if !matches!(
        quarentena.origem,
        OrigemInstalacaoHabilidade::Arquivo | OrigemInstalacaoHabilidade::Repositorio
    ) {
        return Err(ErroC5::invalido(
            "habilidade.origem_pacote_invalida",
            "Instalação em lote aceita apenas origem 'arquivo' ou 'repositorio'.",
        ));
    }
    if quarentena.inspecao_id != pedido.inspecao_id {
        return Err(ErroC5::conflito(
            "habilidade.inspecao_divergente",
            "Identificador de inspeção não corresponde à sessão de quarentena.",
        ));
    }
    if quarentena.pessoa != contexto.ator_pessoa {
        return Err(ErroC5::proibido(
            "habilidade.quarentena_alheia",
            "Sessão de quarentena pertence a outro titular.",
        ));
    }
    if quarentena.consumido_em.is_some()
        || contexto.agora_s < quarentena.criado_em
        || contexto.agora_s >= quarentena.expira_em
        || contexto.agora_s.saturating_sub(quarentena.criado_em) >= TTL_QUARENTENA_SEGUNDOS
    {
        return Err(ErroC5::conflito(
            "habilidade.inspecao_expirada",
            "Sessão de quarentena já foi consumida, expirou (TTL de 30 minutos) ou sofreu recuo de relógio.",
        ));
    }

    // Recomputa `resumo_sha256` da quarentena e confere em tempo constante contra armazenado e pedido.
    let mut arquivos_por_item: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut mapa_itens: BTreeMap<&str, &ItemInspecaoPacoteHabilidade> = BTreeMap::new();
    for item in &quarentena.itens {
        arquivos_por_item.insert(item.caminho_no_pacote.clone(), item.arquivos_sha256.clone());
        mapa_itens.insert(item.caminho_no_pacote.as_str(), item);
    }
    let resumo_calculado =
        calcular_resumo_pacote_sha256(&quarentena.itens_selecionados, &arquivos_por_item);
    let resumo_pedido = pedido.resumo_sha256.trim();
    if quarentena.resumo_sha256.len() != 64
        || resumo_pedido.len() != 64
        || !igualdade_tempo_constante(
            quarentena.resumo_sha256.as_bytes(),
            resumo_calculado.as_bytes(),
        )
        || !igualdade_tempo_constante(
            quarentena.resumo_sha256.as_bytes(),
            resumo_pedido.as_bytes(),
        )
    {
        return Err(ErroC5::conflito(
            "habilidade.resumo_divergente",
            "resumo_sha256 não coincide com o pacote inspecionado na quarentena.",
        ));
    }

    let itens_solicitados = validar_lista_itens_rel(&pedido.itens_rel)?;

    if pedido.aceitar_licenca_bloqueada {
        verificar_nivel3_administrativo_c5_04(
            contexto.tipo_ator,
            contexto.papel,
            contexto.escopo_aparelho,
            contexto.nivel3_ok,
            "habilidade.licenca_aceite_requer_nivel3",
            "Aceitar licença não-permissiva exige administrador humano, aparelho com escopo admin (CM-13) e confirmação Nível 3 (CM-27).",
        )?;
    }

    // Fase 1: pré-validação integral de TODOS os itens do lote antes de montar qualquer plano.
    let mut itens_resolvidos: Vec<&ItemInspecaoPacoteHabilidade> =
        Vec::with_capacity(itens_solicitados.len());
    let mut slugs_vistos: BTreeSet<String> = BTreeSet::new();
    let mut lote_tem_scripts = false;

    for rel in &itens_solicitados {
        let Some(&item) = mapa_itens.get(rel.as_str()) else {
            return Err(ErroC5::improprio(
                "habilidade.item_fora_da_inspecao",
                format!("Caminho '{rel}' não faz parte da sessão de inspeção informada."),
            ));
        };
        if item.classificacao == ClassificacaoItemPacote::Invalido {
            return Err(ErroC5::improprio(
                "habilidade.item_invalido",
                item.erro_detalhe.clone().unwrap_or_else(|| {
                    format!("Item '{rel}' foi classificado como inválido na inspeção.")
                }),
            )
            .com_detalhes(json!({
                "caminho_no_pacote": rel,
                "bloqueado_motivo": item.bloqueado_motivo,
            })));
        }
        let Some(slug) = item.slug.as_deref() else {
            return Err(ErroC5::improprio(
                "habilidade.item_invalido",
                format!("Item '{rel}' não possui slug válido."),
            ));
        };
        validar_slug_habilidade(slug)?;
        if eh_slug_fabrica(slug) {
            return Err(ErroC5::proibido(
                "habilidade.slug_fabrica_reservado",
                format!(
                    "Item '{rel}' tenta usar slug reservado de habilidade de fábrica ('{slug}')."
                ),
            ));
        }
        if !slugs_vistos.insert(slug.to_owned()) {
            return Err(ErroC5::conflito(
                "habilidade.slug_duplicado_no_pacote",
                format!("Dois itens selecionados no pacote declaram o mesmo slug '{slug}'."),
            ));
        }
        let item_tem_scripts = item.tem_scripts
            || item
                .relatorio
                .as_ref()
                .is_some_and(|r| !r.scripts_executaveis.is_empty());
        if item_tem_scripts {
            lote_tem_scripts = true;
        }
        itens_resolvidos.push(item);
    }

    validar_escopo_e_scripts_instalacao(
        quarentena.escopo_alvo,
        quarentena.pasta_rel.as_deref(),
        lote_tem_scripts,
        contexto.tipo_ator,
        contexto.papel,
        contexto.escopo_aparelho,
        contexto.nivel3_ok,
        contexto.pode_escrever_area,
    )?;

    // Fase 2: validar licença, proveniência, colisão e plano HAB-08 de cada item (ainda fail-closed).
    let mut planos: Vec<PlanoInstalacaoHabilidade> = Vec::with_capacity(itens_resolvidos.len());
    let mut divergencias_lote: Vec<DivergenciaHab08ItemPacote> = Vec::new();

    for item in itens_resolvidos {
        let Some(slug) = item.slug.as_deref() else {
            return Err(ErroC5::improprio(
                "habilidade.item_invalido",
                "Item do pacote sem slug válido.",
            ));
        };
        let versao = item.versao.as_deref().unwrap_or("1.0.0").to_owned();

        let (licenca_spdx, licenca_aceite_por, licenca_aceite_em) =
            avaliar_licenca_para_instalacao(
                &item.licenca_spdx,
                pedido.aceitar_licenca_bloqueada,
                &contexto.ator_pessoa,
                contexto.tipo_ator,
                contexto.papel,
                contexto.escopo_aparelho,
                contexto.nivel3_ok,
                contexto.agora_s,
            )?;

        let commit_sha = validar_commit_sha_habilidade(&item.commit_sha)?;
        let origem_url = if quarentena.origem == OrigemInstalacaoHabilidade::Repositorio
            || !item.origem_url.is_empty()
        {
            validar_origem_url_habilidade(&item.origem_url)?
        } else {
            String::new()
        };
        let autor_origem = validar_autor_origem_habilidade(&item.autor_origem)?;

        let (criar_backup_anterior, plano_atualizacao, divergencias_hab08, sha256_manifesto) =
            if let Some(existente) = contexto.instalacoes_existentes.get(slug) {
                if existente.manifesto_anterior.slug != slug {
                    return Err(ErroC5::conflito(
                        "habilidade.slug_divergente",
                        "Instalação existente informada pertence a outro slug de habilidade.",
                    ));
                }
                if !pedido.sobrescrever {
                    return Err(ErroC5::conflito(
                        "habilidade.ja_existe",
                        format!(
                            "Habilidade '{slug}' já existe no destino; confirme sobrescrever: true para atualizar."
                        ),
                    ));
                }
                let plano = planejar_atualizacao_habilidade(existente, &item.arquivos_sha256);
                let mut hashes_finais = item.arquivos_sha256.clone();
                for div in &plano.divergencias {
                    if let Some(h_ant) = &div.sha256_manifesto_anterior {
                        hashes_finais.insert(div.caminho_rel.clone(), h_ant.clone());
                    } else {
                        hashes_finais.remove(&div.caminho_rel);
                    }
                }
                let divs = plano.divergencias.clone();
                if !divs.is_empty() {
                    divergencias_lote.push(DivergenciaHab08ItemPacote {
                        slug: slug.to_owned(),
                        caminho_no_pacote: item.caminho_no_pacote.clone(),
                        divergencias: divs.clone(),
                    });
                }
                (true, Some(plano), divs, hashes_finais)
            } else {
                (false, None, Vec::new(), item.arquivos_sha256.clone())
            };

        let manifesto = ManifestoHabilidadeLocal {
            slug: slug.to_owned(),
            origem: quarentena.origem,
            origem_ref: quarentena.origem_ref.clone(),
            versao,
            terceiro: true,
            licenca_spdx,
            licenca_aceite_por,
            licenca_aceite_em,
            autor_origem,
            origem_url,
            commit_sha,
            caminho_no_pacote: Some(item.caminho_no_pacote.clone()),
            sha256_arquivos: sha256_manifesto,
            resumo_sha256: item.resumo_sha256.clone(),
            instalada_em: contexto.agora_s,
        };
        let manifesto_sha256 = calcular_manifesto_sha256(&manifesto)?;

        planos.push(PlanoInstalacaoHabilidade {
            inspecao_id: quarentena.inspecao_id.clone(),
            slug: slug.to_owned(),
            camada_destino: quarentena.escopo_alvo.camada_destino(),
            area_id: quarentena.area_id.clone(),
            pasta_rel: quarentena.pasta_rel.clone(),
            criar_backup_anterior,
            plano_atualizacao,
            divergencias_hab08,
            manifesto_sha256,
            manifesto,
        });
    }

    Ok(PlanoInstalacaoPacoteHabilidades {
        inspecao_id: quarentena.inspecao_id.clone(),
        resumo_sha256: quarentena.resumo_sha256.clone(),
        camada_destino: quarentena.escopo_alvo.camada_destino(),
        area_id: quarentena.area_id.clone(),
        pasta_rel: quarentena.pasta_rel.clone(),
        itens: planos,
        divergencias_hab08: divergencias_lote,
    })
}

// =========================================================================
// 5. Verificação de integridade e desinstalação limpa (C5-34.3)
// =========================================================================

/// Estado fechado de integridade de uma habilidade instalada (`C5-34.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoIntegridadeHabilidade {
    Integra,
    Alterada,
    Incompleta,
    ManifestoInvalido,
}

/// Tipo fechado de divergência detectada em disco (`C5-34.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoDivergenciaIntegridade {
    Ausente,
    Alterado,
    Orfao,
    ManifestoAusente,
    ManifestoAdulterado,
}

/// Divergência individual reportada na verificação de integridade (`C5-34.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenciaIntegridadeHabilidade {
    pub caminho: String,
    pub tipo: TipoDivergenciaIntegridade,
}

/// Relatório de integridade por habilidade (`GET /api/v1/habilidades/integridade`, `C5-34.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioIntegridadeHabilidade {
    pub id: String,
    pub slug: String,
    pub estado: EstadoIntegridadeHabilidade,
    pub divergencias: Vec<DivergenciaIntegridadeHabilidade>,
}

/// Visão autoritativa (oriunda exclusivamente de `nucleo.db`) usada pela verificação de integridade
/// e pelo planejador de desinstalação limpa (`C5-34.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroAutoritativoHabilidade {
    pub id: String,
    pub slug: String,
    pub camada: CamadaHabilidade,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pasta_rel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pessoa: Option<String>,
    pub origem: OrigemHabilidade,
    pub terceiro: bool,
    pub licenca_spdx: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licenca_aceite_por: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub licenca_aceite_em: Option<i64>,
    pub autor_origem: String,
    pub origem_url: String,
    pub commit_sha: String,
    pub caminho_no_pacote: String,
    pub manifesto_sha256: String,
    pub arquivos_sha256: BTreeMap<String, String>,
}

/// Retrato somente leitura observado no diretório da habilidade em disco (`C5-34.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoDiscoHabilidade {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifesto_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub manifesto_invalido_tipo: bool,
    #[serde(default)]
    pub arquivos_sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub symlinks_encontrados: Vec<String>,
}

/// Localização confinada de uma habilidade em disco (`C5-06`): raiz de confinamento da
/// camada/área + caminho relativo validado (sem `..` e sem nenhum ancestral link simbólico).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlvoDiscoHabilidade<'a> {
    pub raiz_confinamento: &'a Path,
    pub caminho_rel_habilidade: &'a str,
}

#[cfg(target_os = "linux")]
mod linux_fd {
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    pub const O_DIRECTORY: i32 = 0x4000;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_DIRECTORY: i32 = 0x10000;

    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    pub const O_NOFOLLOW: i32 = 0x8000;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_NOFOLLOW: i32 = 0x20000;

    pub const O_NOCTTY: i32 = 0x100;
    pub const O_NONBLOCK: i32 = 0x800;
    pub const O_CLOEXEC: i32 = 0x80000;
    pub const ERRNO_ENXIO: i32 = 6;
    pub const ERRNO_ENOTDIR: i32 = 20;
    pub const ERRNO_EISDIR: i32 = 21;
    pub const ERRNO_ELOOP: i32 = 40;
}

fn validar_segmento_unico_fd(seg: &str) -> Result<(), ErroC5> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
    {
        return Err(ErroC5::invalido(
            "habilidade.caminho_invalido",
            format!("Segmento de caminho inválido para abertura confinada: '{seg}'."),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn caminho_fd_dir(dir_fd: &fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd()))
}

#[cfg(target_os = "linux")]
fn caminho_fd_filho(dir_fd: &fs::File, segmento: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{}", dir_fd.as_raw_fd(), segmento))
}

#[cfg(target_os = "linux")]
fn abrir_raiz_confinada_fd(raiz_confinamento: &Path) -> Result<Option<(fs::File, u64)>, ErroC5> {
    let flags =
        linux_fd::O_DIRECTORY | linux_fd::O_NOFOLLOW | linux_fd::O_CLOEXEC | linux_fd::O_NONBLOCK;
    match OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(raiz_confinamento)
    {
        Ok(dir) => {
            let meta = dir.metadata().map_err(|e| {
                ErroC5::interno(
                    "habilidade.leitura_disco_falhou",
                    format!("Falha ao inspecionar raiz de confinamento: {e}"),
                )
            })?;
            if !meta.is_dir() {
                return Err(ErroC5::invalido(
                    "habilidade.raiz_nao_diretorio",
                    "Raiz de confinamento não é um diretório regular.",
                ));
            }
            Ok(Some((dir, meta.dev())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_ELOOP) => Err(ErroC5::proibido(
            "habilidade.symlink_recusado",
            "Raiz de confinamento não pode ser link simbólico (C5-06).",
        )),
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_ENOTDIR) => {
            if fs::symlink_metadata(raiz_confinamento)
                .ok()
                .is_some_and(|m| m.file_type().is_symlink())
            {
                Err(ErroC5::proibido(
                    "habilidade.symlink_recusado",
                    "Raiz de confinamento não pode ser link simbólico (C5-06).",
                ))
            } else {
                Err(ErroC5::invalido(
                    "habilidade.raiz_nao_diretorio",
                    "Raiz de confinamento não é um diretório regular.",
                ))
            }
        }
        Err(e) => Err(ErroC5::interno(
            "habilidade.leitura_disco_falhou",
            format!("Falha ao abrir raiz de confinamento: {e}"),
        )),
    }
}

#[cfg(target_os = "linux")]
fn abrir_subpasta_fd(
    dir_pai: &fs::File,
    segmento: &str,
    dev_raiz: u64,
) -> Result<Option<fs::File>, ErroC5> {
    validar_segmento_unico_fd(segmento)?;
    let caminho = caminho_fd_filho(dir_pai, segmento);
    let flags =
        linux_fd::O_DIRECTORY | linux_fd::O_NOFOLLOW | linux_fd::O_CLOEXEC | linux_fd::O_NONBLOCK;
    match OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&caminho)
    {
        Ok(dir) => {
            let meta = dir.metadata().map_err(|e| {
                ErroC5::interno(
                    "habilidade.leitura_disco_falhou",
                    format!("Falha ao obter fstat da subpasta '{segmento}': {e}"),
                )
            })?;
            if !meta.is_dir() {
                return Err(ErroC5::invalido(
                    "habilidade.raiz_nao_diretorio",
                    format!("Entrada '{segmento}' não é um diretório regular."),
                ));
            }
            if meta.dev() != dev_raiz {
                return Err(ErroC5::proibido(
                    "habilidade.escape_dispositivo",
                    format!("Travessia entre pontos de montagem recusada em '{segmento}' (C5-06)."),
                ));
            }
            Ok(Some(dir))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_ELOOP) => Err(ErroC5::proibido(
            "habilidade.symlink_recusado",
            format!("Link simbólico recusado no caminho '{segmento}' (C5-06)."),
        )),
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_ENOTDIR) => {
            if fs::symlink_metadata(&caminho)
                .ok()
                .is_some_and(|m| m.file_type().is_symlink())
            {
                Err(ErroC5::proibido(
                    "habilidade.symlink_recusado",
                    format!("Link simbólico recusado no caminho '{segmento}' (C5-06)."),
                ))
            } else {
                Err(ErroC5::invalido(
                    "habilidade.raiz_nao_diretorio",
                    format!("Entrada '{segmento}' não é um diretório regular."),
                ))
            }
        }
        Err(e) => Err(ErroC5::interno(
            "habilidade.leitura_disco_falhou",
            format!("Falha ao abrir subpasta '{segmento}': {e}"),
        )),
    }
}

#[cfg(target_os = "linux")]
enum AberturaEntradaFd {
    Regular(fs::File, fs::Metadata),
    Diretorio(fs::File),
    Symlink,
    NaoRegular,
    Ausente,
}

#[cfg(target_os = "linux")]
fn abrir_entrada_confinada_fd(
    dir_pai: &fs::File,
    segmento: &str,
    dev_raiz: u64,
) -> Result<AberturaEntradaFd, ErroC5> {
    validar_segmento_unico_fd(segmento)?;
    let caminho = caminho_fd_filho(dir_pai, segmento);
    let flags =
        linux_fd::O_NOFOLLOW | linux_fd::O_CLOEXEC | linux_fd::O_NONBLOCK | linux_fd::O_NOCTTY;
    match OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&caminho)
    {
        Ok(arq) => {
            let meta = arq.metadata().map_err(|e| {
                ErroC5::interno(
                    "habilidade.leitura_disco_falhou",
                    format!("Falha ao obter fstat de '{segmento}': {e}"),
                )
            })?;
            if meta.dev() != dev_raiz {
                return Err(ErroC5::proibido(
                    "habilidade.escape_dispositivo",
                    format!("Travessia entre pontos de montagem recusada em '{segmento}' (C5-06)."),
                ));
            }
            if meta.is_dir() {
                Ok(AberturaEntradaFd::Diretorio(arq))
            } else if meta.is_file() {
                Ok(AberturaEntradaFd::Regular(arq, meta))
            } else {
                // FIFO, socket, dispositivo de bloco/caractere: aberto com O_NONBLOCK e nunca lido.
                Ok(AberturaEntradaFd::NaoRegular)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(AberturaEntradaFd::Ausente),
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_ELOOP) => Ok(AberturaEntradaFd::Symlink),
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_ENXIO) => {
            // Unix domain socket (S_IFSOCK) retorna ENXIO em open() no Linux: nunca lido.
            Ok(AberturaEntradaFd::NaoRegular)
        }
        Err(e) if e.raw_os_error() == Some(linux_fd::ERRNO_EISDIR) => {
            match abrir_subpasta_fd(dir_pai, segmento, dev_raiz)? {
                Some(dir) => Ok(AberturaEntradaFd::Diretorio(dir)),
                None => Ok(AberturaEntradaFd::Ausente),
            }
        }
        Err(e) => Err(ErroC5::interno(
            "habilidade.leitura_disco_falhou",
            format!("Falha ao abrir entrada confinada '{segmento}': {e}"),
        )),
    }
}

#[cfg(target_os = "linux")]
struct HabilidadeAbertaFd {
    dir_pai: fs::File,
    nome_final: String,
    dir_hab: fs::File,
    dev_raiz: u64,
    hab_ino: u64,
}

#[cfg(target_os = "linux")]
fn abrir_habilidade_confinada_fd(
    raiz_confinamento: &Path,
    caminho_rel_habilidade: &str,
) -> Result<Option<HabilidadeAbertaFd>, ErroC5> {
    let norm = validar_caminho_entrada_pacote(caminho_rel_habilidade)?;
    let segs: Vec<&str> = norm.split('/').collect();
    if segs.len() > MAX_PROFUNDIDADE_HABILIDADE {
        return Err(ErroC5::invalido(
            "habilidade.caminho_invalido",
            "Caminho relativo da habilidade excede a profundidade máxima permitida.",
        ));
    }
    let Some((raiz_fd, dev_raiz)) = abrir_raiz_confinada_fd(raiz_confinamento)? else {
        return Ok(None);
    };
    let mut atual = raiz_fd;
    for &seg in &segs[..segs.len() - 1] {
        let Some(prox) = abrir_subpasta_fd(&atual, seg, dev_raiz)? else {
            return Ok(None);
        };
        atual = prox;
    }
    let nome_final = segs[segs.len() - 1];
    let Some(dir_hab) = abrir_subpasta_fd(&atual, nome_final, dev_raiz)? else {
        return Ok(None);
    };
    let meta_hab = dir_hab.metadata().map_err(|e| {
        ErroC5::interno(
            "habilidade.leitura_disco_falhou",
            format!("Falha ao ler metadados da pasta da habilidade: {e}"),
        )
    })?;
    Ok(Some(HabilidadeAbertaFd {
        dir_pai: atual,
        nome_final: nome_final.to_owned(),
        dir_hab,
        dev_raiz,
        hab_ino: meta_hab.ino(),
    }))
}

fn ler_bytes_limitado_fd(
    arq: fs::File,
    max_bytes: u64,
    codigo_excesso: &str,
    msg_excesso: &str,
) -> Result<Vec<u8>, ErroC5> {
    let mut buf = Vec::new();
    let mut limitado = arq.take(max_bytes.saturating_add(1));
    limitado.read_to_end(&mut buf).map_err(|e| {
        ErroC5::interno(
            "habilidade.leitura_disco_falhou",
            format!("Falha ao ler conteúdo de arquivo confinado: {e}"),
        )
    })?;
    if buf.len() as u64 > max_bytes {
        return Err(ErroC5::grande_demais(codigo_excesso, msg_excesso));
    }
    Ok(buf)
}

#[cfg(not(target_os = "linux"))]
fn validar_sem_ancestral_symlink_portavel(
    raiz_confinamento: &Path,
    norm_rel: &str,
) -> Result<Option<PathBuf>, ErroC5> {
    match fs::symlink_metadata(raiz_confinamento) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(ErroC5::proibido(
                    "habilidade.symlink_recusado",
                    "Raiz de confinamento não pode ser link simbólico (C5-06).",
                ));
            }
            if !m.is_dir() {
                return Err(ErroC5::invalido(
                    "habilidade.raiz_nao_diretorio",
                    "Raiz de confinamento não é um diretório regular.",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ErroC5::interno(
                "habilidade.leitura_disco_falhou",
                format!("Falha ao inspecionar raiz de confinamento: {e}"),
            ));
        }
    }
    let mut atual = raiz_confinamento.to_path_buf();
    for seg in norm_rel.split('/') {
        atual.push(seg);
        match fs::symlink_metadata(&atual) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(ErroC5::proibido(
                        "habilidade.symlink_recusado",
                        format!("Link simbólico recusado no caminho '{seg}' (C5-06)."),
                    ));
                }
                if !m.is_dir() {
                    return Err(ErroC5::invalido(
                        "habilidade.raiz_nao_diretorio",
                        format!("Entrada '{seg}' não é um diretório regular."),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ErroC5::interno(
                    "habilidade.leitura_disco_falhou",
                    format!("Falha ao inspecionar '{seg}': {e}"),
                ));
            }
        }
    }
    Ok(Some(atual))
}

/// Lê de forma estritamente somente leitura e confinada por descritor (`C5-06`, `C5-34.3`) o
/// estado em disco de uma pasta de habilidade a partir de `raiz_confinamento` +
/// `caminho_rel_habilidade`:
/// - recusa qualquer link simbólico na raiz de confinamento ou em qualquer ancestral de
///   `caminho_rel_habilidade` (`403 habilidade.symlink_recusado`);
/// - no Linux, caminha e abre cada pasta e arquivo via descritor fixado com `O_NOFOLLOW`,
///   `O_NONBLOCK`, `O_NOCTTY`, `O_CLOEXEC`, `fstat` (`S_ISREG`/`S_ISDIR` + `st_dev` igual ao da
///   raiz) e leitura limitada por `Read::take(limite + 1)` — sem seguir symlinks, sem travar em
///   FIFOs e sem amplificação de memória mesmo sob crescimento concorrente.
pub fn ler_estado_disco_habilidade(
    raiz_confinamento: &Path,
    caminho_rel_habilidade: &str,
) -> Result<EstadoDiscoHabilidade, ErroC5> {
    #[cfg(target_os = "linux")]
    {
        let Some(aberta) =
            abrir_habilidade_confinada_fd(raiz_confinamento, caminho_rel_habilidade)?
        else {
            return Ok(EstadoDiscoHabilidade::default());
        };
        let dev_raiz = aberta.dev_raiz;
        let mut estado = EstadoDiscoHabilidade::default();
        let mut pilha: Vec<(fs::File, String, usize)> = vec![(aberta.dir_hab, String::new(), 0)];
        let mut entradas_vistas: usize = 0;
        let mut bytes_lidos: u64 = 0;

        while let Some((dir_atual, prefixo_rel, prof)) = pilha.pop() {
            let mut nomes: Vec<std::ffi::OsString> = fs::read_dir(caminho_fd_dir(&dir_atual))
                .map_err(|e| {
                    ErroC5::interno(
                        "habilidade.leitura_disco_falhou",
                        format!("Falha ao listar pasta confinada da habilidade: {e}"),
                    )
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    ErroC5::interno(
                        "habilidade.leitura_disco_falhou",
                        format!("Falha ao iterar entradas da habilidade: {e}"),
                    )
                })?
                .into_iter()
                .map(|e| e.file_name())
                .collect();
            nomes.sort();

            for nome_os in nomes {
                entradas_vistas = entradas_vistas.saturating_add(1);
                if entradas_vistas > LIMITE_ARQUIVOS_HABILIDADE.saturating_add(16) {
                    return Err(ErroC5::grande_demais(
                        "habilidade.muitos_arquivos",
                        "Diretório da habilidade excede o limite de arquivos para verificação.",
                    ));
                }
                let Some(nome) = nome_os.to_str() else {
                    // Nome não-UTF-8 válido em ext4: jamais tentar abrir com nome lossy (daria ENOENT);
                    // registrar explicitamente como anomalia/órfão para jamais reportar `Integra`.
                    let nome_lossy = nome_os.to_string_lossy();
                    let rel_lossy = if prefixo_rel.is_empty() {
                        nome_lossy.into_owned()
                    } else {
                        format!("{prefixo_rel}/{nome_lossy}")
                    };
                    estado.symlinks_encontrados.push(rel_lossy);
                    continue;
                };
                let rel = if prefixo_rel.is_empty() {
                    nome.to_owned()
                } else {
                    format!("{prefixo_rel}/{nome}")
                };

                if validar_segmento_unico_fd(nome).is_err() {
                    estado.symlinks_encontrados.push(rel);
                    continue;
                }
                let abertura = abrir_entrada_confinada_fd(&dir_atual, nome, dev_raiz)?;
                if rel == NOME_MANIFESTO_HABILIDADE {
                    match abertura {
                        AberturaEntradaFd::Regular(arq, meta) => {
                            if meta.len() > MAX_TAMANHO_MANIFESTO_DISCO_BYTES {
                                estado.manifesto_invalido_tipo = true;
                            } else {
                                match ler_bytes_limitado_fd(
                                    arq,
                                    MAX_TAMANHO_MANIFESTO_DISCO_BYTES,
                                    "habilidade.manifesto_grande_demais",
                                    "Manifesto local excede o limite de 4 MiB.",
                                ) {
                                    Ok(bytes) => estado.manifesto_bytes = Some(bytes),
                                    Err(e) if e.status == 413 => {
                                        estado.manifesto_invalido_tipo = true;
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        AberturaEntradaFd::Ausente => {}
                        AberturaEntradaFd::Symlink
                        | AberturaEntradaFd::Diretorio(_)
                        | AberturaEntradaFd::NaoRegular => {
                            estado.manifesto_invalido_tipo = true;
                        }
                    }
                    continue;
                }

                match abertura {
                    AberturaEntradaFd::Ausente => {}
                    AberturaEntradaFd::Symlink | AberturaEntradaFd::NaoRegular => {
                        estado.symlinks_encontrados.push(rel);
                    }
                    AberturaEntradaFd::Diretorio(sub_dir) => {
                        let prox_prof = prof.saturating_add(1);
                        if prox_prof > MAX_PROFUNDIDADE_HABILIDADE {
                            return Err(ErroC5::grande_demais(
                                "habilidade.muitos_arquivos",
                                "Profundidade do diretório da habilidade excede o teto permitido.",
                            ));
                        }
                        pilha.push((sub_dir, rel, prox_prof));
                    }
                    AberturaEntradaFd::Regular(arq, _meta) => {
                        let restante = LIMITE_BYTES_HABILIDADE.saturating_sub(bytes_lidos);
                        let bytes = ler_bytes_limitado_fd(
                            arq,
                            restante,
                            "habilidade.pacote_grande_demais",
                            "Diretório da habilidade excede o teto de 60 MiB para verificação.",
                        )?;
                        bytes_lidos = bytes_lidos.saturating_add(bytes.len() as u64);
                        estado.arquivos_sha256.insert(rel, sha256_hex(&bytes));
                    }
                }
            }
        }

        estado.symlinks_encontrados.sort();
        Ok(estado)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let norm = validar_caminho_entrada_pacote(caminho_rel_habilidade)?;
        let Some(raiz_habilidade) =
            validar_sem_ancestral_symlink_portavel(raiz_confinamento, &norm)?
        else {
            return Ok(EstadoDiscoHabilidade::default());
        };
        let mut estado = EstadoDiscoHabilidade::default();
        let mut pilha: Vec<(PathBuf, String, usize)> = vec![(raiz_habilidade, String::new(), 0)];
        let mut entradas_vistas: usize = 0;
        let mut bytes_lidos: u64 = 0;

        while let Some((dir_atual, prefixo_rel, prof)) = pilha.pop() {
            let mut entradas: Vec<fs::DirEntry> = fs::read_dir(&dir_atual)
                .map_err(|e| {
                    ErroC5::interno(
                        "habilidade.leitura_disco_falhou",
                        format!("Falha ao listar pasta da habilidade: {e}"),
                    )
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    ErroC5::interno(
                        "habilidade.leitura_disco_falhou",
                        format!("Falha ao iterar entradas da habilidade: {e}"),
                    )
                })?;
            entradas.sort_by_key(|e| e.file_name());

            for ent in entradas {
                entradas_vistas = entradas_vistas.saturating_add(1);
                if entradas_vistas > LIMITE_ARQUIVOS_HABILIDADE.saturating_add(16) {
                    return Err(ErroC5::grande_demais(
                        "habilidade.muitos_arquivos",
                        "Diretório da habilidade excede o limite de arquivos para verificação.",
                    ));
                }
                let nome_os = ent.file_name();
                let Some(nome) = nome_os.to_str() else {
                    let nome_lossy = nome_os.to_string_lossy();
                    let rel_lossy = if prefixo_rel.is_empty() {
                        nome_lossy.into_owned()
                    } else {
                        format!("{prefixo_rel}/{nome_lossy}")
                    };
                    estado.symlinks_encontrados.push(rel_lossy);
                    continue;
                };
                let rel = if prefixo_rel.is_empty() {
                    nome.to_owned()
                } else {
                    format!("{prefixo_rel}/{nome}")
                };
                let caminho = ent.path();
                let meta = fs::symlink_metadata(&caminho).map_err(|e| {
                    ErroC5::interno(
                        "habilidade.leitura_disco_falhou",
                        format!("Falha ao obter metadados de '{rel}': {e}"),
                    )
                })?;
                if rel == NOME_MANIFESTO_HABILIDADE {
                    if meta.file_type().is_symlink()
                        || !meta.is_file()
                        || meta.len() > MAX_TAMANHO_MANIFESTO_DISCO_BYTES
                    {
                        estado.manifesto_invalido_tipo = true;
                    } else {
                        let arq = OpenOptions::new().read(true).open(&caminho).map_err(|e| {
                            ErroC5::interno(
                                "habilidade.leitura_disco_falhou",
                                format!("Falha ao abrir manifesto local: {e}"),
                            )
                        })?;
                        match ler_bytes_limitado_fd(
                            arq,
                            MAX_TAMANHO_MANIFESTO_DISCO_BYTES,
                            "habilidade.manifesto_grande_demais",
                            "Manifesto local excede o limite de 4 MiB.",
                        ) {
                            Ok(bytes) => estado.manifesto_bytes = Some(bytes),
                            Err(e) if e.status == 413 => estado.manifesto_invalido_tipo = true,
                            Err(e) => return Err(e),
                        }
                    }
                    continue;
                }
                if meta.file_type().is_symlink() {
                    estado.symlinks_encontrados.push(rel);
                    continue;
                }
                if meta.is_dir() {
                    let prox_prof = prof.saturating_add(1);
                    if prox_prof > MAX_PROFUNDIDADE_HABILIDADE {
                        return Err(ErroC5::grande_demais(
                            "habilidade.muitos_arquivos",
                            "Profundidade do diretório da habilidade excede o teto permitido.",
                        ));
                    }
                    pilha.push((caminho, rel, prox_prof));
                    continue;
                }
                if meta.is_file() {
                    let arq = OpenOptions::new().read(true).open(&caminho).map_err(|e| {
                        ErroC5::interno(
                            "habilidade.leitura_disco_falhou",
                            format!("Falha ao abrir '{rel}': {e}"),
                        )
                    })?;
                    let restante = LIMITE_BYTES_HABILIDADE.saturating_sub(bytes_lidos);
                    let bytes = ler_bytes_limitado_fd(
                        arq,
                        restante,
                        "habilidade.pacote_grande_demais",
                        "Diretório da habilidade excede o teto de 60 MiB para verificação.",
                    )?;
                    bytes_lidos = bytes_lidos.saturating_add(bytes.len() as u64);
                    estado.arquivos_sha256.insert(rel, sha256_hex(&bytes));
                } else {
                    estado.symlinks_encontrados.push(rel);
                }
            }
        }
        estado.symlinks_encontrados.sort();
        Ok(estado)
    }
}

fn manifesto_concilia_com_autoritativo(
    manifesto: &ManifestoHabilidadeLocal,
    autoritativo: &RegistroAutoritativoHabilidade,
) -> bool {
    let caminho_pacote_aut = if autoritativo.caminho_no_pacote.is_empty() {
        None
    } else {
        Some(autoritativo.caminho_no_pacote.as_str())
    };
    manifesto.slug == autoritativo.slug
        && manifesto.terceiro == autoritativo.terceiro
        && manifesto.licenca_spdx == autoritativo.licenca_spdx
        && manifesto.licenca_aceite_por == autoritativo.licenca_aceite_por
        && manifesto.licenca_aceite_em == autoritativo.licenca_aceite_em
        && manifesto.autor_origem == autoritativo.autor_origem
        && manifesto.origem_url == autoritativo.origem_url
        && manifesto.commit_sha == autoritativo.commit_sha
        && manifesto.caminho_no_pacote.as_deref() == caminho_pacote_aut
        && manifesto.sha256_arquivos == autoritativo.arquivos_sha256
}

/// Compara o registro autoritativo de `habilidades_instaladas` (`nucleo.db`) contra o estado real
/// observado em disco (`C5-34.3`), produzindo o estado fechado
/// (`integra | alterada | incompleta | manifesto_invalido`) e todas as divergências
/// (`ausente | alterado | orfao | manifesto_ausente | manifesto_adulterado`).
pub fn verificar_integridade_habilidade(
    autoritativo: &RegistroAutoritativoHabilidade,
    disco: &EstadoDiscoHabilidade,
) -> RelatorioIntegridadeHabilidade {
    let mut divergencias: Vec<DivergenciaIntegridadeHabilidade> = Vec::new();
    let exige_manifesto = autoritativo.camada != CamadaHabilidade::Fabrica || autoritativo.terceiro;

    // 1. Verificação de `.nucleo-habilidade.json` contra `manifesto_sha256` e registro autoritativo.
    if disco.manifesto_invalido_tipo {
        divergencias.push(DivergenciaIntegridadeHabilidade {
            caminho: NOME_MANIFESTO_HABILIDADE.to_owned(),
            tipo: TipoDivergenciaIntegridade::ManifestoAdulterado,
        });
    } else if exige_manifesto {
        match disco.manifesto_bytes.as_deref() {
            None => {
                divergencias.push(DivergenciaIntegridadeHabilidade {
                    caminho: NOME_MANIFESTO_HABILIDADE.to_owned(),
                    tipo: TipoDivergenciaIntegridade::ManifestoAusente,
                });
            }
            Some(bytes) => {
                let sha_disco = sha256_hex(bytes);
                let hash_bate = igualdade_tempo_constante(
                    sha_disco.as_bytes(),
                    autoritativo.manifesto_sha256.as_bytes(),
                );
                let conteudo_bate = serde_json::from_slice::<ManifestoHabilidadeLocal>(bytes)
                    .ok()
                    .is_some_and(|m| manifesto_concilia_com_autoritativo(&m, autoritativo));
                if !hash_bate || !conteudo_bate {
                    divergencias.push(DivergenciaIntegridadeHabilidade {
                        caminho: NOME_MANIFESTO_HABILIDADE.to_owned(),
                        tipo: TipoDivergenciaIntegridade::ManifestoAdulterado,
                    });
                }
            }
        }
    }

    let symlinks_set: BTreeSet<&str> = disco
        .symlinks_encontrados
        .iter()
        .map(String::as_str)
        .collect();

    // 2. Verificação de arquivos esperados segundo `arquivos_sha256_json` autoritativo do banco.
    for (caminho, sha_esperado) in &autoritativo.arquivos_sha256 {
        if symlinks_set.contains(caminho.as_str()) {
            divergencias.push(DivergenciaIntegridadeHabilidade {
                caminho: caminho.clone(),
                tipo: TipoDivergenciaIntegridade::Alterado,
            });
            continue;
        }
        match disco.arquivos_sha256.get(caminho) {
            None => {
                divergencias.push(DivergenciaIntegridadeHabilidade {
                    caminho: caminho.clone(),
                    tipo: TipoDivergenciaIntegridade::Ausente,
                });
            }
            Some(sha_disco) => {
                if !igualdade_tempo_constante(sha_disco.as_bytes(), sha_esperado.as_bytes()) {
                    divergencias.push(DivergenciaIntegridadeHabilidade {
                        caminho: caminho.clone(),
                        tipo: TipoDivergenciaIntegridade::Alterado,
                    });
                }
            }
        }
    }

    // 3. Detecção de arquivos/links órfãos presentes em disco fora do registro autoritativo.
    for caminho in disco.arquivos_sha256.keys() {
        if !autoritativo.arquivos_sha256.contains_key(caminho) {
            divergencias.push(DivergenciaIntegridadeHabilidade {
                caminho: caminho.clone(),
                tipo: TipoDivergenciaIntegridade::Orfao,
            });
        }
    }
    for caminho in &disco.symlinks_encontrados {
        if !autoritativo.arquivos_sha256.contains_key(caminho) {
            divergencias.push(DivergenciaIntegridadeHabilidade {
                caminho: caminho.clone(),
                tipo: TipoDivergenciaIntegridade::Orfao,
            });
        }
    }

    divergencias.sort_by(|a, b| a.caminho.cmp(&b.caminho).then_with(|| a.tipo.cmp(&b.tipo)));

    let tem_manifesto_invalido = divergencias.iter().any(|d| {
        matches!(
            d.tipo,
            TipoDivergenciaIntegridade::ManifestoAusente
                | TipoDivergenciaIntegridade::ManifestoAdulterado
        )
    });
    let tem_ausente = divergencias
        .iter()
        .any(|d| d.tipo == TipoDivergenciaIntegridade::Ausente);
    let tem_alterado_ou_orfao = divergencias.iter().any(|d| {
        matches!(
            d.tipo,
            TipoDivergenciaIntegridade::Alterado | TipoDivergenciaIntegridade::Orfao
        )
    });

    let estado = if tem_manifesto_invalido {
        EstadoIntegridadeHabilidade::ManifestoInvalido
    } else if tem_ausente {
        EstadoIntegridadeHabilidade::Incompleta
    } else if tem_alterado_ou_orfao {
        EstadoIntegridadeHabilidade::Alterada
    } else {
        EstadoIntegridadeHabilidade::Integra
    };

    RelatorioIntegridadeHabilidade {
        id: autoritativo.id.clone(),
        slug: autoritativo.slug.clone(),
        estado,
        divergencias,
    }
}

/// Plano autoritativo de desinstalação limpa (`C5-34.3`), construído exclusivamente a partir de
/// `habilidades_instaladas.arquivos_sha256_json` (nunca do `.nucleo-habilidade.json` em disco).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoDesinstalacaoHabilidade {
    pub habilidade_id: String,
    pub slug: String,
    pub camada: CamadaHabilidade,
    pub arquivos_autorizados_remover: Vec<String>,
    pub remover_manifesto_local: bool,
    pub preservar_orfaos: bool,
    pub remover_pasta_somente_se_vazia: bool,
}

/// Resultado da limpeza em disco e dos enlaces de adaptadores na desinstalação limpa (`C5-34.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoDesinstalacaoDisco {
    pub arquivos_removidos: Vec<String>,
    pub arquivos_ja_ausentes: Vec<String>,
    pub manifesto_removido: bool,
    pub orfaos_preservados: Vec<String>,
    pub pasta_removida: bool,
    pub enlaces_adaptadores_removidos: Vec<String>,
}

/// Constrói o plano autoritativo de desinstalação limpa (`C5-34.3`):
/// - proíbe `camada == fabrica` (`403`) e exige `tipo_ator == pessoa` + aparelho != `leitura`;
/// - valida autorização por camada (`pessoal` = titular, `area` = `administrador`,
///   `pasta` = `administrador` ou `operador` autorizado; se `pasta_rel` classificar como
///   `ExecucaoAutomatica` `C5-07.4` / `PS-A7`, exige cumulativamente `administrador` + `pessoa` +
///   aparelho `admin` `CM-13` + `nivel3_ok` `CM-27`);
/// - lê os caminhos exclusivamente de `autoritativo.arquivos_sha256` e revalida **cada** caminho
///   contra `C5-05`/`C5-06` antes de autorizar qualquer exclusão.
pub fn planejar_desinstalacao_habilidade(
    autoritativo: &RegistroAutoritativoHabilidade,
    ator_pessoa: &str,
    papel: PapelConta,
    tipo_ator: TipoAtor,
    escopo_aparelho: EscopoAparelho,
    operador_area: bool,
    nivel3_ok: bool,
) -> Result<PlanoDesinstalacaoHabilidade, ErroC5> {
    if escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5::proibido(
            "habilidade.aparelho_somente_leitura",
            "Aparelho com escopo 'leitura' não pode desinstalar habilidades (CM-13).",
        ));
    }
    let item_cat = ItemCatalogoHabilidade {
        id: autoritativo.id.clone(),
        slug: autoritativo.slug.clone(),
        nome: autoritativo.slug.clone(),
        descricao: String::new(),
        camada: autoritativo.camada,
        origem: autoritativo.origem,
        area_id: autoritativo.area_id.clone(),
        pasta_rel: autoritativo.pasta_rel.clone(),
        pessoa: autoritativo.pessoa.clone(),
        terceiro: autoritativo.terceiro,
        ligada: true,
    };
    avaliar_remocao_habilidade_com_operador(
        &item_cat,
        ator_pessoa,
        papel,
        tipo_ator,
        operador_area,
    )?;

    if autoritativo.camada == CamadaHabilidade::Pasta {
        let Some(pasta_rel) = autoritativo.pasta_rel.as_deref() else {
            return Err(ErroC5::invalido(
                "habilidade.escopo_invalido",
                "Habilidade de camada 'pasta' sem pasta_rel autoritativa.",
            ));
        };
        let classe_pasta = validar_caminho_pasta_c5_07(pasta_rel)?;
        if classe_pasta == ClassificacaoCaminho::ExecucaoAutomatica {
            verificar_nivel3_administrativo_c5_04(
                tipo_ator,
                papel,
                escopo_aparelho,
                nivel3_ok,
                "habilidade.execucao_automatica_requer_nivel3",
                "Desinstalação em pasta de execução automática (C5-07.4) exige administrador humano, aparelho admin (CM-13) e confirmação Nível 3 (CM-27).",
            )?;
        }
    }

    validar_slug_habilidade(&autoritativo.slug)?;

    let mut arquivos_validados: Vec<String> =
        Vec::with_capacity(autoritativo.arquivos_sha256.len());
    for caminho in autoritativo.arquivos_sha256.keys() {
        let norm = validar_caminho_entrada_pacote(caminho)?;
        arquivos_validados.push(norm);
    }
    arquivos_validados.sort();

    Ok(PlanoDesinstalacaoHabilidade {
        habilidade_id: autoritativo.id.clone(),
        slug: autoritativo.slug.clone(),
        camada: autoritativo.camada,
        arquivos_autorizados_remover: arquivos_validados,
        remover_manifesto_local: true,
        preservar_orfaos: true,
        remover_pasta_somente_se_vazia: true,
    })
}

fn normalizar_path_lexico(caminho: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in caminho.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Coleta remanescentes órfãos após o Passo 2 de forma **infalível** (jamais retorna `Err`
/// pós-deleção para evitar split-brain disco × banco):
/// - usa `DirEntry::file_type()` (sem abrir arquivos órfãos com `O_RDONLY`, imune a `chmod 000`
///   `EACCES`, sockets `ENXIO` e FIFOs);
/// - verifica `file_name().to_str()` antes de `to_string_lossy()` para preservar nomes não-UTF-8;
/// - impõe tetos de profundidade (`MAX_PROFUNDIDADE_HABILIDADE`) e entradas
///   (`LIMITE_ARQUIVOS_HABILIDADE + 16`), sinalizando `preservar_pasta = true` ao atingir teto ou
///   encontrar subpasta inacessível (`EACCES`/`EPERM`).
#[cfg(target_os = "linux")]
fn coletar_orfaos_remanescentes_fd(dir_hab: &fs::File, dev_raiz: u64) -> (Vec<String>, bool) {
    let mut orfaos = Vec::new();
    let mut preservar_pasta = false;
    // Duplica o descritor já fixado via `fcntl(F_DUPFD_CLOEXEC)` sem travessia de caminho.
    let Ok(raiz_dup) = dir_hab.try_clone() else {
        return (orfaos, true);
    };
    let mut pilha: Vec<(fs::File, String, usize)> = vec![(raiz_dup, String::new(), 0)];
    let mut entradas_vistas: usize = 0;
    let limite_entradas = LIMITE_ARQUIVOS_HABILIDADE.saturating_add(16);

    'travessia: while let Some((dir, prefixo, prof)) = pilha.pop() {
        let iter = match fs::read_dir(caminho_fd_dir(&dir)) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                if !prefixo.is_empty() {
                    orfaos.push(prefixo);
                }
                preservar_pasta = true;
                continue;
            }
        };

        let mut entradas: Vec<fs::DirEntry> = Vec::new();
        for ent_res in iter {
            match ent_res {
                Ok(ent) => entradas.push(ent),
                Err(_) => {
                    if !prefixo.is_empty() {
                        orfaos.push(prefixo.clone());
                    }
                    preservar_pasta = true;
                }
            }
        }
        entradas.sort_by_key(|e| e.file_name());

        for ent in entradas {
            let nome_os = ent.file_name();
            let nome_display = nome_os.to_string_lossy();
            let rel_display = if prefixo.is_empty() {
                nome_display.into_owned()
            } else {
                format!("{prefixo}/{nome_display}")
            };

            entradas_vistas = entradas_vistas.saturating_add(1);
            if entradas_vistas > limite_entradas {
                orfaos.push(rel_display);
                preservar_pasta = true;
                break 'travessia;
            }

            let Some(nome) = nome_os.to_str() else {
                // Nome não-UTF-8 em ext4: preserva como órfão sem tentar abrir pelo nome lossy.
                orfaos.push(rel_display);
                preservar_pasta = true;
                continue;
            };
            if validar_segmento_unico_fd(nome).is_err() {
                orfaos.push(rel_display);
                preservar_pasta = true;
                continue;
            }

            let eh_dir_real = match ent.file_type() {
                Ok(ft) => ft.is_dir() && !ft.is_symlink(),
                Err(_) => fs::symlink_metadata(caminho_fd_filho(&dir, nome))
                    .ok()
                    .is_some_and(|m| m.is_dir() && !m.file_type().is_symlink()),
            };

            if eh_dir_real {
                preservar_pasta = true;
                let prox_prof = prof.saturating_add(1);
                if prox_prof > MAX_PROFUNDIDADE_HABILIDADE {
                    orfaos.push(rel_display);
                    continue;
                }
                match abrir_subpasta_fd(&dir, nome, dev_raiz) {
                    Ok(Some(sub_dir)) => {
                        pilha.push((sub_dir, rel_display, prox_prof));
                    }
                    Ok(None) => {}
                    Err(_) => {
                        // Subpasta órfã inacessível (`EACCES`/`EPERM`/outro dispositivo):
                        // preserva como órfão sem falhar nem causar rollback pós-Passo-2.
                        orfaos.push(rel_display);
                    }
                }
            } else {
                orfaos.push(rel_display);
                preservar_pasta = true;
            }
        }
    }

    orfaos.sort();
    orfaos.dedup();
    (orfaos, preservar_pasta)
}

#[cfg(not(target_os = "linux"))]
fn coletar_orfaos_remanescentes_portavel(raiz: &Path) -> (Vec<String>, bool) {
    let mut orfaos = Vec::new();
    let mut preservar_pasta = false;
    let mut pilha: Vec<(PathBuf, String, usize)> = vec![(raiz.to_path_buf(), String::new(), 0)];
    let mut entradas_vistas: usize = 0;
    let limite_entradas = LIMITE_ARQUIVOS_HABILIDADE.saturating_add(16);

    'travessia: while let Some((dir, prefixo, prof)) = pilha.pop() {
        let iter = match fs::read_dir(&dir) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                if !prefixo.is_empty() {
                    orfaos.push(prefixo);
                }
                preservar_pasta = true;
                continue;
            }
        };
        let mut entradas: Vec<fs::DirEntry> = Vec::new();
        for ent_res in iter {
            match ent_res {
                Ok(ent) => entradas.push(ent),
                Err(_) => {
                    if !prefixo.is_empty() {
                        orfaos.push(prefixo.clone());
                    }
                    preservar_pasta = true;
                }
            }
        }
        entradas.sort_by_key(|e| e.file_name());

        for ent in entradas {
            let nome_os = ent.file_name();
            let nome_display = nome_os.to_string_lossy();
            let rel_display = if prefixo.is_empty() {
                nome_display.into_owned()
            } else {
                format!("{prefixo}/{nome_display}")
            };

            entradas_vistas = entradas_vistas.saturating_add(1);
            if entradas_vistas > limite_entradas {
                orfaos.push(rel_display);
                preservar_pasta = true;
                break 'travessia;
            }

            if nome_os.to_str().is_none() {
                orfaos.push(rel_display);
                preservar_pasta = true;
                continue;
            }

            let caminho = ent.path();
            let eh_dir_real = match ent.file_type() {
                Ok(ft) => ft.is_dir() && !ft.is_symlink(),
                Err(_) => fs::symlink_metadata(&caminho)
                    .ok()
                    .is_some_and(|m| m.is_dir() && !m.file_type().is_symlink()),
            };
            if !eh_dir_real {
                orfaos.push(rel_display);
                preservar_pasta = true;
            } else {
                preservar_pasta = true;
                let prox_prof = prof.saturating_add(1);
                if prox_prof > MAX_PROFUNDIDADE_HABILIDADE {
                    orfaos.push(rel_display);
                    continue;
                }
                pilha.push((caminho, rel_display, prox_prof));
            }
        }
    }

    orfaos.sort();
    orfaos.dedup();
    (orfaos, preservar_pasta)
}

#[cfg(not(target_os = "linux"))]
fn validar_caminho_sem_symlink_em_disco_portavel(
    raiz: &Path,
    rel: &str,
) -> Result<PathBuf, ErroC5> {
    let norm = validar_caminho_entrada_pacote(rel)?;
    let mut atual = raiz.to_path_buf();
    for seg in norm.split('/') {
        atual.push(seg);
        match fs::symlink_metadata(&atual) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ErroC5::proibido(
                        "habilidade.symlink_recusado",
                        format!(
                            "Desinstalação recusada: link simbólico detectado em '{rel}' (C5-06)."
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ErroC5::interno(
                    "habilidade.desinstalacao_disco_falhou",
                    format!("Falha ao inspecionar '{rel}': {e}"),
                ));
            }
        }
    }
    Ok(atual)
}

fn resolver_enlaces_adaptadores_pre_remocao(
    diretorios_adaptadores: &[PathBuf],
    slug: &str,
    raiz_lexica: &Path,
    raiz_canonica: Option<&Path>,
    #[cfg(unix)] alvo_dev_ino: Option<(u64, u64)>,
) -> Vec<PathBuf> {
    let mut enlaces = Vec::new();
    for dir_adaptador in diretorios_adaptadores {
        let candidato = dir_adaptador.join(slug);
        let Ok(meta) = fs::symlink_metadata(&candidato) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let mut aponta_para_esta = false;
        #[cfg(unix)]
        if let Some((dev_alvo, ino_alvo)) = alvo_dev_ino
            && fs::metadata(&candidato)
                .ok()
                .is_some_and(|m| m.dev() == dev_alvo && m.ino() == ino_alvo)
        {
            aponta_para_esta = true;
        }
        if !aponta_para_esta && let Ok(destino_cru) = fs::read_link(&candidato) {
            let destino_resolvido = if destino_cru.is_absolute() {
                normalizar_path_lexico(&destino_cru)
            } else {
                normalizar_path_lexico(&dir_adaptador.join(&destino_cru))
            };
            let destino_canonico = fs::canonicalize(&candidato).ok();
            aponta_para_esta = destino_resolvido == raiz_lexica
                || raiz_canonica.is_some_and(|rc| destino_resolvido == rc)
                || destino_canonico.as_deref().is_some_and(|dc| {
                    dc == raiz_lexica || raiz_canonica.is_some_and(|rc| dc == rc)
                });
        }
        if aponta_para_esta {
            enlaces.push(candidato);
        }
    }
    enlaces
}

/// Executa a desinstalação limpa em disco confinada por descritor (`C5-06`, `C5-34.3`):
/// - exige `raiz_confinamento` + `caminho_rel_habilidade`, recusando qualquer ancestral symlink
///   (`403 habilidade.symlink_recusado`) ou cruzamento de ponto de montagem (`NO_XDEV`);
/// - **nunca** lê nem confia em `.nucleo-habilidade.json` em disco (apenas o remove no final);
/// - resolve previamente (antes de qualquer `remove_dir`) os destinos canônicos/`(dev, ino)` dos
///   enlaces nos adaptadores (`C5-31.2`) para não deixar enlaces quebrados sob aliases de caminho;
/// - no Linux, fixa os descritores de diretório pai (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`) em
///   Pass 1 e executa `unlink`/`rmdir` exclusivamente via `/proc/self/fd/<parent_fd>/<nome>` em
///   Pass 2, eliminando corridas TOCTOU de troca de diretório intermediário por symlink;
/// - apaga exclusivamente os arquivos listados no plano autoritativo + `.nucleo-habilidade.json`,
///   preservando arquivos órfãos da pessoa (com teto de entradas e profundidade) e removendo a
///   pasta somente se ficar vazia.
pub fn executar_desinstalacao_habilidade_disco(
    raiz_confinamento: &Path,
    caminho_rel_habilidade: &str,
    plano: &PlanoDesinstalacaoHabilidade,
    diretorios_adaptadores: &[PathBuf],
) -> Result<ResultadoDesinstalacaoDisco, ErroC5> {
    if plano.camada == CamadaHabilidade::Fabrica || eh_slug_fabrica(&plano.slug) {
        return Err(ErroC5::proibido(
            "habilidade.fabrica_imutavel",
            "Habilidades de fábrica não podem ser desinstaladas.",
        ));
    }
    validar_slug_habilidade(&plano.slug)?;
    let norm_hab = validar_caminho_entrada_pacote(caminho_rel_habilidade)?;

    let mut resultado = ResultadoDesinstalacaoDisco::default();
    let raiz_lexica = normalizar_path_lexico(&raiz_confinamento.join(&norm_hab));
    let raiz_canonica = fs::canonicalize(raiz_confinamento)
        .ok()
        .map(|c| c.join(&norm_hab));

    #[cfg(target_os = "linux")]
    let enlaces_pre_resolvidos: Vec<PathBuf> = {
        let aberta_opt = abrir_habilidade_confinada_fd(raiz_confinamento, &norm_hab)?;
        let alvo_dev_ino = aberta_opt.as_ref().map(|a| (a.dev_raiz, a.hab_ino));
        let enlaces = resolver_enlaces_adaptadores_pre_remocao(
            diretorios_adaptadores,
            &plano.slug,
            &raiz_lexica,
            raiz_canonica.as_deref(),
            alvo_dev_ino,
        );

        if let Some(aberta) = aberta_opt {
            let HabilidadeAbertaFd {
                dir_pai,
                nome_final,
                dir_hab,
                dev_raiz,
                ..
            } = aberta;

            // Passo 1 (fail-closed): fixa TODOS os diretórios pai por descritor (`O_NOFOLLOW`) e
            // valida cada caminho autorizado ANTES de remover o primeiro byte.
            let mut dirs_fixados: BTreeMap<String, fs::File> = BTreeMap::new();
            let mut alvos: Vec<(String, String, String)> =
                Vec::with_capacity(plano.arquivos_autorizados_remover.len());

            for rel in &plano.arquivos_autorizados_remover {
                let norm = validar_caminho_entrada_pacote(rel)?;
                let segs: Vec<&str> = norm.split('/').collect();
                let Some((&nome_arq, pais)) = segs.split_last() else {
                    continue;
                };

                let mut prefixo_pai = String::new();
                let mut pai_ausente = false;
                for &seg_dir in pais {
                    let chave_prox = if prefixo_pai.is_empty() {
                        seg_dir.to_owned()
                    } else {
                        format!("{prefixo_pai}/{seg_dir}")
                    };
                    if !dirs_fixados.contains_key(&chave_prox) {
                        let ref_pai = if prefixo_pai.is_empty() {
                            &dir_hab
                        } else {
                            let Some(f) = dirs_fixados.get(&prefixo_pai) else {
                                return Err(ErroC5::interno(
                                    "habilidade.desinstalacao_disco_falhou",
                                    "Descritor pai fixado ausente durante validação.",
                                ));
                            };
                            f
                        };
                        match abrir_subpasta_fd(ref_pai, seg_dir, dev_raiz)? {
                            Some(sub_fd) => {
                                dirs_fixados.insert(chave_prox.clone(), sub_fd);
                            }
                            None => {
                                pai_ausente = true;
                                break;
                            }
                        }
                    }
                    prefixo_pai = chave_prox;
                }

                if pai_ausente {
                    resultado.arquivos_ja_ausentes.push(norm);
                    continue;
                }

                let ref_pai = if prefixo_pai.is_empty() {
                    &dir_hab
                } else {
                    let Some(f) = dirs_fixados.get(&prefixo_pai) else {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            "Descritor pai fixado ausente durante checagem do alvo.",
                        ));
                    };
                    f
                };
                let caminho_alvo = caminho_fd_filho(ref_pai, nome_arq);
                match fs::symlink_metadata(&caminho_alvo) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(ErroC5::proibido(
                                "habilidade.symlink_recusado",
                                format!(
                                    "Desinstalação recusada: link simbólico detectado em '{norm}' (C5-06)."
                                ),
                            ));
                        }
                        if meta.dev() != dev_raiz {
                            return Err(ErroC5::proibido(
                                "habilidade.escape_dispositivo",
                                format!(
                                    "Travessia entre pontos de montagem recusada em '{norm}' (C5-06)."
                                ),
                            ));
                        }
                        let nome_arq_owned = nome_arq.to_owned();
                        alvos.push((norm, prefixo_pai, nome_arq_owned));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        resultado.arquivos_ja_ausentes.push(norm);
                    }
                    Err(e) => {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            format!("Falha ao inspecionar '{norm}': {e}"),
                        ));
                    }
                }
            }

            if plano.remover_manifesto_local {
                let caminho_man = caminho_fd_filho(&dir_hab, NOME_MANIFESTO_HABILIDADE);
                if let Ok(meta) = fs::symlink_metadata(&caminho_man)
                    && meta.is_dir()
                    && !meta.file_type().is_symlink()
                {
                    return Err(ErroC5::invalido(
                        "habilidade.manifesto_corrompido",
                        "'.nucleo-habilidade.json' é um diretório inesperado.",
                    ));
                }
            }

            // Passo 2: remove exclusivamente via descritores pai já fixados (zero TOCTOU de
            // troca de diretório intermediário por symlink).
            for (rel, chave_pai, nome_arq) in alvos {
                let ref_pai = if chave_pai.is_empty() {
                    &dir_hab
                } else {
                    let Some(f) = dirs_fixados.get(&chave_pai) else {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            "Descritor pai fixado ausente durante remoção.",
                        ));
                    };
                    f
                };
                let caminho_alvo = caminho_fd_filho(ref_pai, &nome_arq);
                match fs::symlink_metadata(&caminho_alvo) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(ErroC5::proibido(
                                "habilidade.symlink_recusado",
                                format!("Symlink detectado durante remoção em '{rel}' (C5-06)."),
                            ));
                        }
                        if meta.is_file() {
                            fs::remove_file(&caminho_alvo).map_err(|e| {
                                ErroC5::interno(
                                    "habilidade.desinstalacao_disco_falhou",
                                    format!("Falha ao remover arquivo '{rel}': {e}"),
                                )
                            })?;
                            resultado.arquivos_removidos.push(rel);
                        } else {
                            resultado.arquivos_ja_ausentes.push(rel);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        resultado.arquivos_ja_ausentes.push(rel);
                    }
                    Err(e) => {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            format!("Falha ao remover arquivo '{rel}': {e}"),
                        ));
                    }
                }
            }

            // Remove `.nucleo-habilidade.json` no `dir_hab` fixado sem nunca ler seu conteúdo.
            if plano.remover_manifesto_local {
                let caminho_man = caminho_fd_filho(&dir_hab, NOME_MANIFESTO_HABILIDADE);
                match fs::symlink_metadata(&caminho_man) {
                    Ok(meta) => {
                        if meta.is_dir() && !meta.file_type().is_symlink() {
                            return Err(ErroC5::invalido(
                                "habilidade.manifesto_corrompido",
                                "'.nucleo-habilidade.json' é um diretório inesperado.",
                            ));
                        }
                        fs::remove_file(&caminho_man).map_err(|e| {
                            ErroC5::interno(
                                "habilidade.desinstalacao_disco_falhou",
                                format!("Falha ao remover '.nucleo-habilidade.json': {e}"),
                            )
                        })?;
                        resultado.manifesto_removido = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            format!("Falha ao inspecionar '.nucleo-habilidade.json': {e}"),
                        ));
                    }
                }
            }

            // Remove subdiretórios internos vazios (do mais profundo ao mais raso) via pai fixado.
            let mut subdirs_ordenados: Vec<String> = dirs_fixados.keys().cloned().collect();
            subdirs_ordenados.sort_by_key(|k| std::cmp::Reverse(k.matches('/').count()));
            for sub_key in subdirs_ordenados {
                let _ = dirs_fixados.remove(&sub_key);
                let (pai_key, seg_filho) = match sub_key.rsplit_once('/') {
                    Some((p, f)) => (p, f),
                    None => ("", sub_key.as_str()),
                };
                let ref_pai = if pai_key.is_empty() {
                    Some(&dir_hab)
                } else {
                    dirs_fixados.get(pai_key)
                };
                if let Some(pai_fd) = ref_pai {
                    let _ = fs::remove_dir(caminho_fd_filho(pai_fd, seg_filho));
                }
            }

            // Preserva órfãos da pessoa sem nunca falhar pós-Passo-2 (evita split-brain disco × banco);
            // remove a pasta raiz somente se estiver comprovadamente vazia.
            let (orfaos, preservar_pasta) = coletar_orfaos_remanescentes_fd(&dir_hab, dev_raiz);
            resultado.orfaos_preservados = orfaos;
            if plano.remover_pasta_somente_se_vazia
                && !preservar_pasta
                && resultado.orfaos_preservados.is_empty()
            {
                let ainda_vazia = fs::read_dir(caminho_fd_dir(&dir_hab))
                    .ok()
                    .is_some_and(|mut it| it.next().is_none());
                if ainda_vazia {
                    drop(dir_hab);
                    if fs::remove_dir(caminho_fd_filho(&dir_pai, &nome_final)).is_ok() {
                        resultado.pasta_removida = true;
                    }
                }
            }
        }
        enlaces
    };

    #[cfg(not(target_os = "linux"))]
    let enlaces_pre_resolvidos: Vec<PathBuf> = {
        let raiz_opt = validar_sem_ancestral_symlink_portavel(raiz_confinamento, &norm_hab)?;
        #[cfg(unix)]
        let alvo_dev_ino = raiz_opt
            .as_deref()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .map(|m| (m.dev(), m.ino()));
        let enlaces = resolver_enlaces_adaptadores_pre_remocao(
            diretorios_adaptadores,
            &plano.slug,
            &raiz_lexica,
            raiz_canonica.as_deref(),
            #[cfg(unix)]
            alvo_dev_ino,
        );

        if let Some(raiz_habilidade) = raiz_opt {
            let mut alvos: Vec<(String, PathBuf)> =
                Vec::with_capacity(plano.arquivos_autorizados_remover.len());
            for rel in &plano.arquivos_autorizados_remover {
                let alvo = validar_caminho_sem_symlink_em_disco_portavel(&raiz_habilidade, rel)?;
                alvos.push((rel.clone(), alvo));
            }
            let mut subdirs_pais: BTreeSet<PathBuf> = BTreeSet::new();
            for (rel, alvo) in alvos {
                match fs::symlink_metadata(&alvo) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(ErroC5::proibido(
                                "habilidade.symlink_recusado",
                                format!("Symlink detectado durante remoção em '{rel}' (C5-06)."),
                            ));
                        }
                        if meta.is_file() {
                            fs::remove_file(&alvo).map_err(|e| {
                                ErroC5::interno(
                                    "habilidade.desinstalacao_disco_falhou",
                                    format!("Falha ao remover arquivo '{rel}': {e}"),
                                )
                            })?;
                            resultado.arquivos_removidos.push(rel);
                            let mut cur = alvo.parent();
                            while let Some(pai) = cur {
                                if pai == raiz_habilidade || !pai.starts_with(&raiz_habilidade) {
                                    break;
                                }
                                subdirs_pais.insert(pai.to_path_buf());
                                cur = pai.parent();
                            }
                        } else {
                            resultado.arquivos_ja_ausentes.push(rel);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        resultado.arquivos_ja_ausentes.push(rel);
                    }
                    Err(e) => {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            format!("Falha ao remover arquivo '{rel}': {e}"),
                        ));
                    }
                }
            }
            if plano.remover_manifesto_local {
                let caminho_man = raiz_habilidade.join(NOME_MANIFESTO_HABILIDADE);
                match fs::symlink_metadata(&caminho_man) {
                    Ok(meta) => {
                        if meta.is_dir() && !meta.file_type().is_symlink() {
                            return Err(ErroC5::invalido(
                                "habilidade.manifesto_corrompido",
                                "'.nucleo-habilidade.json' é um diretório inesperado.",
                            ));
                        }
                        fs::remove_file(&caminho_man).map_err(|e| {
                            ErroC5::interno(
                                "habilidade.desinstalacao_disco_falhou",
                                format!("Falha ao remover '.nucleo-habilidade.json': {e}"),
                            )
                        })?;
                        resultado.manifesto_removido = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(ErroC5::interno(
                            "habilidade.desinstalacao_disco_falhou",
                            format!("Falha ao inspecionar '.nucleo-habilidade.json': {e}"),
                        ));
                    }
                }
            }
            let mut subdirs_ordenados: Vec<PathBuf> = subdirs_pais.into_iter().collect();
            subdirs_ordenados.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
            for sub in subdirs_ordenados {
                let _ = fs::remove_dir(&sub);
            }
            let (orfaos, preservar_pasta) = coletar_orfaos_remanescentes_portavel(&raiz_habilidade);
            resultado.orfaos_preservados = orfaos;
            if plano.remover_pasta_somente_se_vazia
                && !preservar_pasta
                && resultado.orfaos_preservados.is_empty()
            {
                let ainda_vazia = fs::read_dir(&raiz_habilidade)
                    .ok()
                    .is_some_and(|mut it| it.next().is_none());
                if ainda_vazia && fs::remove_dir(&raiz_habilidade).is_ok() {
                    resultado.pasta_removida = true;
                }
            }
        }
        enlaces
    };

    // Passo 3: limpa projeções/enlaces gerenciados identificados ANTES de `remove_dir` (`C5-31.2`).
    for candidato in enlaces_pre_resolvidos {
        let Ok(meta) = fs::symlink_metadata(&candidato) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        fs::remove_file(&candidato).map_err(|e| {
            ErroC5::interno(
                "habilidade.desinstalacao_enlace_falhou",
                format!(
                    "Falha ao limpar enlace do adaptador '{}': {e}",
                    candidato.display()
                ),
            )
        })?;
        resultado
            .enlaces_adaptadores_removidos
            .push(candidato.to_string_lossy().into_owned());
    }
    resultado.enlaces_adaptadores_removidos.sort();

    Ok(resultado)
}
