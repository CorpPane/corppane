#![forbid(unsafe_code)]

//! Manipulador nativo autenticado de mídia, páginas de PDF e prévia HTML (`CM-36`, `CM-21`,
//! `CM-18`, `CM-34`, `TD-9`).
//!
//! Impõe no pacote local Desktop:
//! - Allowlist estrita de método (`GET`/`HEAD`) e rota (`/api/v1/areas/{area}/arquivos/{conteudo,miniatura,pdf/pagina/{n},previa}`
//!   e `/api/v1/midias/{id >= 22 chars}`), recusando `..`, `%2e`, `@`, rotas fora da lista e
//!   parâmetros proibidos (`CM-18`).
//! - Cabeçalhos de segurança canônicos exatos (`CSP_CONTEUDO`, `CSP_PREVIA`, `Referrer-Policy: no-referrer`,
//!   `Cross-Origin-Resource-Policy: same-origin`, `X-DNS-Prefetch-Control: off`, `nosniff`, `no-store`)
//!   e, só na prévia, `Connection-Allowlist: ()`.
//! - Repasse case-insensitive de `Range` (intervalo único) e `If-Range`, validação de ETag forte
//!   (recusando `W/`) e tratamento imediato de `401 aparelho_revogado` e `404` sem oráculo.

use std::collections::BTreeMap;

use crate::base::PARAMETROS_PROIBIDOS;
use serde::{Deserialize, Serialize};
use url::form_urlencoded;

use crate::{ErroDesktop, eh_id_opaco_128bits, tem_controle_c0_c1};

/// CSP canônica exata para conteúdo de arquivo, páginas PDF e `/api/v1/midias/{id}` (`CM-21`).
pub const CSP_CONTEUDO: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";

/// CSP canônica exata para prévia estática HTML `/previa` (`CM-21`).
pub const CSP_PREVIA: &str = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";

pub const REFERRER_POLICY_NO_REFERRER: &str = "no-referrer";
pub const CORP_SAME_ORIGIN: &str = "same-origin";
pub const X_DNS_PREFETCH_CONTROL_OFF: &str = "off";
pub const X_CONTENT_TYPE_OPTIONS_NOSNIFF: &str = "nosniff";
pub const CACHE_CONTROL_NO_STORE: &str = "no-store";
/// `Connection-Allowlist` da prévia: nenhum endereço, como o servidor já responde.
pub const CONNECTION_ALLOWLIST_PREVIA: &str = "()";

const MAX_PAGINA_PDF: u32 = 2_000;
const PARAMETROS_PROIBIDOS_EXTRA: &[&str] = &["motor_sessao", "token_confirmacao"];

/// Métodos HTTP autorizados no manipulador nativo de mídia (`CM-36.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetodoMidia {
    Get,
    Head,
}

impl MetodoMidia {
    pub fn parsear(metodo: &str) -> Result<Self, ErroDesktop> {
        match metodo.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            outro => Err(ErroDesktop::metodo_nao_permitido(
                "midia.metodo_proibido",
                format!("Manipulador de mídia aceita somente GET e HEAD (recebido: {outro})."),
            )
            .com_regra("CM-36.2")),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }
}

/// Classe de rota de mídia autorizada na allowlist fechada (`CM-36.2`, `CM-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClasseMidia {
    Conteudo { area: String },
    PdfPagina { area: String, pagina: u32 },
    Previa { area: String },
    MidiaOpaca { id: String },
}

impl ClasseMidia {
    pub const fn csp_canonica(&self) -> &'static str {
        match self {
            Self::Previa { .. } => CSP_PREVIA,
            Self::Conteudo { .. } | Self::PdfPagina { .. } | Self::MidiaOpaca { .. } => {
                CSP_CONTEUDO
            }
        }
    }
}

/// Pedido recebido do WebView na origem local para o manipulador nativo de mídia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequisicaoMidiaLocal {
    pub metodo: String,
    pub rota: String,
    pub cabecalhos: BTreeMap<String, String>,
}

/// Requisição validada pronta para receber `Authorization: Bearer` + DPoP na camada Rust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequisicaoMidiaValidada {
    pub metodo: MetodoMidia,
    pub classe: ClasseMidia,
    pub rota_canonica: String,
    pub range: Option<String>,
    pub if_range: Option<String>,
}

/// Resposta bruta recebida do servidor para normalização antes de entregar à WebView.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespostaMidiaBruta {
    pub status: u16,
    pub cabecalhos: BTreeMap<String, String>,
    pub corpo: Vec<u8>,
}

/// Resposta normalizada com cabeçalhos canônicos invariantes prontos para a WebView local.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespostaMidiaSegura {
    pub status: u16,
    pub cabecalhos: BTreeMap<String, String>,
    pub corpo: Vec<u8>,
}

fn eh_parametro_proibido_cm18(chave: &str) -> bool {
    let lower = chave.trim().to_ascii_lowercase();
    PARAMETROS_PROIBIDOS.contains(&lower.as_str())
        || PARAMETROS_PROIBIDOS_EXTRA.contains(&lower.as_str())
}

fn contem_sequencia_proibida_rota_bruta(bruta: &str) -> bool {
    tem_controle_c0_c1(bruta)
        || bruta.contains('\\')
        || bruta.contains("://")
        || bruta.contains('#')
        || bruta.chars().any(char::is_whitespace)
}

fn contem_sequencia_proibida_caminho(caminho: &str) -> bool {
    if caminho.contains('@') {
        return true;
    }
    let lower = caminho.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

fn eh_slug_area_valido(area: &str) -> bool {
    let b = area.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(*c, b'-' | b'_'))
}

pub(crate) fn validar_caminho_query_relativo(valor: &str) -> Result<(), ErroDesktop> {
    if valor.is_empty()
        || valor.len() > 2048
        || tem_controle_c0_c1(valor)
        || valor.starts_with('/')
        || valor.contains('\\')
        || valor.contains("://")
    {
        return Err(ErroDesktop::entrada_invalida(
            "midia.caminho_invalido",
            "Parâmetro caminho inválido na requisição de mídia.",
        )
        .com_regra("CM-34.4/CM-36.2"));
    }
    let lower = valor.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err(ErroDesktop::entrada_invalida(
            "midia.caminho_encoding_proibido",
            "Parâmetro caminho contém codificação proibida.",
        )
        .com_regra("CM-36.2"));
    }
    if valor
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ErroDesktop::entrada_invalida(
            "midia.caminho_traversal",
            "Parâmetro caminho contém segmento proibido.",
        )
        .com_regra("CM-36.2"));
    }
    Ok(())
}

/// Valida uma rota de mídia contra a allowlist estrita de `CM-36.2` e `CM-18`.
pub fn validar_rota_midia(rota: &str) -> Result<(ClasseMidia, String), ErroDesktop> {
    if rota.is_empty() || rota.len() > 4096 || !rota.starts_with('/') {
        return Err(ErroDesktop::proibido(
            "midia.rota_invalida",
            "Rota de mídia deve ser caminho relativo começando com '/'.",
        )
        .com_regra("CM-36.2"));
    }

    if contem_sequencia_proibida_rota_bruta(rota) {
        return Err(ErroDesktop::proibido(
            "midia.rota_proibida",
            "Rota de mídia contém sequência proibida (controle, barra invertida, fragmento ou esquema).",
        )
        .com_regra("CM-36.2"));
    }

    let (caminho, query_opt) = match rota.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rota, None),
    };

    // %2e, %2f, %5c, %00 e '@' são proibidos no path antes do '?'; na query o valor
    // decodificado de `caminho` (ex.: `midia%2Flogo.png` ou `foto@2x.png`) é validado abaixo.
    if contem_sequencia_proibida_caminho(caminho) {
        return Err(ErroDesktop::proibido(
            "midia.rota_proibida",
            "Caminho da rota de mídia contém sequência proibida (%2e, %2f, %5c, %00 ou @).",
        )
        .com_regra("CM-36.2"));
    }

    if caminho.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(ErroDesktop::proibido(
            "midia.traversal_proibido",
            "Segmentos '.' e '..' são proibidos em rotas de mídia.",
        )
        .com_regra("CM-36.2"));
    }

    let mut params: Vec<(String, String)> = Vec::new();
    if let Some(q) = query_opt {
        if q.to_ascii_lowercase().contains("%00") {
            return Err(ErroDesktop::proibido(
                "midia.query_nulo_proibido",
                "Byte nulo codificado (%00) é proibido na query string.",
            )
            .com_regra("CM-36.2"));
        }
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            if eh_parametro_proibido_cm18(&k) {
                return Err(ErroDesktop::nao_autenticado(
                    "contrato.parametro_proibido",
                    "Parâmetro sensível proibido na query string (CM-18).",
                )
                .com_regra("CM-18/CM-36.2"));
            }
            params.push((k.into_owned(), v.into_owned()));
        }
    }

    let segmentos: Vec<&str> = caminho.split('/').skip(1).collect();
    match segmentos.as_slice() {
        ["api", "v1", "midias", id] => {
            if !eh_id_opaco_128bits(id) {
                return Err(ErroDesktop::nao_encontrado(
                    "midia.id_invalido",
                    "Identificador de mídia inválido (exige opaco >= 128 bits / >= 22 caracteres).",
                )
                .com_regra("CM-34.5/CM-36.2"));
            }
            if !params.is_empty() {
                return Err(ErroDesktop::proibido(
                    "midia.query_nao_permitida",
                    "Rota /api/v1/midias/{id} não aceita parâmetros adicionais.",
                )
                .com_regra("CM-36.2"));
            }
            Ok((
                ClasseMidia::MidiaOpaca {
                    id: (*id).to_string(),
                },
                rota.to_string(),
            ))
        }
        // Miniatura da mídia opaca: mesmo id, só o parâmetro `lado` (256 ou 1024).
        ["api", "v1", "midias", id, "miniatura"] => {
            if !eh_id_opaco_128bits(id) {
                return Err(ErroDesktop::nao_encontrado(
                    "midia.id_invalido",
                    "Identificador de mídia inválido (exige opaco >= 128 bits / >= 22 caracteres).",
                )
                .com_regra("CM-34.5/CM-36.2"));
            }
            if !sem_lado_de_miniatura(&params)?.is_empty() {
                return Err(ErroDesktop::proibido(
                    "midia.query_nao_permitida",
                    "Miniatura de /api/v1/midias/{id} só aceita o parâmetro lado.",
                )
                .com_regra("CM-36.2"));
            }
            Ok((
                ClasseMidia::MidiaOpaca {
                    id: (*id).to_string(),
                },
                rota.to_string(),
            ))
        }
        // Miniatura de arquivo da área: imagem pronta do servidor, mesma CSP do conteúdo.
        ["api", "v1", "areas", area, "arquivos", "miniatura"] => {
            let resto = sem_lado_de_miniatura(&params)?;
            validar_area_e_query_caminho(area, &resto, false)?;
            Ok((
                ClasseMidia::Conteudo {
                    area: (*area).to_string(),
                },
                rota.to_string(),
            ))
        }
        ["api", "v1", "areas", area, "arquivos", "conteudo"] => {
            validar_area_e_query_caminho(area, &params, false)?;
            Ok((
                ClasseMidia::Conteudo {
                    area: (*area).to_string(),
                },
                rota.to_string(),
            ))
        }
        ["api", "v1", "areas", area, "arquivos", "previa"] => {
            validar_area_e_query_caminho(area, &params, false)?;
            Ok((
                ClasseMidia::Previa {
                    area: (*area).to_string(),
                },
                rota.to_string(),
            ))
        }
        [
            "api",
            "v1",
            "areas",
            area,
            "arquivos",
            "pdf",
            "pagina",
            pagina_str,
        ] => {
            let pagina = pagina_str.parse::<u32>().map_err(|_| {
                ErroDesktop::entrada_invalida(
                    "midia.pagina_pdf_invalida",
                    "Número de página PDF inválido.",
                )
                .com_regra("CM-35.2")
            })?;
            if pagina == 0 || pagina > MAX_PAGINA_PDF {
                return Err(ErroDesktop::entrada_invalida(
                    "midia.pagina_pdf_fora_limite",
                    "Número de página PDF fora do intervalo permitido (1..=2000).",
                )
                .com_regra("CM-35.2"));
            }
            validar_area_e_query_caminho(area, &params, true)?;
            Ok((
                ClasseMidia::PdfPagina {
                    area: (*area).to_string(),
                    pagina,
                },
                rota.to_string(),
            ))
        }
        _ => Err(ErroDesktop::proibido(
            "midia.rota_fora_allowlist",
            "Rota fora da allowlist fechada do manipulador nativo de mídia.",
        )
        .com_regra("CM-36.2")),
    }
}

/// Confere o parâmetro `lado` da miniatura (lista fechada do servidor: `256` ou `1024`, no
/// máximo uma vez) e devolve os demais parâmetros para a validação de sempre da rota.
fn sem_lado_de_miniatura(
    params: &[(String, String)],
) -> Result<Vec<(String, String)>, ErroDesktop> {
    let mut resto = Vec::with_capacity(params.len());
    let mut tem_lado = false;
    for (k, v) in params {
        if k != "lado" {
            resto.push((k.clone(), v.clone()));
            continue;
        }
        if tem_lado || !matches!(v.as_str(), "256" | "1024") {
            return Err(ErroDesktop::entrada_invalida(
                "midia.lado_miniatura_invalido",
                "Lado da miniatura deve ser 256 ou 1024, uma vez só.",
            )
            .com_regra("CM-36.2"));
        }
        tem_lado = true;
    }
    Ok(resto)
}

fn validar_area_e_query_caminho(
    area: &str,
    params: &[(String, String)],
    permitir_escala: bool,
) -> Result<(), ErroDesktop> {
    if !eh_slug_area_valido(area) {
        return Err(ErroDesktop::entrada_invalida(
            "midia.area_invalida",
            "Identificador de área inválido.",
        )
        .com_regra("CM-36.2"));
    }

    let mut tem_caminho = false;
    for (k, v) in params {
        match k.as_str() {
            "caminho" => {
                if tem_caminho {
                    return Err(ErroDesktop::entrada_invalida(
                        "midia.caminho_duplicado",
                        "Parâmetro caminho duplicado.",
                    )
                    .com_regra("CM-36.2"));
                }
                validar_caminho_query_relativo(v)?;
                tem_caminho = true;
            }
            "escala" if permitir_escala => {
                if !matches!(v.as_str(), "1" | "1.5" | "2") {
                    return Err(ErroDesktop::entrada_invalida(
                        "midia.escala_pdf_invalida",
                        "Escala de página PDF deve ser 1, 1.5 ou 2.",
                    )
                    .com_regra("CM-35.2"));
                }
            }
            _ => {
                return Err(ErroDesktop::proibido(
                    "midia.parametro_nao_permitido",
                    format!("Parâmetro '{k}' não permitido na rota de mídia."),
                )
                .com_regra("CM-36.2"));
            }
        }
    }

    if !tem_caminho {
        return Err(ErroDesktop::entrada_invalida(
            "midia.caminho_obrigatorio",
            "Parâmetro 'caminho' é obrigatório para rotas de arquivo da área.",
        )
        .com_regra("CM-34.4/CM-36.2"));
    }
    Ok(())
}

/// Valida estritamente um ETag forte (RFC 9110 §8.8.3 / `CM-34.2`):
/// recusa prefixo fraco `W/` (ou `w/`), aspas malformadas, vazio `""` e caracteres de controle.
pub fn validar_etag_forte(etag: &str) -> Result<(), ErroDesktop> {
    let limpo = etag.trim();
    if limpo.is_empty() || tem_controle_c0_c1(limpo) {
        return Err(ErroDesktop::entrada_invalida(
            "midia.etag_invalido",
            "ETag vazio ou com caracteres de controle.",
        )
        .com_regra("CM-34.2"));
    }
    if limpo.starts_with("W/") || limpo.starts_with("w/") {
        return Err(ErroDesktop::entrada_invalida(
            "midia.etag_fraco_proibido",
            "ETag fraco (W/) não é aceito para entrega de mídia com Range 206.",
        )
        .com_regra("CM-34.2/CM-36.2"));
    }
    if limpo.len() < 3 || !limpo.starts_with('"') || !limpo.ends_with('"') {
        return Err(ErroDesktop::entrada_invalida(
            "midia.etag_malformado",
            "ETag forte deve ser delimitado por aspas duplas não vazias.",
        )
        .com_regra("CM-34.2"));
    }
    let interno = &limpo[1..limpo.len() - 1];
    if interno.contains('"') || interno.contains('\\') {
        return Err(ErroDesktop::entrada_invalida(
            "midia.etag_malformado",
            "ETag forte contém caracteres inválidos.",
        )
        .com_regra("CM-34.2"));
    }
    Ok(())
}

fn buscar_cabecalho_ci<'a>(
    cabecalhos: &'a BTreeMap<String, String>,
    nome: &str,
) -> Option<&'a str> {
    cabecalhos
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(nome))
        .map(|(_, v)| v.as_str())
}

fn validar_range_unico(valor: &str) -> Result<String, ErroDesktop> {
    let limpo = valor.trim();
    if tem_controle_c0_c1(limpo) {
        return Err(ErroDesktop::entrada_invalida(
            "midia.range_invalido",
            "Cabeçalho Range contém caracteres de controle.",
        )
        .com_regra("CM-34.1"));
    }
    let Some(espec) = limpo.strip_prefix("bytes=") else {
        return Err(ErroDesktop::entrada_invalida(
            "midia.range_unidade_invalida",
            "Cabeçalho Range deve usar unidade bytes=.",
        )
        .com_regra("CM-34.1"));
    };
    if espec.contains(',') {
        return Err(ErroDesktop::nova(
            416,
            "midia.multirange_proibido",
            "Pedidos multi-range são recusados (CM-34.1).",
            Some("CM-34.1"),
        ));
    }
    let Some((ini, fim)) = espec.split_once('-') else {
        return Err(ErroDesktop::entrada_invalida(
            "midia.range_sintaxe_invalida",
            "Sintaxe de cabeçalho Range inválida.",
        )
        .com_regra("CM-34.1"));
    };
    if ini.is_empty() && fim.is_empty() {
        return Err(
            ErroDesktop::entrada_invalida("midia.range_vazio", "Intervalo Range vazio.")
                .com_regra("CM-34.1"),
        );
    }
    if !ini.is_empty() && !ini.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroDesktop::entrada_invalida(
            "midia.range_inicio_invalido",
            "Início do Range deve ser numérico.",
        )
        .com_regra("CM-34.1"));
    }
    if !fim.is_empty() && !fim.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroDesktop::entrada_invalida(
            "midia.range_fim_invalido",
            "Fim do Range deve ser numérico.",
        )
        .com_regra("CM-34.1"));
    }
    if !ini.is_empty()
        && !fim.is_empty()
        && let (Ok(a), Ok(b)) = (ini.parse::<u64>(), fim.parse::<u64>())
        && a > b
    {
        return Err(ErroDesktop::nova(
            416,
            "midia.range_invertido",
            "Início do Range maior que o fim.",
            Some("CM-34.1"),
        ));
    }
    Ok(limpo.to_string())
}

fn validar_if_range(valor: &str) -> Result<String, ErroDesktop> {
    let limpo = valor.trim();
    if limpo.is_empty() || tem_controle_c0_c1(limpo) {
        return Err(ErroDesktop::entrada_invalida(
            "midia.if_range_invalido",
            "Cabeçalho If-Range inválido.",
        )
        .com_regra("CM-34.2"));
    }
    if limpo.starts_with("W/") || limpo.starts_with("w/") || limpo.starts_with('"') {
        validar_etag_forte(limpo)?;
    }
    Ok(limpo.to_string())
}

/// Valida e prepara uma requisição do manipulador local de mídia, extraindo `Range` e `If-Range`
/// de forma case-insensitive e descartando qualquer cabeçalho de credencial vindo do JS (`CM-36.2`).
pub fn preparar_requisicao_midia(
    req: &RequisicaoMidiaLocal,
) -> Result<RequisicaoMidiaValidada, ErroDesktop> {
    let metodo = MetodoMidia::parsear(&req.metodo)?;
    let (classe, rota_canonica) = validar_rota_midia(&req.rota)?;

    let range = match buscar_cabecalho_ci(&req.cabecalhos, "Range") {
        Some(v) => Some(validar_range_unico(v)?),
        None => None,
    };

    let if_range = match buscar_cabecalho_ci(&req.cabecalhos, "If-Range") {
        Some(v) => Some(validar_if_range(v)?),
        None => None,
    };

    Ok(RequisicaoMidiaValidada {
        metodo,
        classe,
        rota_canonica,
        range,
        if_range,
    })
}

fn corpo_indica_aparelho_revogado(corpo: &[u8]) -> bool {
    let Ok(texto) = std::str::from_utf8(corpo) else {
        return false;
    };
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(texto) {
        if json.get("codigo").and_then(|v| v.as_str()) == Some("aparelho_revogado") {
            return true;
        }
        if json
            .get("erro")
            .and_then(|e| e.get("codigo"))
            .and_then(|v| v.as_str())
            == Some("aparelho_revogado")
        {
            return true;
        }
    }
    texto.contains("aparelho_revogado")
}

/// Normaliza a resposta recebida do servidor para entrega segura na WebView local (`CM-21`, `CM-34`, `CM-36`):
/// - Aborta com erro `aparelho_revogado` em `401 aparelho_revogado` (`CM-36.2`).
/// - Valida ETag forte (recusando `W/`).
/// - Em `206 Partial Content`, proíbe `Content-Encoding` (`CM-34.4`) e preserva `Content-Range`/`Accept-Ranges`.
/// - Em `404` de `/api/v1/midias/{id}`, remove metadados vazadores (sem oráculo, `CM-34.5`).
/// - Impõe os cabeçalhos invariantes (`CSP_CONTEUDO`/`CSP_PREVIA`, `Referrer-Policy: no-referrer`,
///   `Cross-Origin-Resource-Policy: same-origin`, `X-DNS-Prefetch-Control: off`, `nosniff`, `no-store`
///   e, só na prévia, `Connection-Allowlist: ()`) e remove `Set-Cookie`.
pub fn normalizar_resposta_midia(
    classe: &ClasseMidia,
    bruta: RespostaMidiaBruta,
) -> Result<RespostaMidiaSegura, ErroDesktop> {
    if bruta.status == 401 && corpo_indica_aparelho_revogado(&bruta.corpo) {
        return Err(ErroDesktop::nao_autenticado(
            "aparelho_revogado",
            "Aparelho revogado durante carregamento de mídia; sessão e cache devem ser limpos.",
        )
        .com_regra("CM-14.3/CM-36.2"));
    }

    if bruta.status == 206 && buscar_cabecalho_ci(&bruta.cabecalhos, "Content-Encoding").is_some() {
        return Err(ErroDesktop::erro_interno(
            "midia.content_encoding_proibido_206",
            "Resposta 206 Partial Content não pode conter Content-Encoding.",
        )
        .com_regra("CM-34.4"));
    }

    let eh_404_midia_opaca =
        bruta.status == 404 && matches!(classe, ClasseMidia::MidiaOpaca { .. });

    let mut saida = BTreeMap::new();
    if !eh_404_midia_opaca {
        if let Some(etag) = buscar_cabecalho_ci(&bruta.cabecalhos, "ETag") {
            validar_etag_forte(etag)?;
            saida.insert("ETag".to_string(), etag.trim().to_string());
        } else if bruta.status == 206 {
            return Err(ErroDesktop::erro_interno(
                "midia.etag_ausente_206",
                "Resposta 206 Partial Content exige ETag forte.",
            )
            .com_regra("CM-34.2/CM-36.2"));
        }

        for nome in [
            "Content-Type",
            "Content-Length",
            "Content-Range",
            "Accept-Ranges",
            "Content-Disposition",
        ] {
            if let Some(val) = buscar_cabecalho_ci(&bruta.cabecalhos, nome)
                && !tem_controle_c0_c1(val)
            {
                saida.insert(nome.to_string(), val.to_string());
            }
        }
    }

    // Cabeçalhos invariantes obrigatórios (`CM-21`, `CM-34.4`, `CM-36.2`).
    saida.insert(
        "Content-Security-Policy".to_string(),
        classe.csp_canonica().to_string(),
    );
    saida.insert(
        "Referrer-Policy".to_string(),
        REFERRER_POLICY_NO_REFERRER.to_string(),
    );
    saida.insert(
        "Cross-Origin-Resource-Policy".to_string(),
        CORP_SAME_ORIGIN.to_string(),
    );
    saida.insert(
        "X-DNS-Prefetch-Control".to_string(),
        X_DNS_PREFETCH_CONTROL_OFF.to_string(),
    );
    saida.insert(
        "X-Content-Type-Options".to_string(),
        X_CONTENT_TYPE_OPTIONS_NOSNIFF.to_string(),
    );
    saida.insert(
        "Cache-Control".to_string(),
        CACHE_CONTROL_NO_STORE.to_string(),
    );
    if matches!(classe, ClasseMidia::Previa { .. }) {
        saida.insert(
            "Connection-Allowlist".to_string(),
            CONNECTION_ALLOWLIST_PREVIA.to_string(),
        );
    }

    Ok(RespostaMidiaSegura {
        status: bruta.status,
        cabecalhos: saida,
        corpo: if eh_404_midia_opaca {
            Vec::new()
        } else {
            bruta.corpo
        },
    })
}

#[cfg(test)]
mod testes {
    use super::*;

    const AREA: &str = "/api/v1/areas/trabalho/arquivos";

    fn repassar(
        rota: &str,
        cabecalhos: &[(&str, &str)],
    ) -> Result<RespostaMidiaSegura, ErroDesktop> {
        let (classe, _) = validar_rota_midia(rota)?;
        normalizar_resposta_midia(
            &classe,
            RespostaMidiaBruta {
                status: 200,
                cabecalhos: cabecalhos
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
                corpo: b"<p>ok</p>".to_vec(),
            },
        )
    }

    #[test]
    fn previa_sai_com_connection_allowlist_vazia_e_a_csp_de_sempre() -> Result<(), ErroDesktop> {
        let rota = format!("{AREA}/previa?caminho=pagina.html");
        // O valor é do proxy: vale com o servidor que não manda o cabeçalho e com o que manda outro.
        let casos: [&[(&str, &str)]; 3] = [
            &[],
            &[("connection-allowlist", "()")],
            &[("Connection-Allowlist", "(response-origin)")],
        ];
        for cabecalhos in casos {
            let r = repassar(&rota, cabecalhos)?;
            let valores: Vec<&str> = r
                .cabecalhos
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("connection-allowlist"))
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(valores, ["()"], "{cabecalhos:?}");
            assert_eq!(
                r.cabecalhos
                    .get("Content-Security-Policy")
                    .map(String::as_str),
                Some(CSP_PREVIA)
            );
            assert_eq!(r.corpo, b"<p>ok</p>");
        }
        Ok(())
    }

    #[test]
    fn as_outras_classes_nao_ganham_connection_allowlist() -> Result<(), ErroDesktop> {
        for rota in [
            format!("{AREA}/conteudo?caminho=pagina.html"),
            format!("{AREA}/miniatura?caminho=foto.png&lado=256"),
            format!("{AREA}/pdf/pagina/1?caminho=doc.pdf"),
            "/api/v1/midias/AbCdEfGhIjKlMnOpQrStUvWx".to_string(),
        ] {
            let r = repassar(&rota, &[("Connection-Allowlist", "()")])?;
            assert!(
                !r.cabecalhos
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("connection-allowlist")),
                "{rota}"
            );
        }
        Ok(())
    }
}
