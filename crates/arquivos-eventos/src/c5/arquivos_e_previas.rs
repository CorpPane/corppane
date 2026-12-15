#![forbid(unsafe_code)]
//! Domínio puro de Arquivos, Pastas, Upload Resumível, `Range 206`, Autenticação de Mídia,
//! Prévias Seguras e `abrir_arquivo` (`CADERNO-5` v1.2 · `C5-04..C5-17`).
//!
//! - Ordem fechada de autorização fail-closed (`C5-04`, `C5-46`): autenticação, Fetch Metadata /
//!   `Origin`, `tipo_ator == pessoa`, `so_apps` default-deny, `escopo_aparelho`, Nível 3,
//!   autorização de área (`PS-C1`), autorização de nó (`S-22`) e confinamento de caminho — sempre
//!   antes de qualquer lookup de cache ou disco para eliminar oráculos;
//! - Validação de `area_id`, raízes de área proibidas, validação léxica com 1 decodificação `%XX`,
//!   política de symlinks, tipos regulares e precedência `C5-07` (`OcultoGit > Trancado > PS-A7`);
//! - Projeção da árvore com ordem natural case-insensitive, busca rápida sem acento, validadores
//!   de `criar`/`renomear`/`apagar` e editor de texto com concorrência otimista (`409`);
//! - Upload resumível streaming até `2 GiB` (`/api/v1/uploads/*`) com prevalência absoluta do teto
//!   global (`10%` livres / `< 85%` ocupação → `507`) e relógio fail-closed (`C5-11`);
//! - Parser RFC 9110 de `Range 206` (intervalo único), ETag forte de `fd`, magic bytes nos
//!   primeiros `512 B`, cabeçalhos invariantes, controlador de streams + taxa LRU `O(1)` e
//!   autenticação de mídia por superfície (`C5-12`, `C5-13`);
//! - Prévias seguras: Markdown, SVG, PDF (raster + original + LRU `256 MiB`), HTML estático
//!   (`/previa`), HTML interativo isolado (`HMAC-SHA256` base32 `pv...`, confinamento, estado
//!   opt-in e tabela `CM-21` completa), CSV/Office (LRU `1 GiB` / `30 d`) e evento efêmero
//!   `abrir_arquivo` com taxa `10/min` (`C5-14..C5-17`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c5::versoes::{
    ClassificacaoCaminho, classificar_caminho_relativo, detectar_arquivo_pesado,
    validar_caminho_relativo_c5,
};
use crate::c5::{
    CacheLruBytes, DecisaoTaxaLru, ErroC5, LimitadorTaxaLru, PapelConta, TipoAtor, TipoSinalTexto,
    codificar_base32_rfc4648_minusculo_sem_padding, contem_controle_ou_m73, gerar_token_csprng_hex,
    hmac_sha256, igualdade_tempo_constante, normalizar_nfc_basico, sha256_hex, tipos_sinais_texto,
    validar_id_area,
};
use crate::texto::{codificar_rfc5987, sem_acento_minusculo};

// =========================================================================
// Constantes normativas (C5-04..C5-17)
// =========================================================================

pub const ARVORE_PROFUNDIDADE_MIN: u8 = 1;
pub const ARVORE_PROFUNDIDADE_MAX: u8 = 3;
pub const ARVORE_LIMITE_MIN: usize = 1;
pub const ARVORE_LIMITE_MAX: usize = 3_000;

pub const BUSCA_Q_MIN_CHARS: usize = 2;
pub const BUSCA_Q_MAX_CHARS: usize = 120;
pub const BUSCA_LIMITE_MIN: usize = 1;
pub const BUSCA_LIMITE_MAX: usize = 200;
pub const BUSCA_MAX_NOS_VISITADOS: usize = 50_000;
pub const BUSCA_TIMEOUT_MS: u64 = 2_000;

pub const PASTAS_IGNORADAS_BUSCA: [&str; 8] = [
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    ".next",
    "dist",
    ".turbo",
    "vendor",
];

pub const MODO_ARQUIVO_CRIADO: u32 = 0o660;
pub const MODO_PASTA_CRIADA: u32 = 0o2770;
pub const LIMITE_EDITOR_TEXTO_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

pub const TETO_UPLOAD_DITADO_BYTES: u64 = 15_728_640; // 15 MiB
pub const TETO_UPLOAD_ANEXO_BYTES: u64 = 104_857_600; // 100 MiB
pub const TETO_UPLOAD_DRIVE_BYTES: u64 = 209_715_200; // 200 MiB
pub const TETO_UPLOAD_ARQUIVO_AREA_BYTES: u64 = 2_147_483_648; // 2 GiB
pub const TETO_FATIA_UPLOAD_BYTES: u64 = 8_388_608; // 8 MiB
pub const COTA_SESSOES_UPLOAD_PESSOA: usize = 8;
pub const COTA_BYTES_UPLOAD_PESSOA_PADRAO: u64 = 2_147_483_648; // 2 GiB
pub const COTA_BYTES_UPLOAD_PESSOA_PARALELO: u64 = 4_294_967_296; // 4 GiB
pub const TETO_SESSOES_UPLOAD_GLOBAL: usize = 64;
pub const TETO_OCUPACAO_VOLUME_PCT: u64 = 85;
/// Faixa aceita para o teto de ocupação configurado pela instalação (Leo): o volume dos
/// uploads pode ser o disco inteiro da máquina, que vive acima de 85% por outros motivos, e aí
/// nenhum anexo passaria. Fora da faixa, fica na borda.
pub const TETO_OCUPACAO_VOLUME_PCT_MIN: u64 = 50;
pub const TETO_OCUPACAO_VOLUME_PCT_MAX: u64 = 98;
pub const TETO_RESERVA_LIVRE_VOLUME_PCT: u64 = 10;
pub const TTL_OCIOSIDADE_UPLOAD_S: i64 = 30 * 60; // 30 min
pub const TTL_ABSOLUTO_UPLOAD_S: i64 = 24 * 3_600; // 24 h
pub const BYTES_ENTROPIA_UPLOAD_ID: usize = 16; // 128 bits
pub const CONTENT_TYPE_UPLOAD_FATIA: &str = "application/offset+octet-stream";

pub const TAMANHO_BLOCO_STREAM_BYTES: usize = 65_536; // 64 KiB
pub const TIMEOUT_STREAM_SEM_CONSUMO_S: i64 = 60;
pub const MAX_STREAMS_MIDIA_PESSOA: usize = 8;
pub const MAX_STREAMS_MIDIA_GLOBAL: usize = 48;
pub const LIMITE_REQ_MIN_MIDIA: usize = 600;
pub const JANELA_TAXA_MIDIA_S: i64 = 60;
pub const BYTES_ENTROPIA_MIDIA_ID: usize = 16; // 128 bits

pub const CSP_CONTEUDO: &str = "sandbox; default-src 'none'; frame-ancestors 'none'";
pub const CSP_PREVIA: &str = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";
pub const CSP_PREVIA_ISOLADA: &str = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' blob:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-src 'none'; worker-src 'none'; object-src 'none'; manifest-src 'none'; frame-ancestors 'none'";
pub const CSP_TROCA_E_ESTADO: &str = "default-src 'none'; frame-ancestors 'none'";
pub const PERMISSIONS_POLICY_PREVIA_ISOLADA: &str = "camera=(), microphone=(), geolocation=(), usb=(), serial=(), hid=(), bluetooth=(), payment=(), clipboard-read=()";

pub const LIMITE_MARKDOWN_PREVIA_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const LIMITE_MARKDOWN_NOS_DOM: usize = 20_000;
pub const LIMITE_MARKDOWN_PROFUNDIDADE: usize = 32;

pub const LIMITE_PDF_BYTES: u64 = 209_715_200; // 200 MiB
pub const LIMITE_PDF_PAGINAS: u32 = 2_000;
pub const LIMITE_PDF_PIXELS: u64 = 16_000_000; // 16 MP
pub const PDF_MAX_CONCORRENTES_PESSOA: usize = 1;
pub const PDF_MAX_CONCORRENTES_GLOBAL: usize = 2;
pub const PDF_CACHE_LRU_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const PDF_RLIMIT_AS_BYTES: u64 = 768 * 1024 * 1024; // 768 MiB
pub const PDF_TIMEOUT_S: u64 = 20;
pub const PDF_RLIMIT_NOFILE: u64 = 16;

pub const LIMITE_PREVIA_HTML_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
pub const PREVIA_ISOLADA_SEGREDO_MIN_BYTES: usize = 32; // 256 bits
pub const PREVIA_ISOLADA_TTL_MAX_S: i64 = 12 * 3_600; // 12 h
pub const PREVIA_ISOLADA_OCIOSIDADE_S: i64 = 10 * 60; // 10 min
pub const PREVIA_ISOLADA_ESTADO_MAX_BYTES: usize = 1_048_576; // 1 MiB
pub const PREFIXO_ROTULO_PREVIA_ISOLADA: &str = "pv";

pub const LIMITE_CSV_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const CSV_MAX_LINHAS_POR_PAGINA: usize = 10_000;
pub const CSV_MAX_COLUNAS: usize = 256;
pub const LIMITE_OFFICE_BYTES: u64 = 30 * 1024 * 1024; // 30 MiB
pub const OFFICE_MAX_CONVERSOES_SIMULTANEAS: usize = 1;
pub const OFFICE_MAX_FILA_CONVERSAO: usize = 8;
pub const OFFICE_TIMEOUT_S: u64 = 90;
pub const OFFICE_RLIMIT_AS_BYTES: u64 = 1_073_741_824; // 1 GiB
pub const OFFICE_CACHE_LRU_BYTES: u64 = 1_073_741_824; // 1 GiB
pub const OFFICE_CACHE_TTL_S: i64 = 30 * 86_400; // 30 d

pub const ABRIR_ARQUIVO_LINHA_MIN: u32 = 1;
pub const ABRIR_ARQUIVO_LINHA_MAX: u32 = 1_000_000;
pub const ABRIR_ARQUIVO_TAXA_MAX_POR_MIN: usize = 10;
pub const ABRIR_ARQUIVO_JANELA_S: i64 = 60;

/// Parâmetros de query proibidos por `CM-18` (credenciais/bilhetes jamais podem viajar em URL).
pub const PARAMETROS_PROIBIDOS_QUERY: [&str; 15] = [
    "token",
    "access_token",
    "auth",
    "authorization",
    "bilhete",
    "ticket",
    "chave",
    "api_key",
    "apikey",
    "secret",
    "segredo",
    "session",
    "sessao",
    "jwt",
    "password",
];

// =========================================================================
// 1. Autorização fail-closed (`C5-04`, `C5-46`)
// =========================================================================

/// Escopo de acesso da conta (`W-98` / `C5-04.1.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcessoConta {
    Completo,
    SoApps,
}

/// Escopo do aparelho autenticado (`CM-13` / `C5-04.1.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

/// Papel da pessoa na área (`areas_membros.papel_area`, `C5-04.1.6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelArea {
    Administrador,
    Operador,
    SomenteLeitura,
}

impl PapelArea {
    pub const fn permite_escrita(self) -> bool {
        matches!(self, Self::Administrador | Self::Operador)
    }
}

/// Valor classificado do cabeçalho `Sec-Fetch-Site` (`PS-A5`, `C5-04.1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchSite {
    SameOrigin,
    None,
    SameSite,
    CrossSite,
    Outro,
}

impl FetchSite {
    pub fn parsear_cabecalho(valor: Option<&str>) -> Self {
        match valor.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("same-origin") => Self::SameOrigin,
            Some("none") | None => Self::None,
            Some("same-site") => Self::SameSite,
            Some("cross-site") => Self::CrossSite,
            Some(_) => Self::Outro,
        }
    }

    pub const fn permitido_ps_a5(self) -> bool {
        matches!(self, Self::SameOrigin | Self::None)
    }
}

/// Classe de operação avaliada pela matriz fechada de `C5-04` e `C5-46`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoOperacaoC5 {
    Leitura,
    LeituraConteudoCookie,
    Mutacao,
    Nivel3Administrativa,
}

impl TipoOperacaoC5 {
    pub const fn eh_mutacao(self) -> bool {
        matches!(self, Self::Mutacao | Self::Nivel3Administrativa)
    }
}

/// Contexto completo de autenticação e autorização exigido na ordem fechada de `C5-04.1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextoAutorizacaoC5 {
    pub autenticado: bool,
    pub cookie_legado_ou_auxiliar: bool,
    pub parametro_proibido_na_query: bool,
    pub autenticado_por_cookie: bool,
    pub origem_nativa_com_cookie: bool,
    pub origem_valida: bool,
    pub fetch_site: FetchSite,
    pub tipo_ator: TipoAtor,
    pub papel_conta: PapelConta,
    pub escopo_acesso: EscopoAcessoConta,
    pub escopo_aparelho: EscopoAparelho,
    pub nivel3_confirmado: bool,
    pub papel_area: Option<PapelArea>,
    pub area_arquivada: bool,
    pub autorizado_no_s22: bool,
}

impl ContextoAutorizacaoC5 {
    /// Constrói um contexto humano de administrador com todas as credenciais válidas (útil como base).
    pub fn admin_valido(nivel3_confirmado: bool) -> Self {
        Self {
            autenticado: true,
            cookie_legado_ou_auxiliar: false,
            parametro_proibido_na_query: false,
            autenticado_por_cookie: true,
            origem_nativa_com_cookie: false,
            origem_valida: true,
            fetch_site: FetchSite::SameOrigin,
            tipo_ator: TipoAtor::Pessoa,
            papel_conta: PapelConta::Administrador,
            escopo_acesso: EscopoAcessoConta::Completo,
            escopo_aparelho: EscopoAparelho::Admin,
            nivel3_confirmado,
            papel_area: Some(PapelArea::Administrador),
            area_arquivada: false,
            autorizado_no_s22: true,
        }
    }
}

/// Detecta se qualquer nome de parâmetro de query está na lista proibida `CM-18`.
pub fn contem_parametro_proibido_query(pares: &[(String, String)]) -> bool {
    pares.iter().any(|(k, _)| {
        let low = k.trim().to_ascii_lowercase();
        PARAMETROS_PROIBIDOS_QUERY.contains(&low.as_str())
    })
}

/// Valida os passos 1..7 da ordem fechada de autorização de `C5-04.1` (antes de qualquer lookup
/// de caminho, arquivo ou cache, impedindo oráculos de existência).
pub fn validar_autorizacao_c5(
    ctx: &ContextoAutorizacaoC5,
    operacao: TipoOperacaoC5,
    exige_area: bool,
    exige_no_s22: bool,
) -> Result<(), ErroC5> {
    // Passo 1: Autenticação válida (`CM-3.2`, `CM-11`, `CM-18`).
    if ctx.parametro_proibido_na_query {
        return Err(ErroC5::nao_autenticado(
            "acesso.parametro_proibido",
            "Credenciais ou bilhetes não são permitidos na query string (CM-18).",
        ));
    }
    if ctx.cookie_legado_ou_auxiliar {
        return Err(ErroC5::nao_autenticado(
            "acesso.cookie_obsoleto",
            "Cookies legados (motor_sessao) ou auxiliares (__Secure-motor_midia) são recusados.",
        ));
    }
    if !ctx.autenticado {
        return Err(ErroC5::nao_autenticado(
            "acesso.nao_autenticado",
            "Autenticação obrigatória para acessar este recurso.",
        ));
    }

    // Passo 2: Origem e Fetch Metadata (`C-15`, `CM-17`, `PS-A5`).
    if ctx.origem_nativa_com_cookie {
        return Err(ErroC5::proibido(
            "acesso.origem_negada",
            "Cookie de sessão web não é aceito a partir de origens nativas.",
        ));
    }
    if operacao.eh_mutacao() && !ctx.origem_valida {
        return Err(ErroC5::proibido(
            "acesso.origem_negada",
            "Cabeçalho Origin ausente ou fora de origens_permitidas.",
        ));
    }
    if operacao == TipoOperacaoC5::LeituraConteudoCookie
        && ctx.autenticado_por_cookie
        && !ctx.fetch_site.permitido_ps_a5()
    {
        return Err(ErroC5::proibido(
            "acesso.fetch_metadata_negado",
            "Requisição de conteúdo autenticada por cookie exige Sec-Fetch-Site same-origin ou none (PS-A5).",
        ));
    }

    // Passo 3: Tipo de ator (`S-8`/`S-24`).
    if ctx.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5::proibido(
            "acesso.requer_pessoa",
            "Esta rota exige ator humano (tipo_ator == pessoa).",
        ));
    }

    // Passo 4: Escopo `so_apps` default-deny (`W-98`, `C5-04.1.4`).
    if ctx.escopo_acesso == EscopoAcessoConta::SoApps {
        return Err(ErroC5::proibido(
            "acesso.somente_apps",
            "Conta com escopo so_apps não tem acesso aos subsistemas operacionais.",
        ));
    }

    // Passo 5: Escopo de aparelho (`CM-13`) e Nível 3 administrativo (`CM-27`).
    if operacao.eh_mutacao() && ctx.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5::proibido(
            "acesso.aparelho_somente_leitura",
            "Aparelho em escopo leitura não pode executar mutações (CM-13).",
        ));
    }
    if operacao == TipoOperacaoC5::Nivel3Administrativa
        && (!ctx.papel_conta.eh_administrador()
            || ctx.escopo_aparelho != EscopoAparelho::Admin
            || !ctx.nivel3_confirmado)
    {
        return Err(ErroC5::proibido(
            "acesso.requer_nivel3_admin",
            "Ação exige cumulativamente administrador humano, aparelho admin e confirmação Nível 3 (CM-27).",
        ));
    }

    // Passo 6: Autorização de área (`PS-C1`).
    if exige_area {
        let Some(papel_area) = ctx.papel_area else {
            return Err(ErroC5::proibido(
                "area.sem_acesso",
                "Sem acesso autorizado à área informada.",
            ));
        };
        if operacao.eh_mutacao() {
            if ctx.area_arquivada {
                return Err(ErroC5::proibido(
                    "area.arquivada",
                    "Área arquivada não aceita operações de escrita.",
                ));
            }
            if !papel_area.permite_escrita() {
                return Err(ErroC5::proibido(
                    "area.somente_leitura",
                    "Papel somente_leitura na área não permite mutações.",
                ));
            }
        }
    }

    // Passo 7: Autorização de nó (`S-22`, inclusive para administrador em nó alheio).
    if exige_no_s22 && !ctx.autorizado_no_s22 {
        return Err(ErroC5::proibido(
            "no.nao_autorizado",
            "Pessoa não autorizada (dono/autorizados) no nó de destino (S-22).",
        ));
    }

    Ok(())
}

// =========================================================================
// 2. Validação de raízes de área, caminhos léxicos, symlinks e C5-07
// =========================================================================

/// Caminhos sensíveis adicionais configurados na instalação que não podem ser cadastrados como
/// raiz de área (`C5-05.1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRaizesProibidas {
    #[serde(default)]
    pub pasta_dados_servico: Option<String>,
    #[serde(default)]
    pub pasta_chaves_cofre: Option<String>,
    #[serde(default)]
    pub socket_docker: Option<String>,
    #[serde(default)]
    pub extras_proibidos: Vec<String>,
}

const PREFIXOS_SISTEMA_PROIBIDOS: [&str; 5] = ["/etc", "/root", "/proc", "/sys", "/dev"];
const CAMINHOS_EXATOS_PROIBIDOS: [&str; 2] = ["/", "/home"];
const SOCKETS_DOCKER_PADRAO: [&str; 2] = ["/var/run/docker.sock", "/run/docker.sock"];

pub(crate) fn normalizar_caminho_absoluto_posix(bruto: &str) -> Result<String, ErroC5> {
    if bruto.is_empty()
        || !bruto.starts_with('/')
        || bruto.contains('\0')
        || bruto.contains('\\')
        || contem_controle_ou_m73(bruto)
    {
        return Err(ErroC5::invalido(
            "area.raiz_invalida",
            "Raiz da área deve ser caminho absoluto limpo sem caracteres de controle.",
        ));
    }
    let mut partes: Vec<&str> = Vec::new();
    for seg in bruto.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(ErroC5::invalido(
                "area.raiz_invalida",
                "Raiz da área não pode conter '.' ou '..'.",
            ));
        }
        partes.push(seg);
    }
    if partes.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", partes.join("/")))
    }
}

fn caminhos_sobrepostos(candidato: &str, proibido: &str) -> bool {
    if candidato == proibido {
        return true;
    }
    let pref_proib = if proibido == "/" {
        "/".to_owned()
    } else {
        format!("{proibido}/")
    };
    let pref_cand = if candidato == "/" {
        "/".to_owned()
    } else {
        format!("{candidato}/")
    };
    candidato.starts_with(&pref_proib) || proibido.starts_with(&pref_cand)
}

/// Valida um caminho raiz candidato para cadastro de área (`C5-05.1`): recusa `/`, `/etc`,
/// `/home`, `/root`, `/proc`, `/sys`, `/dev`, pasta de dados do `servico`, pasta de chaves/cofre
/// e socket Docker (inclusive ancestrais que englobem esses caminhos sensíveis).
pub fn validar_raiz_area(
    caminho_raiz: &str,
    cfg: &ConfigRaizesProibidas,
) -> Result<String, ErroC5> {
    let norm = normalizar_caminho_absoluto_posix(caminho_raiz)?;
    let lower = norm.to_ascii_lowercase();

    if CAMINHOS_EXATOS_PROIBIDOS.contains(&lower.as_str()) {
        return Err(ErroC5::invalido(
            "area.raiz_proibida",
            format!("Caminho '{norm}' não pode ser cadastrado como raiz de área."),
        ));
    }
    for pref in PREFIXOS_SISTEMA_PROIBIDOS {
        if lower == pref || lower.starts_with(&format!("{pref}/")) {
            return Err(ErroC5::invalido(
                "area.raiz_proibida",
                format!("Caminho de sistema '{norm}' não pode ser cadastrado como raiz de área."),
            ));
        }
    }
    if lower.ends_with("/docker.sock") || lower.contains("/docker.sock/") {
        return Err(ErroC5::invalido(
            "area.raiz_proibida",
            "Socket do Docker não pode ser exposto como raiz de área.",
        ));
    }

    let mut sensiveis: Vec<&str> = SOCKETS_DOCKER_PADRAO.to_vec();
    if let Some(p) = cfg.pasta_dados_servico.as_deref() {
        sensiveis.push(p);
    }
    if let Some(p) = cfg.pasta_chaves_cofre.as_deref() {
        sensiveis.push(p);
    }
    if let Some(p) = cfg.socket_docker.as_deref() {
        sensiveis.push(p);
    }
    for extra in &cfg.extras_proibidos {
        sensiveis.push(extra.as_str());
    }

    for sens in sensiveis {
        let sens_norm = normalizar_caminho_absoluto_posix(sens)?.to_ascii_lowercase();
        if caminhos_sobrepostos(&lower, &sens_norm) {
            return Err(ErroC5::invalido(
                "area.raiz_proibida",
                format!(
                    "Raiz '{norm}' conflita com diretório de dados sensíveis ou socket protegido."
                ),
            ));
        }
    }

    Ok(norm)
}

fn valor_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contem_sequencia_percent_hex(texto: &str) -> bool {
    let b = texto.as_bytes();
    for idx in 0..b.len() {
        if b[idx] == b'%'
            && b.get(idx + 1).copied().and_then(valor_hex).is_some()
            && b.get(idx + 2).copied().and_then(valor_hex).is_some()
        {
            return true;
        }
    }
    false
}

/// Decodifica `%XX` **exatamente uma vez** (`C5-05.2`), recusando sequências percentuais
/// malformadas, bytes não-UTF-8 e dupla/múltipla codificação (`%25XX`, split-encoding via `%25`,
/// `%2e`, `%2f`, `%5c`, `%00`).
pub fn decodificar_percent_uma_vez(bruto: &str) -> Result<String, ErroC5> {
    let bytes = bruto.as_bytes();
    // Recusa qualquer `%25[0-9a-fA-F]{2}` na entrada bruta (bloqueia dupla/tripla codificação
    // como `%252e`, `%25252e`, `%253a`, `%250a`).
    for idx in 0..bytes.len() {
        if bytes[idx] == b'%'
            && bytes.get(idx + 1) == Some(&b'2')
            && bytes.get(idx + 2) == Some(&b'5')
            && bytes.get(idx + 3).copied().and_then(valor_hex).is_some()
            && bytes.get(idx + 4).copied().and_then(valor_hex).is_some()
        {
            return Err(ErroC5::invalido(
                "arquivo.caminho_invalido",
                "Caminho contém dupla ou múltipla codificação percentual proibida.",
            ));
        }
    }

    let mut saida = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(ErroC5::invalido(
                    "arquivo.caminho_invalido",
                    "Sequência percentual '%XX' incompleta no caminho.",
                ));
            };
            let (Some(v1), Some(v2)) = (valor_hex(h1), valor_hex(h2)) else {
                return Err(ErroC5::invalido(
                    "arquivo.caminho_invalido",
                    "Sequência percentual '%XX' inválida no caminho.",
                ));
            };
            saida.push((v1 << 4) | v2);
            i += 3;
        } else {
            saida.push(bytes[i]);
            i += 1;
        }
    }
    let texto = String::from_utf8(saida).map_err(|_| {
        ErroC5::invalido(
            "arquivo.caminho_invalido",
            "Caminho decodificado não é UTF-8 válido.",
        )
    })?;

    // Bloqueia split-encoding (ex.: `%25%32%35%32%65` -> `%252e`, `%25%33%61` -> `%3a`),
    // mantendo literais legítimos como `desc_50%25.txt` -> `desc_50%.txt`.
    if bruto.to_ascii_lowercase().contains("%25") && contem_sequencia_percent_hex(&texto) {
        return Err(ErroC5::invalido(
            "arquivo.caminho_invalido",
            "Caminho contém dupla ou múltipla codificação percentual proibida.",
        ));
    }

    // Recusa dupla codificação de vetores de escape (%252e, %252f, %255c, %2500 -> %2e, %2f, %5c, %00).
    let low = texto.to_ascii_lowercase();
    if low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00") {
        return Err(ErroC5::invalido(
            "arquivo.caminho_invalido",
            "Caminho contém dupla codificação de escape proibida.",
        ));
    }

    Ok(texto)
}

/// Valida um caminho relativo recebido em query/JSON/evento segundo `C5-05.2`:
/// exatamente 1 decodificação `%XX` seguida de todas as travas léxicas e portáteis.
pub fn validar_caminho_relativo_decodificado(bruto: &str) -> Result<Vec<String>, ErroC5> {
    let decodificado = decodificar_percent_uma_vez(bruto)?;
    validar_caminho_relativo_c5(&decodificado)
}

/// Variante que aceita vazio (`""`) como raiz da área (ex.: `?caminho=` em `GET /arvore`).
pub fn validar_caminho_opcional_decodificado(bruto: &str) -> Result<Option<Vec<String>>, ErroC5> {
    if bruto.is_empty() {
        return Ok(None);
    }
    validar_caminho_relativo_decodificado(bruto).map(Some)
}

/// Escapa nomes não-UTF-8 vindos do disco (`C5-05.3`), devolvendo `(nome_exibivel, abrivavel)`.
/// Nomes inválidos aparecem escapados com `\xHH` e marcados como `abrivavel = false`.
pub fn formatar_nome_disco_utf8(bytes: &[u8]) -> (String, bool) {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return (s.to_owned(), true);
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    let mut resto = bytes;
    while !resto.is_empty() {
        match std::str::from_utf8(resto) {
            Ok(valido) => {
                out.push_str(valido);
                break;
            }
            Err(e) => {
                let valid_up_to = e.valid_up_to();
                if let Some(prefixo) = resto.get(..valid_up_to)
                    && let Ok(s) = std::str::from_utf8(prefixo)
                {
                    out.push_str(s);
                }
                let tam_err = e.error_len().unwrap_or(1);
                let fim = valid_up_to.saturating_add(tam_err).min(resto.len());
                if let Some(ruins) = resto.get(valid_up_to..fim) {
                    for &b in ruins {
                        let _ = write!(out, "\\x{b:02X}");
                    }
                }
                resto = resto.get(fim..).unwrap_or(&[]);
            }
        }
    }
    (out, false)
}

/// Tipo de entrada reportada por `fstat`/`fstatat` (`C5-06.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEntradaFs {
    Regular,
    Pasta,
    Symlink,
    Fifo,
    Socket,
    DispositivoBloco,
    DispositivoCaractere,
}

/// Exige estritamente arquivo regular (`S_ISREG`) para leitura/edição/streaming (`C5-06.4`).
/// FIFO, socket, dispositivos e pasta devolvem `404` sem bloquear; symlink devolve `403`.
pub fn validar_tipo_arquivo_regular(tipo: TipoEntradaFs) -> Result<(), ErroC5> {
    match tipo {
        TipoEntradaFs::Regular => Ok(()),
        TipoEntradaFs::Symlink => Err(ErroC5::proibido(
            "arquivo.symlink_recusado",
            "Links simbólicos nunca são seguidos automaticamente (C5-06.3).",
        )),
        TipoEntradaFs::Pasta
        | TipoEntradaFs::Fifo
        | TipoEntradaFs::Socket
        | TipoEntradaFs::DispositivoBloco
        | TipoEntradaFs::DispositivoCaractere => Err(ErroC5::nao_encontrado(
            "arquivo.nao_encontrado",
            "Recurso não é um arquivo regular acessível.",
        )),
    }
}

/// Padrões adicionais de segurança configurados pelo servidor (`C5-07.1`).
/// A configuração pode apenas **acrescentar** ocultos/trancados; nunca remover itens da lista base.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegrasCaminhoAditivas {
    #[serde(default)]
    pub componentes_ocultos_extras: Vec<String>,
    #[serde(default)]
    pub pastas_trancadas_extras: Vec<String>,
    #[serde(default)]
    pub arquivos_trancados_extras: Vec<String>,
}

fn partes_padrao_aditivo(bruto: &str) -> Vec<String> {
    bruto
        .trim()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| normalizar_nfc_basico(s).to_lowercase())
        .collect()
}

fn contem_subsequencia_componentes(componentes: &[String], padrao: &[String]) -> bool {
    if padrao.is_empty() || padrao.len() > componentes.len() {
        return false;
    }
    componentes.windows(padrao.len()).any(|w| w == padrao)
}

fn termina_com_componentes(componentes: &[String], padrao: &[String]) -> bool {
    if padrao.is_empty() || padrao.len() > componentes.len() {
        return false;
    }
    let inicio = componentes.len() - padrao.len();
    componentes.get(inicio..) == Some(padrao)
}

fn eh_ancestral_de_padrao_multi(componentes: &[String], padrao: &[String]) -> bool {
    if padrao.len() < 2 || componentes.is_empty() {
        return false;
    }
    // Se algum prefixo próprio `padrao[..k]` (1 <= k < padrao.len()) casa com o sufixo de
    // `componentes`, então mover/apagar `componentes` moveria/apagaria o pai de um item protegido.
    for k in 1..padrao.len() {
        if let Some(pref) = padrao.get(..k)
            && termina_com_componentes(componentes, pref)
        {
            return true;
        }
    }
    false
}

/// Classifica um caminho relativo já decodificado aplicando `C5-07` base + regras aditivas
/// do servidor com precedência estrita `OcultoGit > Trancado > ExecucaoAutomatica > Comum`.
pub fn classificar_caminho_com_aditivas(
    caminho_decodificado: &str,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<ClassificacaoCaminho, ErroC5> {
    let base = classificar_caminho_relativo(caminho_decodificado)?;
    let comps = validar_caminho_relativo_c5(caminho_decodificado)?;
    let lower: Vec<String> = comps
        .iter()
        .map(|c| normalizar_nfc_basico(c).to_lowercase())
        .collect();

    if base == ClassificacaoCaminho::OcultoGit {
        return Ok(ClassificacaoCaminho::OcultoGit);
    }
    let oculto_extra = aditivas.componentes_ocultos_extras.iter().any(|p| {
        let partes = partes_padrao_aditivo(p);
        contem_subsequencia_componentes(&lower, &partes)
    });
    if oculto_extra {
        return Ok(ClassificacaoCaminho::OcultoGit);
    }

    if base == ClassificacaoCaminho::Trancado {
        return Ok(ClassificacaoCaminho::Trancado);
    }
    let pasta_trancada_extra = aditivas.pastas_trancadas_extras.iter().any(|p| {
        let partes = partes_padrao_aditivo(p);
        contem_subsequencia_componentes(&lower, &partes)
    });
    let arquivo_trancado_extra = aditivas.arquivos_trancados_extras.iter().any(|p| {
        let partes = partes_padrao_aditivo(p);
        termina_com_componentes(&lower, &partes)
    });
    if pasta_trancada_extra || arquivo_trancado_extra {
        return Ok(ClassificacaoCaminho::Trancado);
    }

    Ok(base)
}

/// Impede bypass de `C5-07` (`PS-A6`/`PS-A7`) via renomear ou apagar pasta-pai de caminhos
/// protegidos de 2+ componentes (`.config` de `.config/gcloud`, `.claude` de
/// `.claude/settings.local.json`, ancestrais de regras aditivas multi-componente e `.github` de
/// `.github/workflows/**`).
fn validar_protecao_ancestral_estrutural(
    ctx: &ContextoAutorizacaoC5,
    componentes: &[String],
    aditivas: &RegrasCaminhoAditivas,
) -> Result<(), ErroC5> {
    let lower: Vec<String> = componentes
        .iter()
        .map(|c| normalizar_nfc_basico(c).to_lowercase())
        .collect();
    let ultimo = lower.last().map(String::as_str).unwrap_or("");

    let ancestral_trancado_base = matches!(ultimo, ".config" | ".claude");
    let ancestral_trancado_aditivo = aditivas
        .pastas_trancadas_extras
        .iter()
        .chain(aditivas.arquivos_trancados_extras.iter())
        .chain(aditivas.componentes_ocultos_extras.iter())
        .any(|p| {
            let partes = partes_padrao_aditivo(p);
            eh_ancestral_de_padrao_multi(&lower, &partes)
        });

    if ancestral_trancado_base || ancestral_trancado_aditivo {
        return Err(ErroC5::proibido(
            "arquivo.caminho_trancado",
            "Pasta ancestral de caminho trancado (C5-07.3) não pode ser renomeada nem apagada.",
        )
        .com_detalhes(json!({
            "registrar_auditoria": true,
            "regra": "C5-07.3",
        })));
    }

    if ultimo == ".github" {
        let n3_ok = ctx.papel_conta.eh_administrador()
            && ctx.tipo_ator == TipoAtor::Pessoa
            && ctx.escopo_aparelho == EscopoAparelho::Admin
            && ctx.nivel3_confirmado;
        if !n3_ok {
            return Err(ErroC5::proibido(
                "arquivo.execucao_automatica_restrita",
                "Renomear ou apagar pasta ancestral de execução automática (.github / PS-A7) exige administrador humano, aparelho admin e confirmação Nível 3.",
            )
            .com_detalhes(json!({
                "registrar_auditoria": true,
                "regra": "C5-07.4",
            })));
        }
    }

    Ok(())
}

/// Avalia erro normativo quando uma operação atravessa um symlink (`C5-06.3`):
/// devolve `404` se o destino apontar para caminho oculto (`C5-07.2`), senão `403 arquivo.symlink_recusado`.
pub fn erro_acesso_symlink(
    destino_rel_se_interno: Option<&str>,
    aditivas: &RegrasCaminhoAditivas,
) -> ErroC5 {
    if let Some(dest) = destino_rel_se_interno
        && let Ok(ClassificacaoCaminho::OcultoGit) =
            classificar_caminho_com_aditivas(dest, aditivas)
    {
        return ErroC5::nao_encontrado(
            "arquivo.nao_encontrado",
            "Arquivo ou pasta não encontrado.",
        );
    }
    ErroC5::proibido(
        "arquivo.symlink_recusado",
        "Links simbólicos não podem ser atravessados automaticamente.",
    )
}

/// Calcula `destino_relativo` exposável na listagem para um symlink (`C5-06.3`).
/// Retorna `Some(destino_rel)` **somente** quando o destino léxico normalizado permanece dentro
/// da mesma área e é classificado como `Comum` (fora de `.git`, trancados e `PS-A7`).
pub fn resolver_destino_relativo_symlink_listagem(
    pasta_do_link_rel: &str,
    alvo_symlink_bruto: &str,
    aditivas: &RegrasCaminhoAditivas,
) -> Option<String> {
    if alvo_symlink_bruto.is_empty()
        || alvo_symlink_bruto.starts_with('/')
        || alvo_symlink_bruto.contains('\\')
        || alvo_symlink_bruto.contains('\0')
        || contem_controle_ou_m73(alvo_symlink_bruto)
    {
        return None;
    }

    let mut pilha: Vec<String> = if pasta_do_link_rel.is_empty() {
        Vec::new()
    } else {
        validar_caminho_relativo_c5(pasta_do_link_rel).ok()?
    };

    for seg in alvo_symlink_bruto.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            pilha.pop()?;
        } else {
            pilha.push(seg.to_owned());
        }
    }
    if pilha.is_empty() {
        return None;
    }
    let normalizado = pilha.join("/");
    let classificacao = classificar_caminho_com_aditivas(&normalizado, aditivas).ok()?;
    if classificacao == ClassificacaoCaminho::Comum {
        Some(normalizado)
    } else {
        None
    }
}

/// Resultado de avaliação completa `C5-04..C5-07` sobre um caminho relativo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisaoAcessoCaminho {
    pub caminho_normalizado: String,
    pub componentes: Vec<String>,
    pub classificacao: ClassificacaoCaminho,
    pub exigiu_nivel3_ps_a7: bool,
}

/// Avalia integralmente `C5-04..C5-07` na ordem fechada:
/// 1. `C5-04` (passos 1..7, antes de inspecionar caminho/disco);
/// 2. Decodificação `%XX` única e validação léxica (`C5-05.2`);
/// 3. Classificação `C5-07` com precedência `OcultoGit (404) > Trancado (403 + auditoria) > PS-A7`.
#[allow(clippy::too_many_arguments)]
pub fn avaliar_acesso_caminho_arquivo(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    caminho_bruto: &str,
    eh_escrita: bool,
    eh_conteudo_cookie: bool,
    eh_upload_arquivo_area: bool,
    permitir_execucao_automatica: bool,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<DecisaoAcessoCaminho, ErroC5> {
    let op_base = if eh_escrita {
        TipoOperacaoC5::Mutacao
    } else if eh_conteudo_cookie {
        TipoOperacaoC5::LeituraConteudoCookie
    } else {
        TipoOperacaoC5::Leitura
    };
    validar_autorizacao_c5(ctx, op_base, true, true)?;
    validar_id_area(area_id)?;

    let componentes = validar_caminho_relativo_decodificado(caminho_bruto)?;
    let caminho_normalizado = componentes.join("/");
    let classificacao = classificar_caminho_com_aditivas(&caminho_normalizado, aditivas)?;

    match classificacao {
        ClassificacaoCaminho::OcultoGit => Err(ErroC5::nao_encontrado(
            "arquivo.nao_encontrado",
            "Arquivo ou pasta não encontrado.",
        )),
        ClassificacaoCaminho::Trancado => Err(ErroC5::proibido(
            "arquivo.caminho_trancado",
            "Caminho trancado por política de segurança (C5-07.3) para todos os papéis.",
        )
        .com_detalhes(json!({
            "registrar_auditoria": true,
            "regra": "C5-07.3",
        }))),
        ClassificacaoCaminho::ExecucaoAutomatica => {
            if !eh_escrita {
                return Ok(DecisaoAcessoCaminho {
                    caminho_normalizado,
                    componentes,
                    classificacao,
                    exigiu_nivel3_ps_a7: false,
                });
            }
            let n3_ok = ctx.papel_conta.eh_administrador()
                && ctx.tipo_ator == TipoAtor::Pessoa
                && ctx.escopo_aparelho == EscopoAparelho::Admin
                && ctx.nivel3_confirmado;
            let flag_upload_ok = !eh_upload_arquivo_area || permitir_execucao_automatica;
            if !n3_ok || !flag_upload_ok {
                return Err(ErroC5::proibido(
                    "arquivo.execucao_automatica_restrita",
                    "Escrita em arquivo de execução automática (PS-A7) exige administrador humano, aparelho admin, confirmação Nível 3 e sinalizador explícito no upload.",
                )
                .com_detalhes(json!({
                    "registrar_auditoria": true,
                    "regra": "C5-07.4",
                })));
            }
            Ok(DecisaoAcessoCaminho {
                caminho_normalizado,
                componentes,
                classificacao,
                exigiu_nivel3_ps_a7: true,
            })
        }
        ClassificacaoCaminho::Comum => Ok(DecisaoAcessoCaminho {
            caminho_normalizado,
            componentes,
            classificacao,
            exigiu_nivel3_ps_a7: false,
        }),
    }
}

// =========================================================================
// 3. Árvore, busca rápida, operações estruturais e editor (C5-08..C5-10)
// =========================================================================

/// Tipo de prévia suportada para um item na árvore (`C5-08.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoPreviaArquivo {
    Texto,
    Markdown,
    Html,
    Imagem,
    Svg,
    Video,
    Audio,
    Pdf,
    Office,
    Binario,
}

/// Tipo de item exibido na árvore (`C5-08.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoItemArvore {
    Pasta,
    Arquivo,
    Link,
}

/// Motivo pelo qual um item está fora das versões automáticas (`C5-08.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoForaVersoes {
    Ignorado,
    Pesado,
}

/// Classifica `(previa, editavel)` pelo nome do arquivo (`C5-08.1`).
pub fn classificar_previa_e_editavel(nome: &str) -> (TipoPreviaArquivo, bool) {
    let lower = nome.to_ascii_lowercase();
    let ext = lower
        .rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| !e.is_empty());

    match ext {
        Some("md" | "markdown" | "mdx") => (TipoPreviaArquivo::Markdown, true),
        Some("html" | "htm") => (TipoPreviaArquivo::Html, true),
        Some("svg") => (TipoPreviaArquivo::Svg, true),
        Some("png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "bmp" | "ico") => {
            (TipoPreviaArquivo::Imagem, false)
        }
        Some("mp4" | "webm" | "mov" | "mkv" | "ogv") => (TipoPreviaArquivo::Video, false),
        Some("mp3" | "m4a" | "aac" | "ogg" | "wav" | "flac" | "weba") => {
            (TipoPreviaArquivo::Audio, false)
        }
        Some("pdf") => (TipoPreviaArquivo::Pdf, false),
        Some("csv" | "tsv") => (TipoPreviaArquivo::Office, true),
        Some("docx" | "odt" | "xlsx" | "ods" | "pptx" | "odp") => {
            (TipoPreviaArquivo::Office, false)
        }
        Some(
            "txt" | "json" | "jsonl" | "yaml" | "yml" | "toml" | "xml" | "css" | "scss" | "less"
            | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "rs" | "py" | "go" | "rb" | "sh"
            | "bash" | "zsh" | "ps1" | "sql" | "ini" | "cfg" | "conf" | "log" | "env" | "example"
            | "sample" | "template" | "dist" | "gitignore" | "dockerfile" | "c" | "h" | "cpp"
            | "hpp" | "java" | "kt" | "swift" | "php" | "lua" | "r" | "tex",
        ) => (TipoPreviaArquivo::Texto, true),
        None if matches!(
            lower.as_str(),
            "readme" | "license" | "makefile" | "dockerfile" | "justfile" | "procfile"
        ) =>
        {
            (TipoPreviaArquivo::Texto, true)
        }
        _ => (TipoPreviaArquivo::Binario, false),
    }
}

/// Comparação natural case-insensitive com números em ordem numérica (`C5-08.1`), sem overflow
/// mesmo em sequências arbitrariamente longas de dígitos.
pub fn comparar_natural_ci(a: &str, b: &str) -> Ordering {
    let mut ia = a.chars().peekable();
    let mut ib = b.chars().peekable();

    loop {
        match (ia.peek().copied(), ib.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let mut da = String::new();
                while let Some(&c) = ia.peek() {
                    if c.is_ascii_digit() {
                        da.push(c);
                        ia.next();
                    } else {
                        break;
                    }
                }
                let mut db = String::new();
                while let Some(&c) = ib.peek() {
                    if c.is_ascii_digit() {
                        db.push(c);
                        ib.next();
                    } else {
                        break;
                    }
                }
                let sa = da.trim_start_matches('0');
                let sb = db.trim_start_matches('0');
                let ord_num = sa
                    .len()
                    .cmp(&sb.len())
                    .then_with(|| sa.cmp(sb))
                    .then_with(|| da.len().cmp(&db.len()));
                if ord_num != Ordering::Equal {
                    return ord_num;
                }
            }
            (Some(_), Some(_)) => {
                let Some(ca) = ia.next() else {
                    break;
                };
                let Some(cb) = ib.next() else {
                    break;
                };
                let la: String = ca.to_lowercase().collect();
                let lb: String = cb.to_lowercase().collect();
                let ord = la.cmp(&lb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
    a.cmp(b)
}

/// Parâmetros validados de `GET /arvore` (`C5-08.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParametrosArvoreValidados {
    pub caminho: String,
    pub profundidade: u8,
    pub limite: usize,
    pub offset: usize,
}

/// Valida os parâmetros de `GET /arvore` (`profundidade` `1..=3`, `limite` `1..=3000`, `cursor`).
pub fn validar_parametros_arvore(
    caminho_bruto: &str,
    profundidade: Option<u8>,
    limite: Option<usize>,
    cursor: Option<&str>,
) -> Result<ParametrosArvoreValidados, ErroC5> {
    let caminho = match validar_caminho_opcional_decodificado(caminho_bruto)? {
        Some(comps) => comps.join("/"),
        None => String::new(),
    };
    let prof = profundidade.unwrap_or(ARVORE_PROFUNDIDADE_MIN);
    if !(ARVORE_PROFUNDIDADE_MIN..=ARVORE_PROFUNDIDADE_MAX).contains(&prof) {
        return Err(ErroC5::invalido(
            "arvore.profundidade_invalida",
            "profundidade deve estar entre 1 e 3.",
        ));
    }
    let lim = limite.unwrap_or(500);
    if !(ARVORE_LIMITE_MIN..=ARVORE_LIMITE_MAX).contains(&lim) {
        return Err(ErroC5::invalido(
            "arvore.limite_invalido",
            "limite da árvore deve estar entre 1 e 3.000.",
        ));
    }
    let offset = match cursor.map(str::trim).filter(|s| !s.is_empty()) {
        None => 0usize,
        Some(c) => c.parse::<usize>().map_err(|_| {
            ErroC5::invalido("arvore.cursor_invalido", "Cursor de paginação inválido.")
        })?,
    };
    Ok(ParametrosArvoreValidados {
        caminho,
        profundidade: prof,
        limite: lim,
        offset,
    })
}

/// Entrada bruta observada em disco para projeção na árvore (`C5-08.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaDiscoArvore {
    pub nome_bytes: Vec<u8>,
    pub caminho_rel: String,
    pub tipo: TipoItemArvore,
    pub tamanho: Option<u64>,
    pub modificado_em: Option<i64>,
    pub gitignored: bool,
    pub tem_repo_proprio: bool,
    pub montagem_externa: bool,
    pub destino_symlink_bruto: Option<String>,
}

/// Item sanitizado devolvido por `GET /arvore` (`C5-08.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemArvore {
    pub nome: String,
    pub caminho: String,
    pub tipo: TipoItemArvore,
    pub abrivavel: bool,
    pub trancado: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tamanho: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modificado_em: Option<i64>,
    pub fora_versoes: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motivo_fora_versoes: Option<MotivoForaVersoes>,
    pub tem_repo_proprio: bool,
    pub montagem_externa: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destino_relativo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previa: Option<TipoPreviaArquivo>,
    pub editavel: bool,
    pub anomalia_unicode: bool,
}

/// Resposta projetada de `GET /arvore` (`C5-08.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaArvore {
    pub area: String,
    pub caminho: String,
    pub itens: Vec<ItemArvore>,
    pub truncado: bool,
    pub total_parcial: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proximo_cursor: Option<String>,
}

/// Classifica uma entrada de disco para projeção da árvore sem abortar em nomes não-portáteis ou
/// não-UTF-8 e **nunca** fazendo fail-open para `Comum`:
/// - Qualquer segmento `.git` (ou oculto extra) -> `OcultoGit` (ocultado da listagem);
/// - Qualquer erro residual de validação léxica ou nome não-UTF-8 -> `Trancado` (fail-closed, sem
///   expor `tamanho`, `modificado_em` nem `previa`).
fn classificar_entrada_arvore_fail_closed(
    caminho_rel: &str,
    nome_escapado: &str,
    utf8_valido: bool,
    aditivas: &RegrasCaminhoAditivas,
) -> ClassificacaoCaminho {
    if utf8_valido && let Ok(c) = classificar_caminho_com_aditivas(caminho_rel, aditivas) {
        return c;
    }

    let mut segs: Vec<String> = caminho_rel
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| normalizar_nfc_basico(s).to_lowercase())
        .collect();
    let nome_norm = normalizar_nfc_basico(nome_escapado).to_lowercase();
    if segs.last().map(String::as_str) != Some(nome_norm.as_str()) {
        segs.push(nome_norm);
    }

    if segs.iter().any(|s| s == ".git")
        || aditivas.componentes_ocultos_extras.iter().any(|p| {
            let partes = partes_padrao_aditivo(p);
            contem_subsequencia_componentes(&segs, &partes)
        })
    {
        return ClassificacaoCaminho::OcultoGit;
    }

    // Fail-closed: entrada com nome não-portátil ou não-UTF-8 nunca cai em `Comum`.
    ClassificacaoCaminho::Trancado
}

/// Projeta entradas brutas da pasta numa resposta de `GET /arvore` (`C5-08.1`):
/// oculta `.git`, sanitiza trancados (sem tamanho/modificado/prévia), ordena pastas antes de
/// arquivos em ordem natural case-insensitive e aplica teto de `3.000` itens + cursor.
pub fn projetar_arvore_pasta(
    area_id: &str,
    params: &ParametrosArvoreValidados,
    entradas: &[EntradaDiscoArvore],
    extensoes_pesadas_extras: &[String],
    aditivas: &RegrasCaminhoAditivas,
) -> Result<RespostaArvore, ErroC5> {
    validar_id_area(area_id)?;
    let mut projetados: Vec<ItemArvore> = Vec::new();

    for ent in entradas {
        let (nome, utf8_valido) = formatar_nome_disco_utf8(&ent.nome_bytes);
        let classificacao =
            classificar_entrada_arvore_fail_closed(&ent.caminho_rel, &nome, utf8_valido, aditivas);

        if classificacao == ClassificacaoCaminho::OcultoGit {
            continue;
        }

        let trancado = classificacao == ClassificacaoCaminho::Trancado;
        let anomalia_unicode = !tipos_sinais_texto(&nome).is_empty();

        if trancado {
            projetados.push(ItemArvore {
                nome,
                caminho: ent.caminho_rel.clone(),
                tipo: ent.tipo,
                abrivavel: false,
                trancado: true,
                tamanho: None,
                modificado_em: None,
                fora_versoes: true,
                motivo_fora_versoes: Some(MotivoForaVersoes::Ignorado),
                tem_repo_proprio: false,
                montagem_externa: ent.montagem_externa,
                destino_relativo: None,
                previa: None,
                editavel: false,
                anomalia_unicode,
            });
            continue;
        }

        let pesado = ent.tipo == TipoItemArvore::Arquivo
            && detectar_arquivo_pesado(
                &ent.caminho_rel,
                ent.tamanho.unwrap_or(0),
                extensoes_pesadas_extras,
            )
            .is_some();
        let (fora_versoes, motivo_fora_versoes) = if pesado {
            (true, Some(MotivoForaVersoes::Pesado))
        } else if ent.gitignored {
            (true, Some(MotivoForaVersoes::Ignorado))
        } else {
            (false, None)
        };

        let pasta_pai_link = ent.caminho_rel.rsplit_once('/').map_or("", |(d, _)| d);
        let destino_relativo = if ent.tipo == TipoItemArvore::Link {
            ent.destino_symlink_bruto.as_deref().and_then(|alvo| {
                resolver_destino_relativo_symlink_listagem(pasta_pai_link, alvo, aditivas)
            })
        } else {
            None
        };

        let (previa, editavel) = match ent.tipo {
            TipoItemArvore::Arquivo if utf8_valido => {
                let (p, e) = classificar_previa_e_editavel(&nome);
                (Some(p), e)
            }
            TipoItemArvore::Arquivo => (Some(TipoPreviaArquivo::Binario), false),
            TipoItemArvore::Pasta | TipoItemArvore::Link => (None, false),
        };

        projetados.push(ItemArvore {
            nome,
            caminho: ent.caminho_rel.clone(),
            tipo: ent.tipo,
            abrivavel: utf8_valido,
            trancado: false,
            tamanho: ent.tamanho,
            modificado_em: ent.modificado_em,
            fora_versoes,
            motivo_fora_versoes,
            tem_repo_proprio: ent.tem_repo_proprio,
            montagem_externa: ent.montagem_externa,
            destino_relativo,
            previa,
            editavel,
            anomalia_unicode,
        });
    }

    // Pastas primeiro, depois arquivos e links; ordem natural case-insensitive.
    projetados.sort_by(|a, b| {
        let ord_tipo = |t: TipoItemArvore| match t {
            TipoItemArvore::Pasta => 0u8,
            TipoItemArvore::Arquivo | TipoItemArvore::Link => 1u8,
        };
        ord_tipo(a.tipo)
            .cmp(&ord_tipo(b.tipo))
            .then_with(|| comparar_natural_ci(&a.nome, &b.nome))
    });

    let total_disponivel = projetados.len();
    let truncado_teto_pasta = total_disponivel > ARVORE_LIMITE_MAX;
    if truncado_teto_pasta {
        projetados.truncate(ARVORE_LIMITE_MAX);
    }

    let inicio = params.offset.min(projetados.len());
    let fim = inicio.saturating_add(params.limite).min(projetados.len());
    let pagina: Vec<ItemArvore> = projetados
        .get(inicio..fim)
        .map(|s| s.to_vec())
        .unwrap_or_default();
    let tem_mais = fim < projetados.len();
    let truncado = truncado_teto_pasta || tem_mais;
    let proximo_cursor = if tem_mais {
        Some(fim.to_string())
    } else {
        None
    };

    Ok(RespostaArvore {
        area: area_id.to_owned(),
        caminho: params.caminho.clone(),
        itens: pagina,
        truncado,
        total_parcial: total_disponivel.min(ARVORE_LIMITE_MAX),
        proximo_cursor,
    })
}

/// Consulta validada para `GET /buscar` (`C5-08.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsultaBuscaValidada {
    pub q_original: String,
    pub palavras_norm: Vec<String>,
    pub limite: usize,
}

/// Valida `q` (`2..=120` chars UTF-8) e `limite` (`1..=200`) de `GET /buscar` (`C5-08.2`).
pub fn validar_consulta_busca(
    q: &str,
    limite: Option<usize>,
) -> Result<ConsultaBuscaValidada, ErroC5> {
    let trimmed = q.trim();
    let qtd_chars = trimmed.chars().count();
    if !(BUSCA_Q_MIN_CHARS..=BUSCA_Q_MAX_CHARS).contains(&qtd_chars) {
        return Err(ErroC5::invalido(
            "busca.termo_invalido",
            "Termo de busca deve ter entre 2 e 120 caracteres.",
        ));
    }
    if contem_controle_ou_m73(trimmed) {
        return Err(ErroC5::invalido(
            "busca.termo_invalido",
            "Termo de busca contém caracteres de controle ou anomalias Unicode proibidas.",
        ));
    }
    let palavras_norm: Vec<String> = sem_acento_minusculo(trimmed)
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if palavras_norm.is_empty() {
        return Err(ErroC5::invalido(
            "busca.termo_invalido",
            "Termo de busca não pode ser vazio.",
        ));
    }
    let lim = limite.unwrap_or(50);
    if !(BUSCA_LIMITE_MIN..=BUSCA_LIMITE_MAX).contains(&lim) {
        return Err(ErroC5::invalido(
            "busca.limite_invalido",
            "limite de busca deve estar entre 1 e 200.",
        ));
    }
    Ok(ConsultaBuscaValidada {
        q_original: trimmed.to_owned(),
        palavras_norm,
        limite: lim,
    })
}

/// Retorna `true` se o diretório ou entrada deve ser pulado automaticamente na busca (`C5-08.2`):
/// `.git`, caminhos trancados (`C5-07.3`), montagem externa e diretórios pesados de dependências.
pub fn entrada_deve_ser_pulada_na_busca(
    caminho_rel: &str,
    montagem_externa: bool,
    aditivas: &RegrasCaminhoAditivas,
) -> bool {
    if montagem_externa {
        return true;
    }
    let Ok(classificacao) = classificar_caminho_com_aditivas(caminho_rel, aditivas) else {
        return true;
    };
    if matches!(
        classificacao,
        ClassificacaoCaminho::OcultoGit | ClassificacaoCaminho::Trancado
    ) {
        return true;
    }
    caminho_rel.split('/').any(|seg| {
        let low = seg.to_ascii_lowercase();
        PASTAS_IGNORADAS_BUSCA.contains(&low.as_str())
    })
}

/// Entrada candidata para execução pura da busca (`C5-08.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaCandidataBusca {
    pub caminho_rel: String,
    pub tipo: TipoItemArvore,
    pub montagem_externa: bool,
}

/// Resultado de `GET /buscar` (`C5-08.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaBuscaArquivos {
    pub itens: Vec<String>,
    pub truncado: bool,
    pub nos_visitados: usize,
    pub estorou_tempo: bool,
}

/// Executa busca multi-palavra sem acento em qualquer ordem respeitando exclusões (`C5-08.2`),
/// teto de `50.000` nós visitados e timeout rígido de `2 s`.
pub fn executar_busca_arquivos(
    consulta: &ConsultaBuscaValidada,
    candidatos: &[EntradaCandidataBusca],
    tempo_decorrido_ms: u64,
    aditivas: &RegrasCaminhoAditivas,
) -> RespostaBuscaArquivos {
    let mut itens = Vec::new();
    let mut nos_visitados = 0usize;
    let mut truncado = false;
    let estorou_tempo = tempo_decorrido_ms >= BUSCA_TIMEOUT_MS;

    if estorou_tempo {
        return RespostaBuscaArquivos {
            itens,
            truncado: true,
            nos_visitados: 0,
            estorou_tempo: true,
        };
    }

    for cand in candidatos {
        if nos_visitados >= BUSCA_MAX_NOS_VISITADOS {
            truncado = true;
            break;
        }
        nos_visitados = nos_visitados.saturating_add(1);

        if entrada_deve_ser_pulada_na_busca(&cand.caminho_rel, cand.montagem_externa, aditivas) {
            continue;
        }
        let norm = sem_acento_minusculo(&cand.caminho_rel);
        if consulta
            .palavras_norm
            .iter()
            .all(|palavra| norm.contains(palavra.as_str()))
        {
            if itens.len() >= consulta.limite {
                truncado = true;
                break;
            }
            itens.push(cand.caminho_rel.clone());
        }
    }

    RespostaBuscaArquivos {
        itens,
        truncado,
        nos_visitados,
        estorou_tempo: false,
    }
}

/// Tipo de item a criar em `POST /criar` (`C5-09.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoCriacaoItem {
    Arquivo,
    Pasta,
}

/// Plano validado de criação (`C5-09.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoCriarItem {
    pub caminho: String,
    pub tipo: TipoCriacaoItem,
    pub modo_unix: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag_inicial: Option<String>,
    pub acionar_versao_auto: bool,
}

/// Valida `POST /api/v1/areas/{area}/arquivos/criar` (`C5-09.1`).
pub fn validar_criar_item(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    caminho_bruto: &str,
    tipo: TipoCriacaoItem,
    conteudo: Option<&[u8]>,
    ja_existe: bool,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<PlanoCriarItem, ErroC5> {
    let dec = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        caminho_bruto,
        true,
        false,
        false,
        true,
        aditivas,
    )?;
    if ja_existe {
        return Err(ErroC5::conflito(
            "arquivo.ja_existe",
            format!("Já existe um item em '{}'.", dec.caminho_normalizado),
        ));
    }
    let (modo_unix, etag_inicial) = match tipo {
        TipoCriacaoItem::Arquivo => {
            let bytes = conteudo.unwrap_or(&[]);
            if bytes.len() > LIMITE_EDITOR_TEXTO_BYTES {
                return Err(ErroC5::grande_demais(
                    "arquivo.grande_demais",
                    "Conteúdo inicial excede 4 MiB; utilize upload resumível.",
                ));
            }
            (MODO_ARQUIVO_CRIADO, Some(calcular_etag_texto_sha256(bytes)))
        }
        TipoCriacaoItem::Pasta => {
            if conteudo.is_some_and(|c| !c.is_empty()) {
                return Err(ErroC5::invalido(
                    "arquivo.conteudo_em_pasta",
                    "Criação de pasta não aceita conteúdo binário/textual.",
                ));
            }
            (MODO_PASTA_CRIADA, None)
        }
    };
    Ok(PlanoCriarItem {
        caminho: dec.caminho_normalizado,
        tipo,
        modo_unix,
        etag_inicial,
        acionar_versao_auto: true,
    })
}

/// Plano validado de renomeação (`C5-09.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoRenomearItem {
    pub origem: String,
    pub destino: String,
    pub usar_rename_noreplace: bool,
    pub acionar_versao_auto: bool,
}

/// Valida `POST /api/v1/areas/{area}/arquivos/renomear` (`C5-09.2`).
pub fn validar_renomear_item(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    origem_bruta: &str,
    destino_bruto: &str,
    destino_ja_existe: bool,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<PlanoRenomearItem, ErroC5> {
    let dec_orig = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        origem_bruta,
        true,
        false,
        false,
        true,
        aditivas,
    )?;
    let dec_dest = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        destino_bruto,
        true,
        false,
        false,
        true,
        aditivas,
    )?;
    validar_protecao_ancestral_estrutural(ctx, &dec_orig.componentes, aditivas)?;
    validar_protecao_ancestral_estrutural(ctx, &dec_dest.componentes, aditivas)?;
    if dec_orig.caminho_normalizado == dec_dest.caminho_normalizado {
        return Err(ErroC5::invalido(
            "arquivo.mesmo_caminho",
            "Origem e destino da renomeação não podem ser idênticos.",
        ));
    }
    if dec_dest
        .caminho_normalizado
        .starts_with(&format!("{}/", dec_orig.caminho_normalizado))
    {
        return Err(ErroC5::invalido(
            "arquivo.destino_descendente",
            "Não é permitido mover uma pasta para dentro dela mesma.",
        ));
    }
    if destino_ja_existe {
        return Err(ErroC5::conflito(
            "arquivo.ja_existe",
            format!("Destino '{}' já existe.", dec_dest.caminho_normalizado),
        ));
    }
    Ok(PlanoRenomearItem {
        origem: dec_orig.caminho_normalizado,
        destino: dec_dest.caminho_normalizado,
        usar_rename_noreplace: true,
        acionar_versao_auto: true,
    })
}

/// Plano validado de exclusão (`C5-09.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoApagarItem {
    pub caminho: String,
    pub recursivo: bool,
    pub recuperavel_por_versao: bool,
    pub acionar_versao_auto: bool,
}

/// Valida `DELETE /api/v1/areas/{area}/arquivos/item` (`C5-09.3`):
/// nunca apaga raiz, `.git` ou trancado; pasta não vazia exige `recursivo: true` + `confirmacao: true`.
#[allow(clippy::too_many_arguments)]
pub fn validar_apagar_item(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    caminho_bruto: &str,
    eh_pasta: bool,
    pasta_vazia: bool,
    recursivo: bool,
    confirmacao: bool,
    fora_versoes: bool,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<PlanoApagarItem, ErroC5> {
    validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, true, true)?;
    validar_id_area(area_id)?;
    if caminho_bruto.trim().is_empty() {
        return Err(ErroC5::proibido(
            "arquivo.raiz_protegida",
            "A raiz da área não pode ser apagada.",
        ));
    }
    let dec = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        caminho_bruto,
        true,
        false,
        false,
        true,
        aditivas,
    )?;
    validar_protecao_ancestral_estrutural(ctx, &dec.componentes, aditivas)?;
    if eh_pasta && !pasta_vazia && (!recursivo || !confirmacao) {
        return Err(ErroC5::conflito(
            "arquivo.pasta_nao_vazia",
            "Excluir pasta não vazia exige recursivo=true e confirmacao=true.",
        ));
    }
    Ok(PlanoApagarItem {
        caminho: dec.caminho_normalizado,
        recursivo: eh_pasta && recursivo,
        recuperavel_por_versao: !fora_versoes,
        acionar_versao_auto: !fora_versoes,
    })
}

/// Calcula o ETag forte criptográfico do editor (`"sha256:<64hex>"`, `C5-10.1`).
pub fn calcular_etag_texto_sha256(bytes: &[u8]) -> String {
    format!("\"sha256:{}\"", sha256_hex(bytes))
}

/// Resposta validada de `GET /texto` (`C5-10.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RespostaLeituraTexto {
    pub caminho: String,
    pub tamanho: usize,
    pub modificado_em: i64,
    pub etag: String,
    pub mime: String,
    pub conteudo: String,
    pub anomalia_unicode: bool,
    pub sinais_texto: Vec<TipoSinalTexto>,
}

/// Valida e prepara `GET /api/v1/areas/{area}/arquivos/texto` (`C5-10.1`):
/// teto `4 MiB` (`413`), UTF-8 estrito sem byte nulo (`415`), ETag `"sha256:<64hex>"` e `M-73`.
pub fn preparar_leitura_texto(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    caminho_bruto: &str,
    bytes: &[u8],
    modificado_em: i64,
    mime: &str,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<RespostaLeituraTexto, ErroC5> {
    let dec = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        caminho_bruto,
        false,
        true,
        false,
        false,
        aditivas,
    )?;
    if bytes.len() > LIMITE_EDITOR_TEXTO_BYTES {
        return Err(ErroC5::grande_demais(
            "arquivo.grande_demais",
            "Arquivo excede o teto de 4 MiB do editor de texto.",
        ));
    }
    if bytes.contains(&0u8) {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "arquivo.binario_nao_editavel",
            "Arquivo contém byte nulo e não é editável como texto.",
        ));
    }
    let conteudo = std::str::from_utf8(bytes)
        .map_err(|_| {
            ErroC5::tipo_midia_nao_suportado(
                "arquivo.binario_nao_editavel",
                "Arquivo não é UTF-8 válido e não é editável como texto.",
            )
        })?
        .to_owned();
    let etag = calcular_etag_texto_sha256(bytes);
    let sinais_texto = tipos_sinais_texto(&conteudo);
    let anomalia_unicode = !sinais_texto.is_empty();

    Ok(RespostaLeituraTexto {
        caminho: dec.caminho_normalizado,
        tamanho: bytes.len(),
        modificado_em,
        etag,
        mime: mime.to_owned(),
        conteudo,
        anomalia_unicode,
        sinais_texto,
    })
}

/// Plano atômico de escrita de `PUT /conteudo` (`C5-10.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoEscritaTexto {
    pub caminho: String,
    pub nome_temporario: String,
    pub novo_etag: String,
    pub novo_tamanho: usize,
    pub sinais_texto: Vec<TipoSinalTexto>,
    pub acionar_versao_auto: bool,
}

/// Valida `PUT /api/v1/areas/{area}/arquivos/conteudo` com concorrência otimista (`C5-10.2`):
/// exige `etag_base`/`If-Match` (`400`), compara em tempo constante com disco (`409 arquivo.conflito_versao`
/// com `detalhes.etag_atual` sem alterar disco) e gera temporário `.orq-tmp-<16hex>`.
#[allow(clippy::too_many_arguments)]
pub fn validar_escrita_texto(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    caminho_bruto: &str,
    novo_conteudo: &str,
    etag_base_ou_if_match: Option<&str>,
    bytes_atuais_disco: &[u8],
    modificado_em_atual: i64,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<PlanoEscritaTexto, ErroC5> {
    let dec = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        caminho_bruto,
        true,
        false,
        false,
        true,
        aditivas,
    )?;
    let novos_bytes = novo_conteudo.as_bytes();
    if novos_bytes.len() > LIMITE_EDITOR_TEXTO_BYTES {
        return Err(ErroC5::grande_demais(
            "arquivo.grande_demais",
            "Conteúdo enviado excede o teto de 4 MiB do editor.",
        ));
    }
    if novos_bytes.contains(&0u8) {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "arquivo.binario_nao_editavel",
            "Conteúdo textual não pode conter byte nulo.",
        ));
    }
    let Some(etag_enviado) = etag_base_ou_if_match
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(ErroC5::invalido(
            "arquivo.etag_obrigatorio",
            "Cabeçalho If-Match ou campo etag_base é obrigatório para salvar.",
        ));
    };

    let etag_atual = calcular_etag_texto_sha256(bytes_atuais_disco);
    if !igualdade_tempo_constante(etag_enviado.as_bytes(), etag_atual.as_bytes()) {
        return Err(ErroC5::novo(
            409,
            "arquivo.conflito_versao",
            "O arquivo foi alterado em disco desde a última leitura; seu rascunho foi preservado.",
            true,
        )
        .com_detalhes(json!({
            "etag_atual": etag_atual,
            "tamanho_atual": bytes_atuais_disco.len(),
            "modificado_em_atual": modificado_em_atual,
        })));
    }

    let sufixo_tmp = gerar_token_csprng_hex(8)?; // 16 hex chars
    Ok(PlanoEscritaTexto {
        caminho: dec.caminho_normalizado,
        nome_temporario: format!(".orq-tmp-{sufixo_tmp}"),
        novo_etag: calcular_etag_texto_sha256(novos_bytes),
        novo_tamanho: novos_bytes.len(),
        sinais_texto: tipos_sinais_texto(novo_conteudo),
        acionar_versao_auto: true,
    })
}

// =========================================================================
// 4. Upload resumível em streaming até 2 GiB (`C5-11`, `CM-32`)
// =========================================================================

/// Destinos fechados de `/api/v1/uploads/*` (`C5-11.3`, `CM-32.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoUpload {
    Ditado,
    Anexo,
    Drive,
    ArquivoArea,
}

impl DestinoUpload {
    pub const fn teto_bytes(self, teto_drive_custom: Option<u64>) -> u64 {
        match self {
            Self::Ditado => TETO_UPLOAD_DITADO_BYTES,
            Self::Anexo => TETO_UPLOAD_ANEXO_BYTES,
            Self::Drive => match teto_drive_custom {
                Some(v) if v > 0 && v <= TETO_UPLOAD_DRIVE_BYTES => v,
                _ => TETO_UPLOAD_DRIVE_BYTES,
            },
            Self::ArquivoArea => TETO_UPLOAD_ARQUIVO_AREA_BYTES,
        }
    }
}

/// Política de conflito na conclusão de upload (`C5-11.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaConflitoUpload {
    #[default]
    Falhar,
    Substituir,
    ManterAmbos,
    Pular,
}

/// Estado persistido da sessão em `uploads_sessoes` (`C5-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoSessaoUpload {
    Aberta,
    Concluida,
    Cancelada,
    Expirada,
}

/// Retrato atual do volume de destino para imposição do teto global (`C5-11.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoVolumeUpload {
    pub capacidade_total_bytes: u64,
    pub usado_atual_bytes: u64,
    pub reservado_global_bytes: u64,
    pub sessoes_globais_ativas: usize,
}

/// Retrato da cota atual da pessoa (`C5-11.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoCotaPessoaUpload {
    pub sessoes_ativas: usize,
    pub reservado_bytes: u64,
    pub dois_paralelos_habilitados: bool,
}

/// Pedido de abertura `POST /api/v1/uploads` (`C5-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoInicioUpload {
    pub pessoa: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aparelho_id: Option<String>,
    pub destino: DestinoUpload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caminho_rel: Option<String>,
    pub mime: String,
    pub tamanho_bytes: u64,
    #[serde(default)]
    pub politica_conflito: PoliticaConflitoUpload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_esperado: Option<String>,
    #[serde(default)]
    pub permitir_execucao_automatica: bool,
}

/// Sessão ativa de upload resumível (`uploads_sessoes`, `C5-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessaoUpload {
    pub upload_id: String,
    pub pessoa: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aparelho_id: Option<String>,
    pub destino: DestinoUpload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub area_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caminho_rel: Option<String>,
    pub mime: String,
    pub tamanho_bytes: u64,
    pub offset_bytes: u64,
    pub politica_conflito: PoliticaConflitoUpload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_esperado: Option<String>,
    pub estado: EstadoSessaoUpload,
    pub criado_em_s: i64,
    pub ultimo_patch_em_s: i64,
    pub expira_em_s: i64,
}

fn validar_sha256_hex_opcional(opt: Option<&str>) -> Result<Option<String>, ErroC5> {
    let Some(s) = opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ErroC5::invalido(
            "upload.sha256_invalido",
            "sha256_esperado deve conter exatamente 64 dígitos hexadecimais.",
        ));
    }
    Ok(Some(s.to_ascii_lowercase()))
}

/// Inicia uma sessão de upload resumível (`POST /api/v1/uploads`, `C5-11`):
/// - Valida `C5-04..C5-07` e bloqueia por padrão segmentos iniciados por `.` em `arquivo_area`
///   (exceção estrita apenas para `C5-07.4` com todas as 5 travas);
/// - Valida teto global de espaço livre (`10%` livres / `< 85%` ocupação → `507`) **sempre
///   prevalecendo** sobre a cota individual (inclusive 2 paralelos = `4 GiB`);
/// - Emite `upload_id` CSPRNG `>= 128 bits`.
#[allow(clippy::too_many_arguments)]
pub fn iniciar_sessao_upload(
    ctx: &ContextoAutorizacaoC5,
    pedido: &PedidoInicioUpload,
    volume: &EstadoVolumeUpload,
    cota_pessoa: &EstadoCotaPessoaUpload,
    teto_drive_custom: Option<u64>,
    agora_s: i64,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<SessaoUpload, ErroC5> {
    iniciar_sessao_upload_com_teto(
        ctx,
        pedido,
        volume,
        cota_pessoa,
        teto_drive_custom,
        agora_s,
        aditivas,
        TETO_OCUPACAO_VOLUME_PCT,
    )
}

/// [`iniciar_sessao_upload`] com o teto de ocupação do volume da instalação (Leo,
/// `[limites] uploads_ocupacao_max_pct`), limitado a
/// [`TETO_OCUPACAO_VOLUME_PCT_MIN`]..=[`TETO_OCUPACAO_VOLUME_PCT_MAX`]. O teto de 10% do livre
/// por reserva não muda.
#[allow(clippy::too_many_arguments)]
pub fn iniciar_sessao_upload_com_teto(
    ctx: &ContextoAutorizacaoC5,
    pedido: &PedidoInicioUpload,
    volume: &EstadoVolumeUpload,
    cota_pessoa: &EstadoCotaPessoaUpload,
    teto_drive_custom: Option<u64>,
    agora_s: i64,
    aditivas: &RegrasCaminhoAditivas,
    teto_ocupacao_pct: u64,
) -> Result<SessaoUpload, ErroC5> {
    let teto_ocupacao_pct =
        teto_ocupacao_pct.clamp(TETO_OCUPACAO_VOLUME_PCT_MIN, TETO_OCUPACAO_VOLUME_PCT_MAX);
    let exige_area = pedido.destino == DestinoUpload::ArquivoArea;
    validar_autorizacao_c5(ctx, TipoOperacaoC5::Mutacao, exige_area, exige_area)?;

    if pedido.pessoa.trim().is_empty() {
        return Err(ErroC5::invalido(
            "upload.pessoa_invalida",
            "Titular do upload não pode ser vazio.",
        ));
    }
    if pedido.mime.trim().is_empty() || contem_controle_ou_m73(&pedido.mime) {
        return Err(ErroC5::invalido(
            "upload.mime_invalido",
            "Tipo MIME do upload inválido.",
        ));
    }
    if pedido.tamanho_bytes == 0 {
        return Err(ErroC5::invalido(
            "upload.tamanho_invalido",
            "tamanho_bytes deve ser maior que zero.",
        ));
    }
    let teto_dest = pedido.destino.teto_bytes(teto_drive_custom);
    if pedido.tamanho_bytes > teto_dest {
        return Err(ErroC5::grande_demais(
            "upload.grande_demais",
            format!("Tamanho excede o teto de {teto_dest} bytes para este destino."),
        ));
    }
    let sha256_esperado = validar_sha256_hex_opcional(pedido.sha256_esperado.as_deref())?;

    let (area_norm, caminho_norm) = if pedido.destino == DestinoUpload::ArquivoArea {
        let Some(area) = pedido.area_id.as_deref() else {
            return Err(ErroC5::invalido(
                "upload.area_obrigatoria",
                "area_id é obrigatório para uploads de arquivo_area.",
            ));
        };
        let Some(caminho_bruto) = pedido.caminho_rel.as_deref() else {
            return Err(ErroC5::invalido(
                "upload.caminho_obrigatorio",
                "caminho_rel é obrigatório para uploads de arquivo_area.",
            ));
        };
        let dec = avaliar_acesso_caminho_arquivo(
            ctx,
            area,
            caminho_bruto,
            true,
            false,
            true,
            pedido.permitir_execucao_automatica,
            aditivas,
        )?;

        // C5-11.4: recusa por padrão segmentos iniciados por `.` em `arquivo_area`, salvo exceção
        // estrita `C5-07.4` (já validada pelas 5 travas acima).
        let tem_segmento_ponto = dec.componentes.iter().any(|s| s.starts_with('.'));
        if tem_segmento_ponto && dec.classificacao != ClassificacaoCaminho::ExecucaoAutomatica {
            return Err(ErroC5::invalido(
                "upload.segmento_oculto_recusado",
                "Uploads em arquivo_area recusam segmentos iniciados por '.' por padrão (C5-11.4).",
            ));
        }

        (Some(area.to_owned()), Some(dec.caminho_normalizado))
    } else {
        (pedido.area_id.clone(), pedido.caminho_rel.clone())
    };

    // Teto global do volume SEMPRE prevalece sobre a cota individual (inclusive 4 GiB de 2 paralelos).
    if volume.capacidade_total_bytes == 0 {
        return Err(ErroC5::espaco_insuficiente(
            "armazenamento.espaco_insuficiente",
            "Volume de destino sem capacidade disponível.",
        ));
    }
    let livre_atual = volume
        .capacidade_total_bytes
        .saturating_sub(volume.usado_atual_bytes);
    let nova_reserva_global = volume
        .reservado_global_bytes
        .saturating_add(pedido.tamanho_bytes);
    let excede_10pct_livre = u128::from(nova_reserva_global).saturating_mul(100)
        > u128::from(livre_atual).saturating_mul(u128::from(TETO_RESERVA_LIVRE_VOLUME_PCT));
    let ocupacao_futura = volume.usado_atual_bytes.saturating_add(nova_reserva_global);
    let atinge_teto_ocupacao = u128::from(ocupacao_futura).saturating_mul(100)
        >= u128::from(volume.capacidade_total_bytes).saturating_mul(u128::from(teto_ocupacao_pct));

    if livre_atual == 0 || excede_10pct_livre || atinge_teto_ocupacao {
        let ocupado_pct = u64::try_from(
            u128::from(volume.usado_atual_bytes).saturating_mul(100)
                / u128::from(volume.capacidade_total_bytes),
        )
        .unwrap_or(u64::MAX);
        return Err(ErroC5::espaco_insuficiente(
            "armazenamento.espaco_insuficiente",
            format!(
                "Reserva viola o teto global de 10% do espaço livre ou o limite de \
                 {teto_ocupacao_pct}% de ocupação do volume (agora {ocupado_pct}% ocupado)."
            ),
        )
        .com_detalhes(json!({
            "ocupado_pct": ocupado_pct,
            "teto_ocupacao_pct": teto_ocupacao_pct,
        })));
    }

    if volume.sessoes_globais_ativas >= TETO_SESSOES_UPLOAD_GLOBAL {
        return Err(ErroC5::muitas_requisicoes(
            "upload.limite_global_sessoes",
            "Teto global de 64 sessões simultâneas de upload atingido.",
        )
        .com_detalhes(json!({ "retry_after_s": 30 })));
    }

    let teto_pessoa_bytes = if cota_pessoa.dois_paralelos_habilitados {
        COTA_BYTES_UPLOAD_PESSOA_PARALELO
    } else {
        COTA_BYTES_UPLOAD_PESSOA_PADRAO
    };
    if cota_pessoa.sessoes_ativas >= COTA_SESSOES_UPLOAD_PESSOA
        || cota_pessoa
            .reservado_bytes
            .saturating_add(pedido.tamanho_bytes)
            > teto_pessoa_bytes
    {
        return Err(ErroC5::muitas_requisicoes(
            "upload.cota_pessoa_excedida",
            "Cota individual de sessões ou bytes reservados de upload excedida.",
        )
        .com_detalhes(json!({ "retry_after_s": 30 })));
    }

    let upload_id = gerar_token_csprng_hex(BYTES_ENTROPIA_UPLOAD_ID)?;
    let expira_em_s = agora_s.saturating_add(TTL_ABSOLUTO_UPLOAD_S);

    Ok(SessaoUpload {
        upload_id,
        pessoa: pedido.pessoa.clone(),
        aparelho_id: pedido.aparelho_id.clone(),
        destino: pedido.destino,
        area_id: area_norm,
        caminho_rel: caminho_norm,
        mime: pedido.mime.trim().to_owned(),
        tamanho_bytes: pedido.tamanho_bytes,
        offset_bytes: 0,
        politica_conflito: pedido.politica_conflito,
        sha256_esperado,
        estado: EstadoSessaoUpload::Aberta,
        criado_em_s: agora_s,
        ultimo_patch_em_s: agora_s,
        expira_em_s,
    })
}

/// Verifica se uma sessão de upload expirou por ociosidade (`30 min` sem `PATCH`), teto absoluto
/// (`24 h`) ou anomalia de relógio (fail-closed sob recuo/timestamp futuro).
pub fn sessao_upload_expirada(sessao: &SessaoUpload, agora_s: i64) -> bool {
    if sessao.estado != EstadoSessaoUpload::Aberta {
        return true;
    }
    // Fail-closed sob recuo de relógio ou timestamp futuro.
    if agora_s < sessao.criado_em_s || agora_s < sessao.ultimo_patch_em_s {
        return true;
    }
    if agora_s >= sessao.expira_em_s {
        return true;
    }
    if agora_s.saturating_sub(sessao.criado_em_s) >= TTL_ABSOLUTO_UPLOAD_S {
        return true;
    }
    agora_s.saturating_sub(sessao.ultimo_patch_em_s) >= TTL_OCIOSIDADE_UPLOAD_S
}

/// Confere titular + `aparelho_id` devolvendo `404` sem oráculo em qualquer divergência (`C5-11.4`).
pub fn conferir_titular_upload(
    sessao: &SessaoUpload,
    pessoa: &str,
    aparelho_id: Option<&str>,
) -> Result<(), ErroC5> {
    let mesma_pessoa = igualdade_tempo_constante(sessao.pessoa.as_bytes(), pessoa.as_bytes());
    let mesmo_aparelho = match (sessao.aparelho_id.as_deref(), aparelho_id) {
        (Some(a), Some(b)) => igualdade_tempo_constante(a.as_bytes(), b.as_bytes()),
        (None, None) => true,
        _ => false,
    };
    if !mesma_pessoa || !mesmo_aparelho {
        return Err(ErroC5::nao_encontrado(
            "upload.nao_encontrado",
            "Sessão de upload não encontrada.",
        ));
    }
    Ok(())
}

/// Aplica uma fatia `PATCH /api/v1/uploads/{id}` validando titular (`404`), expiração fail-closed,
/// `Content-Type`, teto de fatia `<= 8 MiB` e `Upload-Offset` (`409` se divergir) (`C5-11`).
#[allow(clippy::too_many_arguments)]
pub fn aplicar_fatia_upload(
    sessao: &mut SessaoUpload,
    pessoa: &str,
    aparelho_id: Option<&str>,
    content_type: &str,
    offset_enviado: u64,
    tamanho_fatia: u64,
    agora_s: i64,
) -> Result<u64, ErroC5> {
    conferir_titular_upload(sessao, pessoa, aparelho_id)?;
    if sessao_upload_expirada(sessao, agora_s) {
        sessao.estado = EstadoSessaoUpload::Expirada;
        return Err(ErroC5::nao_encontrado(
            "upload.nao_encontrado",
            "Sessão de upload expirada ou encerrada.",
        ));
    }
    let ct_base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ct_base != CONTENT_TYPE_UPLOAD_FATIA {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "upload.content_type_invalido",
            "PATCH de upload exige Content-Type: application/offset+octet-stream.",
        ));
    }
    if tamanho_fatia == 0 {
        return Err(ErroC5::invalido(
            "upload.fatia_vazia",
            "Fatia de upload não pode ter 0 bytes.",
        ));
    }
    if tamanho_fatia > TETO_FATIA_UPLOAD_BYTES {
        return Err(ErroC5::grande_demais(
            "upload.fatia_grande_demais",
            "Cada fatia de upload deve ter no máximo 8 MiB.",
        ));
    }
    if offset_enviado != sessao.offset_bytes {
        return Err(ErroC5::conflito(
            "upload.offset_divergente",
            "Upload-Offset não coincide com o deslocamento atual no servidor.",
        )
        .com_detalhes(json!({ "offset_atual": sessao.offset_bytes })));
    }
    let novo_offset = sessao
        .offset_bytes
        .checked_add(tamanho_fatia)
        .ok_or_else(|| {
            ErroC5::grande_demais("upload.tamanho_excedido", "Deslocamento excede o limite.")
        })?;
    if novo_offset > sessao.tamanho_bytes {
        return Err(ErroC5::grande_demais(
            "upload.tamanho_excedido",
            "Bytes enviados excedem tamanho_bytes declarado na sessão.",
        ));
    }
    sessao.offset_bytes = novo_offset;
    sessao.ultimo_patch_em_s = agora_s;
    Ok(novo_offset)
}

/// Ação final decidida para conclusão de upload segundo `politica_conflito` (`C5-11.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoConclusaoUpload {
    GravarNovo,
    SubstituirExistente,
    ManterAmbosComSufixo,
    PularExistente,
}

/// Resultado validado de `POST /api/v1/uploads/{id}/concluir` (`C5-11.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultadoConclusaoUpload {
    pub upload_id: String,
    pub acao: AcaoConclusaoUpload,
    pub modo_unix: u32,
    pub fora_versoes_automatico: bool,
    pub sha256_final: String,
}

/// Valida e conclui uma sessão de upload (`C5-11.5`): checa titular (`404`), expiração,
/// completude (`offset == tamanho_bytes`), `sha256_esperado` em tempo constante (`422`),
/// `politica_conflito` (`409` em `Falhar`) e marcação automática `fora_versoes` (`> 50 MiB` ou
/// extensão pesada `C5-22.1`).
#[allow(clippy::too_many_arguments)]
pub fn concluir_sessao_upload(
    sessao: &mut SessaoUpload,
    pessoa: &str,
    aparelho_id: Option<&str>,
    sha256_calculado: &str,
    destino_ja_existe: bool,
    agora_s: i64,
    extensoes_pesadas_extras: &[String],
) -> Result<ResultadoConclusaoUpload, ErroC5> {
    conferir_titular_upload(sessao, pessoa, aparelho_id)?;
    if sessao_upload_expirada(sessao, agora_s) {
        sessao.estado = EstadoSessaoUpload::Expirada;
        return Err(ErroC5::nao_encontrado(
            "upload.nao_encontrado",
            "Sessão de upload expirada ou encerrada.",
        ));
    }
    if sessao.offset_bytes != sessao.tamanho_bytes {
        return Err(ErroC5::conflito(
            "upload.incompleto",
            "Upload ainda não recebeu todos os bytes declarados.",
        )
        .com_detalhes(json!({
            "offset_atual": sessao.offset_bytes,
            "tamanho_bytes": sessao.tamanho_bytes,
        })));
    }
    let sha_norm = validar_sha256_hex_opcional(Some(sha256_calculado))?
        .ok_or_else(|| ErroC5::invalido("upload.sha256_invalido", "SHA-256 calculado ausente."))?;
    if let Some(esperado) = sessao.sha256_esperado.as_deref()
        && !igualdade_tempo_constante(esperado.as_bytes(), sha_norm.as_bytes())
    {
        return Err(ErroC5::improprio(
            "upload.hash_divergente",
            "O resumo SHA-256 recebido não coincide com sha256_esperado.",
        ));
    }

    let acao = if destino_ja_existe {
        match sessao.politica_conflito {
            PoliticaConflitoUpload::Falhar => {
                return Err(ErroC5::conflito(
                    "arquivo.ja_existe",
                    "Já existe um arquivo no destino e politica_conflito é 'falhar'.",
                ));
            }
            PoliticaConflitoUpload::Substituir => AcaoConclusaoUpload::SubstituirExistente,
            PoliticaConflitoUpload::ManterAmbos => AcaoConclusaoUpload::ManterAmbosComSufixo,
            PoliticaConflitoUpload::Pular => AcaoConclusaoUpload::PularExistente,
        }
    } else {
        AcaoConclusaoUpload::GravarNovo
    };

    let fora_versoes_automatico = sessao.caminho_rel.as_deref().is_some_and(|c| {
        detectar_arquivo_pesado(c, sessao.tamanho_bytes, extensoes_pesadas_extras).is_some()
    });

    sessao.estado = EstadoSessaoUpload::Concluida;

    Ok(ResultadoConclusaoUpload {
        upload_id: sessao.upload_id.clone(),
        acao,
        modo_unix: MODO_ARQUIVO_CRIADO,
        fora_versoes_automatico,
        sha256_final: sha_norm,
    })
}

/// Cancela a sessão de upload (`DELETE /api/v1/uploads/{id}`), validando titular sem oráculo e
/// exigindo que a sessão ainda esteja em estado `aberta` (jamais reverte `concluida`).
pub fn cancelar_sessao_upload(
    sessao: &mut SessaoUpload,
    pessoa: &str,
    aparelho_id: Option<&str>,
) -> Result<(), ErroC5> {
    conferir_titular_upload(sessao, pessoa, aparelho_id)?;
    if sessao.estado != EstadoSessaoUpload::Aberta {
        return Err(ErroC5::conflito(
            "upload.estado_invalido",
            "Apenas sessões de upload abertas podem ser canceladas.",
        ));
    }
    sessao.estado = EstadoSessaoUpload::Cancelada;
    Ok(())
}

// =========================================================================
// 5. `Range 206`, ETag forte, Magic Bytes e Autenticação Mídia (C5-12, C5-13)
// =========================================================================

/// Resultado da avaliação RFC 9110 de `Range` para intervalo único (`C5-12.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoRange {
    Completo200 {
        tamanho_total: u64,
    },
    Parcial206 {
        inicio: u64,
        fim: u64,
        tamanho_total: u64,
    },
    NaoSatisfativel416 {
        tamanho_total: u64,
    },
}

impl DecisaoRange {
    pub const fn status_http(self) -> u16 {
        match self {
            Self::Completo200 { .. } => 200,
            Self::Parcial206 { .. } => 206,
            Self::NaoSatisfativel416 { .. } => 416,
        }
    }

    pub fn content_range(self) -> Option<String> {
        match self {
            Self::Completo200 { .. } => None,
            Self::Parcial206 {
                inicio,
                fim,
                tamanho_total,
            } => Some(format!("bytes {inicio}-{fim}/{tamanho_total}")),
            Self::NaoSatisfativel416 { tamanho_total } => Some(format!("bytes */{tamanho_total}")),
        }
    }

    pub const fn content_length(self) -> Option<u64> {
        match self {
            Self::Completo200 { tamanho_total } => Some(tamanho_total),
            Self::Parcial206 { inicio, fim, .. } => {
                Some(fim.saturating_sub(inicio).saturating_add(1))
            }
            Self::NaoSatisfativel416 { .. } => None,
        }
    }
}

enum SpecRangeUnico {
    Intervalo { inicio: u64, fim: u64 },
    Desde { inicio: u64 },
    Sufixo { ultimos: u64 },
}

fn parsear_spec_range_unico(spec: &str) -> Option<SpecRangeUnico> {
    let s = spec.trim();
    let (esq, dir) = s.split_once('-')?;
    if dir.contains('-') {
        return None;
    }
    if esq.is_empty() {
        if dir.is_empty() || !dir.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n = dir.parse::<u64>().ok()?;
        Some(SpecRangeUnico::Sufixo { ultimos: n })
    } else if dir.is_empty() {
        if !esq.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let a = esq.parse::<u64>().ok()?;
        Some(SpecRangeUnico::Desde { inicio: a })
    } else {
        if !esq.bytes().all(|b| b.is_ascii_digit()) || !dir.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let a = esq.parse::<u64>().ok()?;
        let b = dir.parse::<u64>().ok()?;
        if a > b {
            return None;
        }
        Some(SpecRangeUnico::Intervalo { inicio: a, fim: b })
    }
}

/// Avalia o cabeçalho HTTP `Range` segundo `C5-12.1` e RFC 9110:
/// - Intervalo único (`bytes=a-b`, `bytes=a-`, `bytes=-n`): `206` ou `416` (`start >= N`, `N == 0`, `-0`);
/// - Múltiplos intervalos (`bytes=0-1, 4-5`): sempre `416` + `bytes */N` (nunca `multipart/byteranges`);
/// - Sintaxe inválida ou unidade desconhecida: ignora `Range` e devolve `200`.
pub fn avaliar_range_http(range_header: Option<&str>, tamanho_total: u64) -> DecisaoRange {
    let Some(bruto) = range_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return DecisaoRange::Completo200 { tamanho_total };
    };
    let Some(resto) = bruto
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("bytes="))
        .and_then(|_| bruto.get(6..))
    else {
        return DecisaoRange::Completo200 { tamanho_total };
    };
    let specs: Vec<&str> = resto.split(',').collect();
    if specs.len() > 1 {
        let todas_sintaticamente_validas = specs
            .iter()
            .all(|part| parsear_spec_range_unico(part).is_some());
        if todas_sintaticamente_validas {
            return DecisaoRange::NaoSatisfativel416 { tamanho_total };
        }
        return DecisaoRange::Completo200 { tamanho_total };
    }

    let Some(spec) = parsear_spec_range_unico(specs[0]) else {
        return DecisaoRange::Completo200 { tamanho_total };
    };

    if tamanho_total == 0 {
        return DecisaoRange::NaoSatisfativel416 { tamanho_total: 0 };
    }

    match spec {
        SpecRangeUnico::Intervalo { inicio, fim } => {
            if inicio >= tamanho_total {
                DecisaoRange::NaoSatisfativel416 { tamanho_total }
            } else {
                DecisaoRange::Parcial206 {
                    inicio,
                    fim: fim.min(tamanho_total - 1),
                    tamanho_total,
                }
            }
        }
        SpecRangeUnico::Desde { inicio } => {
            if inicio >= tamanho_total {
                DecisaoRange::NaoSatisfativel416 { tamanho_total }
            } else {
                DecisaoRange::Parcial206 {
                    inicio,
                    fim: tamanho_total - 1,
                    tamanho_total,
                }
            }
        }
        SpecRangeUnico::Sufixo { ultimos } => {
            if ultimos == 0 {
                DecisaoRange::NaoSatisfativel416 { tamanho_total }
            } else {
                let inicio = tamanho_total.saturating_sub(ultimos);
                DecisaoRange::Parcial206 {
                    inicio,
                    fim: tamanho_total - 1,
                    tamanho_total,
                }
            }
        }
    }
}

/// Metadados do `fstat` sobre o descritor aberto (`fd`) para ETag forte (`C5-12.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosFdForte {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

/// Gera o ETag forte (sem `W/`) a partir de `fstat` do `fd`: `"<dev>-<ino>-<size>-<mtime_ns>-<ctime_ns>"`.
pub fn calcular_etag_forte_fd(meta: &MetadadosFdForte) -> String {
    format!(
        "\"{}-{}-{}-{}-{}\"",
        meta.dev, meta.ino, meta.size, meta.mtime_ns, meta.ctime_ns
    )
}

/// Retorna `true` se o valor é um ETag forte válido (entre aspas duplas, sem prefixo `W/`).
pub fn eh_etag_forte(valor: &str) -> bool {
    let t = valor.trim();
    t.len() >= 2 && t.starts_with('"') && t.ends_with('"') && !t.starts_with("W/")
}

/// Avalia `If-None-Match` (RFC 9110 §13.1.2): retorna `true` se deve responder `304 Not Modified`.
pub fn avaliar_if_none_match(header: Option<&str>, etag_atual: &str) -> bool {
    let Some(h) = header.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if h == "*" {
        return true;
    }
    let alvo = etag_atual
        .trim()
        .strip_prefix("W/")
        .unwrap_or(etag_atual.trim());
    h.split(',').any(|item| {
        let norm = item.trim().strip_prefix("W/").unwrap_or(item.trim());
        igualdade_tempo_constante(norm.as_bytes(), alvo.as_bytes())
    })
}

/// Avalia `If-Range` segundo RFC 9110 §13.1.5 (exige comparação **forte** de ETag, nunca `W/`).
/// Retorna `true` se `Range` pode ser aplicado; `false` se o servidor deve responder `200` completo.
pub fn avaliar_if_range_etag(header: Option<&str>, etag_atual: &str) -> bool {
    let Some(h) = header.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if !eh_etag_forte(h) || !eh_etag_forte(etag_atual) {
        return false;
    }
    igualdade_tempo_constante(h.as_bytes(), etag_atual.as_bytes())
}

/// Decisão combinada de `GET`/`HEAD /conteudo` com `If-None-Match`, `If-Range` e `Range`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoEntregaConteudo {
    NaoModificado304,
    Entrega(DecisaoRange),
}

/// Avalia a precedência RFC 9110: `If-None-Match` (`304`) > `If-Range` > `Range` (`200`/`206`/`416`).
pub fn decidir_entrega_conteudo(
    if_none_match: Option<&str>,
    if_range: Option<&str>,
    range_header: Option<&str>,
    etag_forte_atual: &str,
    tamanho_total: u64,
) -> DecisaoEntregaConteudo {
    if avaliar_if_none_match(if_none_match, etag_forte_atual) {
        return DecisaoEntregaConteudo::NaoModificado304;
    }
    if range_header.is_some() && !avaliar_if_range_etag(if_range, etag_forte_atual) {
        return DecisaoEntregaConteudo::Entrega(DecisaoRange::Completo200 { tamanho_total });
    }
    DecisaoEntregaConteudo::Entrega(avaliar_range_http(range_header, tamanho_total))
}

fn eh_box_ftyp(amostra: &[u8]) -> bool {
    amostra.get(4..8) == Some(b"ftyp")
}

fn eh_svg_valido_no_prefixo(amostra: &[u8]) -> bool {
    if amostra.is_empty() || amostra.contains(&0u8) {
        return false;
    }
    let texto = match std::str::from_utf8(amostra) {
        Ok(s) => s,
        Err(e) => {
            let valid = e.valid_up_to();
            match amostra
                .get(..valid)
                .and_then(|s| std::str::from_utf8(s).ok())
            {
                Some(s) => s,
                None => return false,
            }
        }
    };
    let limpo = texto.strip_prefix('\u{FEFF}').unwrap_or(texto).trim_start();
    let lower = limpo.to_ascii_lowercase();
    if lower.starts_with("<svg") {
        return true;
    }
    // Permite prólogo XML (`<?xml ...?>`) ou comentários/doctype seguidos de `<svg` no prefixo.
    (lower.starts_with("<?xml") || lower.starts_with("<!--") || lower.starts_with("<!doctype svg"))
        && lower.contains("<svg")
}

fn eh_sync_mp3(amostra: &[u8]) -> bool {
    if amostra.starts_with(b"ID3") {
        return true;
    }
    amostra.len() >= 2
        && amostra[0] == 0xFF
        && (amostra[1] & 0xE0) == 0xE0
        && (amostra[1] & 0x06) != 0
}

fn eh_aac_adts_ou_adif(amostra: &[u8]) -> bool {
    if amostra.starts_with(b"ADIF") {
        return true;
    }
    amostra.len() >= 2 && amostra[0] == 0xFF && (amostra[1] & 0xF6) == 0xF0
}

/// Determina o `Content-Type` seguro para entrega binária (`C5-12.4`):
/// somente imagem raster, SVG, vídeo ou áudio cujo magic bytes nos primeiros `512 B` coincida com
/// a extensão; qualquer divergência ou outro tipo (`.html`, `.js`, `.css`, `.xml`, `.pdf`, etc.)
/// devolve obrigatoriamente `application/octet-stream`.
pub fn detectar_content_type_binario(nome_arquivo: &str, primeiros_bytes: &[u8]) -> &'static str {
    let amostra = primeiros_bytes.get(..512).unwrap_or(primeiros_bytes);
    let ext = nome_arquivo
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());

    match ext.as_deref() {
        Some("png") if amostra.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) => {
            "image/png"
        }
        Some("jpg" | "jpeg") if amostra.starts_with(&[0xFF, 0xD8, 0xFF]) => "image/jpeg",
        Some("gif") if amostra.starts_with(b"GIF87a") || amostra.starts_with(b"GIF89a") => {
            "image/gif"
        }
        Some("webp")
            if amostra.len() >= 12
                && amostra.get(0..4) == Some(b"RIFF")
                && amostra.get(8..12) == Some(b"WEBP") =>
        {
            "image/webp"
        }
        Some("avif")
            if amostra.len() >= 12
                && eh_box_ftyp(amostra)
                && (amostra.get(8..12) == Some(b"avif")
                    || amostra.get(8..12) == Some(b"avis")
                    || amostra
                        .get(16..amostra.len().min(64))
                        .is_some_and(|b| b.windows(4).any(|w| w == b"avif" || w == b"avis"))) =>
        {
            "image/avif"
        }
        Some("bmp") if amostra.starts_with(b"BM") => "image/bmp",
        Some("ico") if amostra.starts_with(&[0x00, 0x00, 0x01, 0x00]) => "image/x-icon",
        Some("svg") if eh_svg_valido_no_prefixo(amostra) => "image/svg+xml",
        Some("mp4") if eh_box_ftyp(amostra) => "video/mp4",
        Some("webm") if amostra.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) => "video/webm",
        Some("mov")
            if eh_box_ftyp(amostra)
                || matches!(
                    amostra.get(4..8),
                    Some(b"moov" | b"mdat" | b"wide" | b"free")
                ) =>
        {
            "video/quicktime"
        }
        Some("mkv") if amostra.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) => "video/x-matroska",
        Some("ogv") if amostra.starts_with(b"OggS") => "video/ogg",
        Some("mp3") if eh_sync_mp3(amostra) => "audio/mpeg",
        Some("m4a") if eh_box_ftyp(amostra) => "audio/mp4",
        Some("aac") if eh_aac_adts_ou_adif(amostra) || eh_box_ftyp(amostra) => "audio/aac",
        Some("ogg") if amostra.starts_with(b"OggS") => "audio/ogg",
        Some("wav")
            if amostra.len() >= 12
                && amostra.get(0..4) == Some(b"RIFF")
                && amostra.get(8..12) == Some(b"WAVE") =>
        {
            "audio/wav"
        }
        Some("flac") if amostra.starts_with(b"fLaC") => "audio/flac",
        Some("weba") if amostra.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) => "audio/webm",
        _ => "application/octet-stream",
    }
}

/// Constrói o mapa fechado de cabeçalhos invariantes para entrega binária / `Range 206` (`C5-12.4`).
/// Nunca inclui `Content-Encoding`.
pub fn cabecalhos_entrega_binaria(
    nome_arquivo: &str,
    content_type: &str,
    etag_forte: &str,
    decisao: DecisaoEntregaConteudo,
) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("accept-ranges".to_owned(), "bytes".to_owned());
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert(
        "content-disposition".to_owned(),
        format!(
            "attachment; filename*=UTF-8''{}",
            codificar_rfc5987(nome_arquivo)
        ),
    );
    h.insert(
        "content-security-policy".to_owned(),
        CSP_CONTEUDO.to_owned(),
    );
    h.insert(
        "cross-origin-resource-policy".to_owned(),
        "same-origin".to_owned(),
    );
    h.insert("etag".to_owned(), etag_forte.to_owned());
    h.insert("referrer-policy".to_owned(), "no-referrer".to_owned());
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());

    if let DecisaoEntregaConteudo::Entrega(r) = decisao {
        h.insert("content-type".to_owned(), content_type.to_owned());
        if let Some(cr) = r.content_range() {
            h.insert("content-range".to_owned(), cr);
        }
        if let Some(cl) = r.content_length() {
            h.insert("content-length".to_owned(), cl.to_string());
        }
    }
    h
}

/// Valida o identificador opaco de `/api/v1/midias/{id}` (`>= 128 bits` CSPRNG, `C5-12.4`).
/// Qualquer formato inválido ou falta de permissão devolve o mesmo `404` sem oráculo (`CM-34.5`).
pub fn validar_acesso_midia_opaca(
    ctx: &ContextoAutorizacaoC5,
    midia_id: &str,
    autorizado_no_recurso_origem: bool,
) -> Result<(), ErroC5> {
    validar_autorizacao_c5(ctx, TipoOperacaoC5::LeituraConteudoCookie, false, false)?;
    let formato_ok = midia_id.len() >= 32
        && midia_id.len() <= 128
        && midia_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !formato_ok || !autorizado_no_recurso_origem {
        return Err(ErroC5::nao_encontrado(
            "midia.nao_encontrada",
            "Mídia não encontrada.",
        ));
    }
    Ok(())
}

/// Controlador de streams simultâneos (`8`/pessoa, `48` globais) e taxa `600 req/min` (LRU `O(1)`
/// com relógio fail-closed) para entrega binária / `Range 206` (`C5-12.4`).
#[derive(Debug, Clone)]
pub struct ControladorStreamsMidia {
    max_por_pessoa: usize,
    max_global: usize,
    ativos_por_pessoa: HashMap<String, usize>,
    ativos_global: usize,
    limitador_taxa: LimitadorTaxaLru,
}

impl ControladorStreamsMidia {
    pub fn novo(capacidade_lru_chaves: usize) -> Self {
        Self {
            max_por_pessoa: MAX_STREAMS_MIDIA_PESSOA,
            max_global: MAX_STREAMS_MIDIA_GLOBAL,
            ativos_por_pessoa: HashMap::new(),
            ativos_global: 0,
            limitador_taxa: LimitadorTaxaLru::novo(
                capacidade_lru_chaves,
                JANELA_TAXA_MIDIA_S,
                LIMITE_REQ_MIN_MIDIA,
            ),
        }
    }

    pub fn ativos_global(&self) -> usize {
        self.ativos_global
    }

    pub fn ativos_da_pessoa(&self, pessoa: &str) -> usize {
        self.ativos_por_pessoa.get(pessoa).copied().unwrap_or(0)
    }

    /// Registra uma requisição (taxa `600/min`) e adquire 1 slot de stream (`8`/pessoa, `48` globais).
    pub fn adquirir_stream(&mut self, pessoa: &str, agora_s: i64) -> Result<(), ErroC5> {
        if let DecisaoTaxaLru::Limitado { retry_after_s } =
            self.limitador_taxa.registrar(pessoa, agora_s)
        {
            return Err(ErroC5::muitas_requisicoes(
                "midia.limite_taxa",
                "Limite de 600 requisições por minuto de mídia excedido.",
            )
            .com_detalhes(json!({ "retry_after_s": retry_after_s })));
        }
        let da_pessoa = self.ativos_da_pessoa(pessoa);
        if da_pessoa >= self.max_por_pessoa {
            return Err(ErroC5::muitas_requisicoes(
                "midia.limite_streams_pessoa",
                "Limite de 8 streams simultâneos por pessoa atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": 5 })));
        }
        if self.ativos_global >= self.max_global {
            return Err(ErroC5::muitas_requisicoes(
                "midia.limite_streams_global",
                "Limite global de 48 streams simultâneos atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": 5 })));
        }
        self.ativos_por_pessoa
            .insert(pessoa.to_owned(), da_pessoa.saturating_add(1));
        self.ativos_global = self.ativos_global.saturating_add(1);
        Ok(())
    }

    /// Libera 1 slot de stream concluído ou abortado (zero leak).
    pub fn liberar_stream(&mut self, pessoa: &str) {
        if let Some(qtd) = self.ativos_por_pessoa.get_mut(pessoa) {
            if *qtd > 1 {
                *qtd -= 1;
            } else {
                self.ativos_por_pessoa.remove(pessoa);
            }
            self.ativos_global = self.ativos_global.saturating_sub(1);
        }
    }

    /// Revoga todos os streams de uma pessoa (corte em `<= 2 s` na revogação, `C5-13.3`).
    pub fn revogar_streams_pessoa(&mut self, pessoa: &str) -> usize {
        let removidos = self.ativos_por_pessoa.remove(pessoa).unwrap_or(0);
        self.ativos_global = self.ativos_global.saturating_sub(removidos);
        removidos
    }
}

/// Superfície de autenticação para rotas de mídia e prévias (`C5-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuperficieAutenticacaoMidia {
    WebPwa {
        cookie_host_motor_web: bool,
        cookie_motor_sessao: bool,
        cookie_secure_motor_midia: bool,
        fetch_site: FetchSite,
        origem_permitida: bool,
    },
    ManipuladorNativo {
        bearer_valido: bool,
        dpop_valido: bool,
        metodo_http: String,
        rota: String,
    },
}

fn query_rota_contem_parametro_proibido(rota: &str) -> bool {
    let Some((_, query_bruta)) = rota.split_once('?') else {
        return false;
    };
    let query = query_bruta.split('#').next().unwrap_or(query_bruta);
    for par in query.split('&') {
        if par.is_empty() {
            continue;
        }
        let chave_bruta = par.split('=').next().unwrap_or("").trim();
        let chave_low = chave_bruta.to_ascii_lowercase();
        if PARAMETROS_PROIBIDOS_QUERY.contains(&chave_low.as_str()) {
            return true;
        }
        match decodificar_percent_uma_vez(chave_bruta) {
            Ok(dec) => {
                let dec_low = dec.trim().to_ascii_lowercase();
                if PARAMETROS_PROIBIDOS_QUERY.contains(&dec_low.as_str()) {
                    return true;
                }
            }
            // Fail-closed: chave malformada ou com dupla codificação (ex.: `?%2574oken=1`).
            Err(_) => return true,
        }
    }
    false
}

/// Verifica se uma rota pertence à lista fechada do manipulador nativo (`C5-13.2`):
/// rejeita `#`, `\` e controles/`M-73` na rota inteira; rejeita `%`, `..` e `//` no caminho
/// (`sem_query`, preservando `?caminho=` percent-codificado); exige `32..=128` chars
/// `[A-Za-z0-9_-]` em `/api/v1/midias/{id}` e `1..=2000` em `pdf/pagina/{n}`.
pub fn rota_permitida_manipulador_nativo(rota: &str) -> bool {
    if rota.is_empty() || contem_controle_ou_m73(rota) || rota.contains('#') || rota.contains('\\')
    {
        return false;
    }
    let sem_query = rota.split('?').next().unwrap_or(rota);
    if sem_query.contains('%') || sem_query.contains("..") || sem_query.contains("//") {
        return false;
    }
    if let Some(id) = sem_query.strip_prefix("/api/v1/midias/") {
        return id.len() >= 32
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    }
    let Some(resto) = sem_query.strip_prefix("/api/v1/areas/") else {
        return false;
    };
    let Some((area, sufixo)) = resto.split_once("/arquivos/") else {
        return false;
    };
    if validar_id_area(area).is_err() {
        return false;
    }
    if matches!(sufixo, "conteudo" | "previa") {
        return true;
    }
    if let Some(pag) = sufixo.strip_prefix("pdf/pagina/") {
        if pag.is_empty() || pag.starts_with('0') || !pag.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        return pag
            .parse::<u32>()
            .is_ok_and(|n| (1..=LIMITE_PDF_PAGINAS).contains(&n));
    }
    false
}

/// Valida autenticação de mídia/prévia conforme `C5-13` (`CM-3.2`, `CM-36`):
/// recusa `motor_sessao` e `__Secure-motor_midia` (`401`), exige `__Host-motor_web` +
/// `Sec-Fetch-Site: same-origin | none` na Web/PWA ou `Bearer` + DPoP + `GET`/`HEAD` na lista
/// fechada em manipulador nativo, e encerra imediatamente em revogação (`401` / `401 aparelho_revogado`).
pub fn validar_autenticacao_midia(
    superficie: &SuperficieAutenticacaoMidia,
    sessao_revogada: bool,
    aparelho_revogado: bool,
) -> Result<(), ErroC5> {
    if aparelho_revogado {
        return Err(ErroC5::nao_autenticado(
            "aparelho_revogado",
            "Aparelho revogado; acesso à mídia encerrado.",
        ));
    }
    if sessao_revogada {
        return Err(ErroC5::nao_autenticado(
            "acesso.sessao_revogada",
            "Sessão revogada; acesso à mídia encerrado.",
        ));
    }
    match superficie {
        SuperficieAutenticacaoMidia::WebPwa {
            cookie_host_motor_web,
            cookie_motor_sessao,
            cookie_secure_motor_midia,
            fetch_site,
            origem_permitida,
        } => {
            if *cookie_motor_sessao || *cookie_secure_motor_midia {
                return Err(ErroC5::nao_autenticado(
                    "acesso.cookie_obsoleto",
                    "Cookies motor_sessao e __Secure-motor_midia foram revogados e são recusados (C5-13.3).",
                ));
            }
            if !*cookie_host_motor_web {
                return Err(ErroC5::nao_autenticado(
                    "acesso.cookie_ausente",
                    "Cookie __Host-motor_web obrigatório na origem do núcleo.",
                ));
            }
            if !*origem_permitida {
                return Err(ErroC5::proibido(
                    "acesso.origem_negada",
                    "Origem fora de origens_permitidas.",
                ));
            }
            if !fetch_site.permitido_ps_a5() {
                return Err(ErroC5::proibido(
                    "acesso.fetch_metadata_negado",
                    "Fetch Metadata exige Sec-Fetch-Site: same-origin ou none (PS-A5).",
                ));
            }
            Ok(())
        }
        SuperficieAutenticacaoMidia::ManipuladorNativo {
            bearer_valido,
            dpop_valido,
            metodo_http,
            rota,
        } => {
            if query_rota_contem_parametro_proibido(rota) {
                return Err(ErroC5::nao_autenticado(
                    "acesso.parametro_proibido",
                    "Credenciais ou tokens na query string do manipulador nativo são proibidos (CM-18).",
                ));
            }
            let metodo_up = metodo_http.trim().to_ascii_uppercase();
            if !matches!(metodo_up.as_str(), "GET" | "HEAD") {
                return Err(ErroC5::proibido(
                    "midia.metodo_nao_permitido",
                    "Manipulador nativo de mídia aceita exclusivamente GET e HEAD (C5-13.2).",
                ));
            }
            if !rota_permitida_manipulador_nativo(rota) {
                return Err(ErroC5::proibido(
                    "midia.rota_nao_permitida",
                    "Rota fora da lista fechada do manipulador nativo de mídia.",
                ));
            }
            if !*bearer_valido || !*dpop_valido {
                return Err(ErroC5::nao_autenticado(
                    "acesso.dpop_invalido",
                    "Manipulador nativo exige Authorization: Bearer e prova DPoP válidos.",
                ));
            }
            Ok(())
        }
    }
}

// =========================================================================
// 6. Prévias seguras: Markdown, SVG, PDF, HTML Estático/Isolado, Office (C5-14..C5-16)
// =========================================================================

/// Classificação segura de um link em prévia Markdown (`C5-14.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoLinkMarkdown {
    ExternoSeguro {
        url: String,
        target: String,
        rel: String,
    },
    InternoRelativo {
        caminho: String,
    },
    Bloqueado,
}

/// Classificação segura de uma imagem em prévia Markdown (`C5-14.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinoImagemMarkdown {
    InternaArea { caminho: String },
    ExternaVirarLink { url: String },
    Bloqueada,
}

/// Valida limites de renderização rica de Markdown (`<= 2 MiB`, `<= 20.000` nós, prof. `<= 32`).
pub fn validar_limites_markdown_previa(
    tamanho_bytes: usize,
    nos_dom: usize,
    profundidade: usize,
) -> Result<(), ErroC5> {
    if tamanho_bytes > LIMITE_MARKDOWN_PREVIA_BYTES {
        return Err(ErroC5::grande_demais(
            "previa.markdown_grande_demais",
            "Markdown excede o teto de 2 MiB para renderização rica.",
        ));
    }
    if nos_dom > LIMITE_MARKDOWN_NOS_DOM {
        return Err(ErroC5::improprio(
            "previa.markdown_complexo_demais",
            "Markdown excede o limite de 20.000 nós DOM.",
        ));
    }
    if profundidade > LIMITE_MARKDOWN_PROFUNDIDADE {
        return Err(ErroC5::improprio(
            "previa.markdown_aninhamento_excessivo",
            "Markdown excede o aninhamento máximo de 32 níveis.",
        ));
    }
    Ok(())
}

/// Classifica link em Markdown (`C5-14.1`): aceita somente `http://`/`https://` ou caminho
/// relativo interno validado fora de `C5-07`; bloqueia `javascript:`, `data:`, `vbscript:`, etc.
pub fn classificar_link_markdown(
    alvo: &str,
    aditivas: &RegrasCaminhoAditivas,
) -> DestinoLinkMarkdown {
    let trimmed = alvo.trim();
    if trimmed.is_empty() || contem_controle_ou_m73(trimmed) {
        return DestinoLinkMarkdown::Bloqueado;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        return DestinoLinkMarkdown::ExternoSeguro {
            url: trimmed.to_owned(),
            target: "_blank".to_owned(),
            rel: "noopener noreferrer".to_owned(),
        };
    }
    // Qualquer outro esquema (ex.: javascript:, data:, file:, vbscript:) é bloqueado.
    if trimmed.contains(':') {
        return DestinoLinkMarkdown::Bloqueado;
    }
    if let Ok(comps) = validar_caminho_relativo_decodificado(trimmed) {
        let norm = comps.join("/");
        if let Ok(ClassificacaoCaminho::Comum) = classificar_caminho_com_aditivas(&norm, aditivas) {
            return DestinoLinkMarkdown::InternoRelativo { caminho: norm };
        }
    }
    DestinoLinkMarkdown::Bloqueado
}

/// Classifica imagem em Markdown (`C5-14.1`): imagens relativas internas usam a rota da área;
/// imagens externas `http(s)` **nunca** carregam automaticamente (viram link); demais são bloqueadas.
pub fn classificar_imagem_markdown(
    src: &str,
    aditivas: &RegrasCaminhoAditivas,
) -> DestinoImagemMarkdown {
    let trimmed = src.trim();
    if trimmed.is_empty() || contem_controle_ou_m73(trimmed) {
        return DestinoImagemMarkdown::Bloqueada;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        return DestinoImagemMarkdown::ExternaVirarLink {
            url: trimmed.to_owned(),
        };
    }
    if trimmed.contains(':') {
        return DestinoImagemMarkdown::Bloqueada;
    }
    if let Ok(comps) = validar_caminho_relativo_decodificado(trimmed) {
        let norm = comps.join("/");
        if let Ok(ClassificacaoCaminho::Comum) = classificar_caminho_com_aditivas(&norm, aditivas) {
            return DestinoImagemMarkdown::InternaArea { caminho: norm };
        }
    }
    DestinoImagemMarkdown::Bloqueada
}

/// Modo de exibição permitido para SVG (`C5-14.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextoExibicaoSvg {
    TagImg,
    DocumentoTopo,
    Iframe,
    Object,
    Embed,
}

/// Valida que SVG é exibido exclusivamente em `<img>` (`C5-14.2`).
pub fn validar_contexto_exibicao_svg(contexto: ContextoExibicaoSvg) -> Result<(), ErroC5> {
    if contexto == ContextoExibicaoSvg::TagImg {
        Ok(())
    } else {
        Err(ErroC5::proibido(
            "previa.svg_somente_img",
            "Arquivos SVG só podem ser exibidos via <img> com Content-Disposition: attachment e CSP_CONTEUDO (C5-14.2).",
        ))
    }
}

/// Escala permitida para rasterização de página PDF (`C5-14.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalaPdf {
    X1,
    X1_5,
    X2,
}

impl EscalaPdf {
    pub fn parsear(bruto: &str) -> Result<Self, ErroC5> {
        match bruto.trim() {
            "1" | "1.0" => Ok(Self::X1),
            "1.5" => Ok(Self::X1_5),
            "2" | "2.0" => Ok(Self::X2),
            _ => Err(ErroC5::invalido(
                "pdf.escala_invalida",
                "escala deve ser 1, 1.5 ou 2.",
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X1 => "1",
            Self::X1_5 => "1.5",
            Self::X2 => "2",
        }
    }
}

/// Confere assinatura `%PDF-` nos primeiros `1.024` bytes (`C5-14.3`).
pub fn assinatura_pdf_valida(primeiros_bytes: &[u8]) -> bool {
    let janela = primeiros_bytes.get(..1024).unwrap_or(primeiros_bytes);
    janela.windows(5).any(|w| w == b"%PDF-")
}

/// Valida metadados de `GET /pdf/meta` (`%PDF-`, `<= 200 MiB`, `1..=2000` páginas, `C5-14.3`).
pub fn validar_meta_pdf(
    primeiros_bytes: &[u8],
    tamanho_bytes: u64,
    paginas: u32,
) -> Result<(), ErroC5> {
    if !assinatura_pdf_valida(primeiros_bytes) {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "pdf.assinatura_invalida",
            "Arquivo não possui assinatura %PDF- nos primeiros 1.024 bytes.",
        ));
    }
    if tamanho_bytes > LIMITE_PDF_BYTES {
        return Err(ErroC5::grande_demais(
            "pdf.grande_demais",
            "PDF excede o teto de 200 MiB.",
        ));
    }
    if paginas == 0 || paginas > LIMITE_PDF_PAGINAS {
        return Err(ErroC5::improprio(
            "pdf.paginas_invalidas",
            "PDF deve possuir entre 1 e 2.000 páginas.",
        ));
    }
    Ok(())
}

/// Valida pedido de rasterização de página PDF (`1..=total`, imagem `<= 16 MP`, `C5-14.3`).
pub fn validar_pagina_pdf(
    pagina: u32,
    total_paginas: u32,
    largura_px: u32,
    altura_px: u32,
) -> Result<(), ErroC5> {
    if pagina == 0 || pagina > total_paginas || total_paginas > LIMITE_PDF_PAGINAS {
        return Err(ErroC5::invalido(
            "pdf.pagina_fora_faixa",
            "Número de página fora da faixa do documento.",
        ));
    }
    let pixels = u64::from(largura_px).saturating_mul(u64::from(altura_px));
    if pixels == 0 || pixels > LIMITE_PDF_PIXELS {
        return Err(ErroC5::improprio(
            "pdf.resolucao_excedida",
            "Dimensão rasterizada excede o teto de 16 MP.",
        ));
    }
    Ok(())
}

/// Cabeçalhos obrigatórios de `GET /pdf/original` (`inline` + `frame-ancestors 'none'`, `C5-14.3`).
pub fn cabecalhos_pdf_original(nome_arquivo: &str) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert(
        "content-disposition".to_owned(),
        format!(
            "inline; filename*=UTF-8''{}",
            codificar_rfc5987(nome_arquivo)
        ),
    );
    h.insert(
        "content-security-policy".to_owned(),
        CSP_CONTEUDO.to_owned(),
    );
    h.insert("content-type".to_owned(), "application/pdf".to_owned());
    h.insert(
        "cross-origin-resource-policy".to_owned(),
        "same-origin".to_owned(),
    );
    h.insert("referrer-policy".to_owned(), "no-referrer".to_owned());
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    h
}

/// Especificação declarativa da caixa de areia do rasterizador de PDF (`C5-14.3`, `CM-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspecificacaoSandboxPdf {
    pub rlimit_as_bytes: u64,
    pub rlimit_cpu_s: u64,
    pub rlimit_nofile: u64,
    pub rlimit_fsize: u64,
    pub timeout_parede_s: u64,
    pub nice: i32,
    pub bloquear_rede_tcp: bool,
    pub bloquear_execve: bool,
    pub landlock_linux: bool,
    pub appcontainer_job_windows: bool,
}

pub const fn especificacao_sandbox_pdf() -> EspecificacaoSandboxPdf {
    EspecificacaoSandboxPdf {
        rlimit_as_bytes: PDF_RLIMIT_AS_BYTES,
        rlimit_cpu_s: PDF_TIMEOUT_S,
        rlimit_nofile: PDF_RLIMIT_NOFILE,
        rlimit_fsize: 0,
        timeout_parede_s: PDF_TIMEOUT_S,
        nice: 10,
        bloquear_rede_tcp: true,
        bloquear_execve: true,
        landlock_linux: true,
        appcontainer_job_windows: true,
    }
}

/// Controlador de concorrência (`1`/pessoa, `2` globais) e cache LRU `256 MiB` para páginas PDF (`C5-14.3`).
#[derive(Debug, Clone)]
pub struct ControladorRenderPdf {
    ativos_por_pessoa: HashMap<String, usize>,
    ativos_global: usize,
    cache: CacheLruBytes<Vec<u8>>,
}

impl ControladorRenderPdf {
    pub fn novo() -> Self {
        Self::com_capacidade_bytes(PDF_CACHE_LRU_BYTES)
    }

    pub fn com_capacidade_bytes(capacidade_bytes: u64) -> Self {
        Self {
            ativos_por_pessoa: HashMap::new(),
            ativos_global: 0,
            cache: CacheLruBytes::novo(capacidade_bytes, 4_096, None),
        }
    }

    pub fn chave_cache(etag_forte: &str, pagina: u32, escala: EscalaPdf) -> String {
        format!("{etag_forte}:{pagina}:{}", escala.as_str())
    }

    /// Consulta o cache **exigindo que autorização `C5-04`/`C5-07` já tenha sido validada antes** (`PS-C1`).
    #[allow(clippy::too_many_arguments)]
    pub fn consultar_cache(
        &mut self,
        ctx: &ContextoAutorizacaoC5,
        area_id: &str,
        caminho_bruto: &str,
        etag_forte: &str,
        pagina: u32,
        escala: EscalaPdf,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<Option<Vec<u8>>, ErroC5> {
        avaliar_acesso_caminho_arquivo(
            ctx,
            area_id,
            caminho_bruto,
            false,
            true,
            false,
            false,
            aditivas,
        )?;
        let chave = Self::chave_cache(etag_forte, pagina, escala);
        Ok(self.cache.obter(&chave, agora_s).cloned())
    }

    pub fn gravar_cache(
        &mut self,
        etag_forte: &str,
        pagina: u32,
        escala: EscalaPdf,
        imagem: Vec<u8>,
        agora_s: i64,
    ) -> bool {
        let tam = imagem.len() as u64;
        let chave = Self::chave_cache(etag_forte, pagina, escala);
        self.cache.inserir(chave, imagem, tam, agora_s)
    }

    pub fn cache_bytes_usados(&self) -> u64 {
        self.cache.bytes_usados()
    }

    pub fn adquirir_slot(&mut self, pessoa: &str) -> Result<(), ErroC5> {
        let qtd = self.ativos_por_pessoa.get(pessoa).copied().unwrap_or(0);
        if qtd >= PDF_MAX_CONCORRENTES_PESSOA {
            return Err(ErroC5::muitas_requisicoes(
                "pdf.limite_pessoa",
                "Apenas 1 rasterização de PDF simultânea por pessoa é permitida.",
            )
            .com_detalhes(json!({ "retry_after_s": 2 })));
        }
        if self.ativos_global >= PDF_MAX_CONCORRENTES_GLOBAL {
            return Err(ErroC5::muitas_requisicoes(
                "pdf.limite_global",
                "Limite global de 2 rasterizações de PDF simultâneas atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": 3 })));
        }
        self.ativos_por_pessoa
            .insert(pessoa.to_owned(), qtd.saturating_add(1));
        self.ativos_global = self.ativos_global.saturating_add(1);
        Ok(())
    }

    pub fn liberar_slot(&mut self, pessoa: &str) {
        if let Some(qtd) = self.ativos_por_pessoa.get_mut(pessoa) {
            if *qtd > 1 {
                *qtd -= 1;
            } else {
                self.ativos_por_pessoa.remove(pessoa);
            }
            self.ativos_global = self.ativos_global.saturating_sub(1);
        }
    }
}

impl Default for ControladorRenderPdf {
    fn default() -> Self {
        Self::novo()
    }
}

/// Valida prévia HTML estática (`GET /previa`, `C5-15.1`): exclusiva `.html`/`.htm` `<= 5 MiB`.
pub fn validar_previa_html_estatica(
    ctx: &ContextoAutorizacaoC5,
    area_id: &str,
    caminho_bruto: &str,
    tamanho_bytes: usize,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<BTreeMap<String, String>, ErroC5> {
    let dec = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        caminho_bruto,
        false,
        true,
        false,
        false,
        aditivas,
    )?;
    let lower = dec.caminho_normalizado.to_ascii_lowercase();
    if !(lower.ends_with(".html") || lower.ends_with(".htm")) {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "previa.somente_html",
            "A rota /previa aceita exclusivamente arquivos .html ou .htm.",
        ));
    }
    if tamanho_bytes > LIMITE_PREVIA_HTML_BYTES {
        return Err(ErroC5::grande_demais(
            "previa.html_grande_demais",
            "Prévia HTML excede o teto de 5 MiB.",
        ));
    }
    Ok(cabecalhos_previa_html_estatica())
}

/// Cabeçalhos fechados da prévia HTML estática (`C5-15.1` / `CM-21`).
pub fn cabecalhos_previa_html_estatica() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert("content-security-policy".to_owned(), CSP_PREVIA.to_owned());
    h.insert(
        "content-type".to_owned(),
        "text/html; charset=utf-8".to_owned(),
    );
    h.insert("referrer-policy".to_owned(), "no-referrer".to_owned());
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    h.insert("x-dns-prefetch-control".to_owned(), "off".to_owned());
    h
}

/// Normaliza a pasta relativa de uma prévia isolada (`""` para raiz da área ou caminho limpo).
pub fn normalizar_pasta_previa_isolada(pasta_rel: &str) -> Result<String, ErroC5> {
    let trimmed = pasta_rel.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let comps = validar_caminho_relativo_c5(trimmed)?;
    Ok(comps.join("/"))
}

/// Deriva o rótulo opaco da prévia HTML isolada (`C5-15.2`):
/// `pv` + 26 caracteres base32 minúsculos dos primeiros `128 bits` de
/// `HMAC-SHA256(segredo >= 32 B, pessoa || 0x00 || area_id || 0x00 || pasta_rel_normalizada)`.
pub fn derivar_rotulo_previa_isolada(
    segredo: &[u8],
    pessoa: &str,
    area_id: &str,
    pasta_rel: &str,
) -> Result<String, ErroC5> {
    if segredo.len() < PREVIA_ISOLADA_SEGREDO_MIN_BYTES {
        return Err(ErroC5::interno(
            "previa.segredo_fraco",
            "Segredo de prévia isolada deve ter ao menos 32 bytes (256 bits).",
        ));
    }
    if pessoa.is_empty() || pessoa.contains('\0') || contem_controle_ou_m73(pessoa) {
        return Err(ErroC5::invalido(
            "previa.pessoa_invalida",
            "Identificador de pessoa inválido para derivação de rótulo.",
        ));
    }
    validar_id_area(area_id)?;
    let pasta_norm = normalizar_pasta_previa_isolada(pasta_rel)?;

    let mut msg = Vec::with_capacity(pessoa.len() + area_id.len() + pasta_norm.len() + 2);
    msg.extend_from_slice(pessoa.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(area_id.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(pasta_norm.as_bytes());

    let mac = hmac_sha256(segredo, &msg);
    let b32 = codificar_base32_rfc4648_minusculo_sem_padding(&mac[..16]);
    Ok(format!("{PREFIXO_ROTULO_PREVIA_ISOLADA}{b32}"))
}

/// Passe emitido para prévia HTML interativa isolada (`C5-15.2`, `ARQ-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassePreviaIsolada {
    pub rotulo: String,
    pub pessoa: String,
    pub area_id: String,
    pub pasta_rel: String,
    pub host_exato_destino: String,
    pub url_lancador: String,
    pub nome_cookie_host: String,
    pub criado_em_s: i64,
    pub ultima_atividade_em_s: i64,
    pub expira_em_s: i64,
    pub revogado: bool,
}

fn validar_dominio_publicados(dominio: &str) -> Result<String, ErroC5> {
    let d = dominio.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty()
        || !d.contains('.')
        || d.len() > 190
        || !d
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return Err(ErroC5::invalido(
            "previa.dominio_invalido",
            "Domínio registrável separado de publicados inválido.",
        ));
    }
    Ok(d)
}

/// Emite passe de prévia HTML isolada (`POST /previa-isolada/bilhete`, `C5-15.2`), verificando
/// colisão contra rótulos ocupados (`409 previa.colisao_rotulo`).
#[allow(clippy::too_many_arguments)]
pub fn emitir_passe_previa_isolada(
    ctx: &ContextoAutorizacaoC5,
    segredo: &[u8],
    dominio_publicados: Option<&str>,
    pessoa: &str,
    area_id: &str,
    caminho_html_bruto: &str,
    rotulos_ocupados: &BTreeSet<String>,
    agora_s: i64,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<PassePreviaIsolada, ErroC5> {
    // Emissão do bilhete é rota POST (`C5-04.1.2`): exige proteção CSRF (`ctx.origem_valida`)
    // sem exigir papel de escrita na área (membro somente_leitura continua podendo abrir prévia).
    if ctx.parametro_proibido_na_query {
        return Err(ErroC5::nao_autenticado(
            "acesso.parametro_proibido",
            "Credenciais ou bilhetes não são permitidos na query string (CM-18).",
        ));
    }
    if ctx.cookie_legado_ou_auxiliar || !ctx.autenticado {
        return Err(ErroC5::nao_autenticado(
            "acesso.nao_autenticado",
            "Autenticação obrigatória para emitir bilhete de prévia isolada.",
        ));
    }
    if ctx.origem_nativa_com_cookie || !ctx.origem_valida {
        return Err(ErroC5::proibido(
            "acesso.origem_negada",
            "Emissão POST de bilhete de prévia isolada exige Origin válido (C-15/CM-17).",
        ));
    }
    let dec = avaliar_acesso_caminho_arquivo(
        ctx,
        area_id,
        caminho_html_bruto,
        false,
        false,
        false,
        false,
        aditivas,
    )?;
    let Some(dom_bruto) = dominio_publicados.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(ErroC5::nao_implementado(
            "previa.dominio_publicados_nao_configurado",
            "Domínio separado de publicados não está configurado nesta instalação.",
        ));
    };
    let dominio = validar_dominio_publicados(dom_bruto)?;
    let lower = dec.caminho_normalizado.to_ascii_lowercase();
    if !(lower.ends_with(".html") || lower.ends_with(".htm")) {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "previa.somente_html",
            "Prévia isolada aceita exclusivamente arquivos .html ou .htm.",
        ));
    }
    let pasta_rel = match dec.caminho_normalizado.rsplit_once('/') {
        Some((dir, _)) => dir.to_owned(),
        None => String::new(),
    };
    let rotulo = derivar_rotulo_previa_isolada(segredo, pessoa, area_id, &pasta_rel)?;
    if rotulos_ocupados.contains(&rotulo) {
        return Err(ErroC5::conflito(
            "previa.colisao_rotulo",
            "Rótulo de prévia isolada colide com rótulo já em uso.",
        ));
    }
    let cookie_sufixo = gerar_token_csprng_hex(8)?;
    let host_exato_destino = format!("{rotulo}.{dominio}");
    let url_lancador = format!("/previas/{rotulo}/abrir");

    Ok(PassePreviaIsolada {
        rotulo,
        pessoa: pessoa.to_owned(),
        area_id: area_id.to_owned(),
        pasta_rel,
        host_exato_destino,
        url_lancador,
        nome_cookie_host: format!("__Host-previa_{cookie_sufixo}"),
        criado_em_s: agora_s,
        ultima_atividade_em_s: agora_s,
        expira_em_s: agora_s.saturating_add(PREVIA_ISOLADA_TTL_MAX_S),
        revogado: false,
    })
}

/// Verifica se o passe de prévia isolada está ativo (`12 h` teto absoluto, `10 min` ociosidade,
/// revogação e relógio fail-closed).
pub fn passe_previa_isolada_ativo(passe: &PassePreviaIsolada, agora_s: i64) -> bool {
    if passe.revogado {
        return false;
    }
    if agora_s < passe.criado_em_s || agora_s < passe.ultima_atividade_em_s {
        return false;
    }
    if agora_s >= passe.expira_em_s {
        return false;
    }
    if agora_s.saturating_sub(passe.criado_em_s) >= PREVIA_ISOLADA_TTL_MAX_S {
        return false;
    }
    agora_s.saturating_sub(passe.ultima_atividade_em_s) < PREVIA_ISOLADA_OCIOSIDADE_S
}

/// Resolve um caminho pedido na origem da prévia isolada (`C5-15.2`), confinando estritamente à
/// pasta base e descendentes: `..`, `%2e%2e`, `%252e`, `\`, absoluto, `/_nucleo/ponte/*` ou
/// qualquer caminho `C5-07` devolvem sempre **`404 previa.nao_encontrado`** sem oráculo.
pub fn resolver_caminho_previa_isolada(
    pasta_base_rel: &str,
    pedido_bruto: &str,
    aditivas: &RegrasCaminhoAditivas,
) -> Result<String, ErroC5> {
    let nao_encontrado = || {
        ErroC5::nao_encontrado(
            "previa.nao_encontrado",
            "Recurso não encontrado na prévia isolada.",
        )
    };
    let bruto_low = pedido_bruto.to_ascii_lowercase();
    if pedido_bruto.is_empty()
        || pedido_bruto.starts_with('/')
        || bruto_low.starts_with("_nucleo/ponte/")
        || bruto_low == "_nucleo/ponte"
    {
        return Err(nao_encontrado());
    }
    let decodificado = decodificar_percent_uma_vez(pedido_bruto).map_err(|_| nao_encontrado())?;
    let dec_low = decodificado.to_ascii_lowercase();
    if decodificado.starts_with('/')
        || decodificado.contains('\\')
        || decodificado.contains('\0')
        || decodificado.contains(':')
        || dec_low.starts_with("_nucleo/ponte/")
        || dec_low == "_nucleo/ponte"
    {
        return Err(nao_encontrado());
    }
    let comps_pedido = validar_caminho_relativo_c5(&decodificado).map_err(|_| nao_encontrado())?;
    if comps_pedido
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("_nucleo") && w[1].eq_ignore_ascii_case("ponte"))
    {
        return Err(nao_encontrado());
    }
    let base_norm =
        normalizar_pasta_previa_isolada(pasta_base_rel).map_err(|_| nao_encontrado())?;
    let completo = if base_norm.is_empty() {
        comps_pedido.join("/")
    } else {
        format!("{base_norm}/{}", comps_pedido.join("/"))
    };

    let classificacao =
        classificar_caminho_com_aditivas(&completo, aditivas).map_err(|_| nao_encontrado())?;
    if classificacao != ClassificacaoCaminho::Comum {
        return Err(nao_encontrado());
    }
    Ok(completo)
}

/// Valida acesso à rota de estado opcional `/_nucleo/previa/estado` (`C5-15.2`, tabela `CM-21`):
/// restringe estritamente a `GET` e `PUT`, recusa `OPTIONS` cross-origin (`403`), exige cookie
/// `__Host-previa_<id>` (`401`), estado habilitado (`403`) e `FetchSite::SameOrigin` sem
/// `origin_cross_origin` tanto em `GET` quanto em `PUT`.
#[allow(clippy::too_many_arguments)]
pub fn validar_acesso_estado_previa_isolada(
    estado_habilitado: bool,
    metodo_http: &str,
    cookie_host_previa_valido: bool,
    fetch_site: FetchSite,
    origin_cross_origin: bool,
    tamanho_payload_bytes: usize,
) -> Result<BTreeMap<String, String>, ErroC5> {
    let metodo = metodo_http.trim().to_ascii_uppercase();
    if metodo == "OPTIONS" && origin_cross_origin {
        return Err(ErroC5::proibido(
            "previa.cors_proibido",
            "Requisições cross-origin OPTIONS não são permitidas em /_nucleo/previa/estado.",
        ));
    }
    if !matches!(metodo.as_str(), "GET" | "PUT") {
        return Err(ErroC5::novo(
            405,
            "previa.metodo_nao_permitido",
            "/_nucleo/previa/estado aceita exclusivamente GET e PUT.",
            false,
        ));
    }
    if !cookie_host_previa_valido {
        return Err(ErroC5::nao_autenticado(
            "previa.cookie_obrigatorio",
            "Cookie __Host-previa_<id> válido é obrigatório.",
        ));
    }
    if !estado_habilitado {
        return Err(ErroC5::proibido(
            "previa.estado_desabilitado",
            "Persistência de estado de prévia isolada está desligada nesta instalação.",
        ));
    }
    if fetch_site != FetchSite::SameOrigin || origin_cross_origin {
        return Err(ErroC5::proibido(
            "previa.mesma_origem_obrigatoria",
            "Acesso a /_nucleo/previa/estado exige Sec-Fetch-Site: same-origin e mesma origem.",
        ));
    }
    if metodo == "PUT" && tamanho_payload_bytes > PREVIA_ISOLADA_ESTADO_MAX_BYTES {
        return Err(ErroC5::grande_demais(
            "previa.estado_grande_demais",
            "Estado da prévia isolada excede o limite de 1 MiB.",
        ));
    }
    Ok(cabecalhos_estado_previa_isolada())
}

/// Cabeçalhos `CM-21` (classe 1): Lançador `/previas/{rotulo}/abrir` na origem do núcleo.
pub fn cabecalhos_lancador_previa_isolada(
    rotulo: &str,
    dominio_publicados: &str,
) -> Result<BTreeMap<String, String>, ErroC5> {
    let dom = validar_dominio_publicados(dominio_publicados)?;
    if !rotulo.starts_with(PREFIXO_ROTULO_PREVIA_ISOLADA)
        || rotulo.len() != 28
        || !rotulo
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(ErroC5::invalido(
            "previa.rotulo_invalido",
            "Rótulo de prévia isolada inválido.",
        ));
    }
    let mut h = BTreeMap::new();
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert(
        "content-security-policy".to_owned(),
        format!(
            "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action https://{rotulo}.{dom}"
        ),
    );
    h.insert("referrer-policy".to_owned(), "strict-origin".to_owned());
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    Ok(h)
}

/// Cabeçalhos `CM-21` (classe 2): Troca `/_nucleo/entrar` no host da prévia isolada.
pub fn cabecalhos_troca_entrar_previa_isolada() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert(
        "content-security-policy".to_owned(),
        CSP_TROCA_E_ESTADO.to_owned(),
    );
    h.insert("referrer-policy".to_owned(), "no-referrer".to_owned());
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    h
}

/// Cabeçalhos `CM-21` (classe 3): Estado `/_nucleo/previa/estado` (zero cabeçalho CORS, `CM-20.4`).
pub fn cabecalhos_estado_previa_isolada() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert(
        "content-security-policy".to_owned(),
        CSP_TROCA_E_ESTADO.to_owned(),
    );
    h.insert(
        "cross-origin-resource-policy".to_owned(),
        "same-origin".to_owned(),
    );
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    h
}

/// Cabeçalhos `CM-21` (classe 4): Documento e ativos na origem isolada (`CSP_PREVIA_ISOLADA`).
pub fn cabecalhos_documento_previa_isolada() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("cache-control".to_owned(), "no-store".to_owned());
    h.insert(
        "content-security-policy".to_owned(),
        CSP_PREVIA_ISOLADA.to_owned(),
    );
    h.insert(
        "cross-origin-opener-policy".to_owned(),
        "same-origin".to_owned(),
    );
    h.insert(
        "cross-origin-resource-policy".to_owned(),
        "same-origin".to_owned(),
    );
    h.insert(
        "permissions-policy".to_owned(),
        PERMISSIONS_POLICY_PREVIA_ISOLADA.to_owned(),
    );
    h.insert("referrer-policy".to_owned(), "no-referrer".to_owned());
    h.insert("x-content-type-options".to_owned(), "nosniff".to_owned());
    h.insert("x-dns-prefetch-control".to_owned(), "off".to_owned());
    h.insert("x-frame-options".to_owned(), "DENY".to_owned());
    h
}

/// Página de planilha literal resultante do parser CSV/TSV (`C5-16.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginaPlanilhaLiteral {
    pub pagina: usize,
    pub total_linhas: usize,
    pub linhas: Vec<Vec<String>>,
    pub colunas_truncadas: bool,
    pub tem_proxima_pagina: bool,
    pub celulas_sempre_literais: bool,
}

/// Retorna `true` se o texto começa com prefixo de fórmula de planilha (`=`, `+`, `-`, `@`, `\t`, `\r`).
pub fn celula_possui_prefixo_formula(celula: &str) -> bool {
    matches!(
        celula.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    )
}

fn parsear_linhas_delim(texto: &str, delim: char) -> (Vec<Vec<String>>, bool) {
    let mut linhas: Vec<Vec<String>> = Vec::new();
    let mut linha_atual: Vec<String> = Vec::new();
    let mut campo = String::new();
    let mut em_aspas = false;
    let mut colunas_truncadas = false;
    let mut chars = texto.chars().peekable();

    while let Some(ch) = chars.next() {
        if em_aspas {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    campo.push('"');
                } else {
                    em_aspas = false;
                }
            } else {
                campo.push(ch);
            }
            continue;
        }
        if ch == '"' && campo.is_empty() {
            em_aspas = true;
        } else if ch == delim {
            if linha_atual.len() < CSV_MAX_COLUNAS {
                linha_atual.push(std::mem::take(&mut campo));
            } else {
                campo.clear();
                colunas_truncadas = true;
            }
        } else if ch == '\r' || ch == '\n' {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            if linha_atual.len() < CSV_MAX_COLUNAS {
                linha_atual.push(std::mem::take(&mut campo));
            } else {
                campo.clear();
                colunas_truncadas = true;
            }
            linhas.push(std::mem::take(&mut linha_atual));
        } else {
            campo.push(ch);
        }
    }
    if !campo.is_empty() || !linha_atual.is_empty() {
        if linha_atual.len() < CSV_MAX_COLUNAS {
            linha_atual.push(campo);
        } else {
            colunas_truncadas = true;
        }
        linhas.push(linha_atual);
    }
    (linhas, colunas_truncadas)
}

/// Parseia CSV/TSV com teto `4 MiB`, `10.000` linhas por página, `256` colunas e todas as células
/// devolvidas como strings estritamente literais (nunca avaliadas como fórmula, `C5-16.1`).
pub fn parsear_csv_tsv_paginado(
    bytes: &[u8],
    eh_tsv: bool,
    pagina: usize,
) -> Result<PaginaPlanilhaLiteral, ErroC5> {
    if pagina == 0 {
        return Err(ErroC5::invalido(
            "office.pagina_invalida",
            "Número de página deve ser >= 1.",
        ));
    }
    if bytes.len() > LIMITE_CSV_BYTES {
        return Err(ErroC5::grande_demais(
            "office.csv_grande_demais",
            "Arquivo CSV/TSV excede o teto de 4 MiB.",
        ));
    }
    if bytes.contains(&0u8) {
        return Err(ErroC5::tipo_midia_nao_suportado(
            "office.csv_invalido",
            "Arquivo CSV/TSV contém byte nulo.",
        ));
    }
    let texto = std::str::from_utf8(bytes).map_err(|_| {
        ErroC5::tipo_midia_nao_suportado(
            "office.csv_invalido",
            "Arquivo CSV/TSV não é UTF-8 válido.",
        )
    })?;
    let texto_limpo = texto.strip_prefix('\u{FEFF}').unwrap_or(texto);
    let delim = if eh_tsv { '\t' } else { ',' };
    let (todas, colunas_truncadas) = parsear_linhas_delim(texto_limpo, delim);
    let total_linhas = todas.len();
    let inicio = pagina
        .saturating_sub(1)
        .saturating_mul(CSV_MAX_LINHAS_POR_PAGINA);
    let fim = inicio
        .saturating_add(CSV_MAX_LINHAS_POR_PAGINA)
        .min(total_linhas);
    let linhas = todas
        .get(inicio..fim)
        .map(|s| s.to_vec())
        .unwrap_or_default();
    let tem_proxima_pagina = fim < total_linhas;

    Ok(PaginaPlanilhaLiteral {
        pagina,
        total_linhas,
        linhas,
        colunas_truncadas,
        tem_proxima_pagina,
        celulas_sempre_literais: true,
    })
}

/// Tipo de saída somente leitura da conversão Office (`C5-16.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoSaidaOffice {
    PdfRasterizado,
    PlanilhaJsonLiteral,
}

/// Especificação de sandbox sem rede e sem macros da conversão Office (`C5-16.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspecificacaoSandboxOffice {
    pub network_none: bool,
    pub ip_address_deny_any: bool,
    pub no_new_privileges: bool,
    pub protect_system_strict: bool,
    pub protect_home: bool,
    pub private_tmp: bool,
    pub rlimit_as_bytes: u64,
    pub rlimit_cpu_s: u64,
    pub timeout_parede_s: u64,
    pub nice: i32,
    pub macros_desabilitadas: bool,
    pub xxe_e_links_externos_bloqueados: bool,
}

pub const fn especificacao_sandbox_office() -> EspecificacaoSandboxOffice {
    EspecificacaoSandboxOffice {
        network_none: true,
        ip_address_deny_any: true,
        no_new_privileges: true,
        protect_system_strict: true,
        protect_home: true,
        private_tmp: true,
        rlimit_as_bytes: OFFICE_RLIMIT_AS_BYTES,
        rlimit_cpu_s: OFFICE_TIMEOUT_S,
        timeout_parede_s: OFFICE_TIMEOUT_S,
        nice: 10,
        macros_desabilitadas: true,
        xxe_e_links_externos_bloqueados: true,
    }
}

/// Valida pedido de conversão Office (`<= 30 MiB`, extensões aceitas, conversor disponível, `C5-16.2`).
pub fn validar_pedido_office(
    nome_arquivo: &str,
    tamanho_bytes: u64,
    conversor_disponivel: bool,
) -> Result<TipoSaidaOffice, ErroC5> {
    let ext = nome_arquivo
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase());
    let saida = match ext.as_deref() {
        Some("docx" | "odt" | "pptx" | "odp") => TipoSaidaOffice::PdfRasterizado,
        Some("xlsx" | "ods") => TipoSaidaOffice::PlanilhaJsonLiteral,
        _ => {
            return Err(ErroC5::tipo_midia_nao_suportado(
                "office.formato_nao_suportado",
                "Formato não suportado para prévia Office.",
            ));
        }
    };
    if tamanho_bytes > LIMITE_OFFICE_BYTES {
        return Err(ErroC5::grande_demais(
            "arquivo.grande_demais",
            "Documento Office excede o teto de 30 MiB.",
        ));
    }
    if !conversor_disponivel {
        return Err(ErroC5::nao_implementado(
            "previa.conversor_indisponivel",
            "Conversor de prévia Office não está instalado neste ambiente.",
        ));
    }
    Ok(saida)
}

/// Controlador de conversão Office (`1` simultânea, fila máx `8`, cache LRU `1 GiB` / `30 d`).
#[derive(Debug, Clone)]
pub struct ControladorConversaoOffice {
    em_execucao: usize,
    fila_espera: usize,
    cache: CacheLruBytes<Vec<u8>>,
}

impl ControladorConversaoOffice {
    pub fn novo() -> Self {
        Self::com_capacidade_bytes(OFFICE_CACHE_LRU_BYTES)
    }

    pub fn com_capacidade_bytes(capacidade_bytes: u64) -> Self {
        Self {
            em_execucao: 0,
            fila_espera: 0,
            cache: CacheLruBytes::novo(capacidade_bytes, 4_096, Some(OFFICE_CACHE_TTL_S)),
        }
    }

    pub fn chave_cache(etag_forte: &str, tipo_saida: TipoSaidaOffice) -> String {
        let sufixo = match tipo_saida {
            TipoSaidaOffice::PdfRasterizado => "pdf",
            TipoSaidaOffice::PlanilhaJsonLiteral => "json",
        };
        format!("{etag_forte}:{sufixo}")
    }

    /// Consulta o cache conferindo `C5-04`/`C5-07` antes de qualquer leitura (`C5-16.2`).
    #[allow(clippy::too_many_arguments)]
    pub fn consultar_cache(
        &mut self,
        ctx: &ContextoAutorizacaoC5,
        area_id: &str,
        caminho_bruto: &str,
        etag_forte: &str,
        tipo_saida: TipoSaidaOffice,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<Option<Vec<u8>>, ErroC5> {
        avaliar_acesso_caminho_arquivo(
            ctx,
            area_id,
            caminho_bruto,
            false,
            true,
            false,
            false,
            aditivas,
        )?;
        let chave = Self::chave_cache(etag_forte, tipo_saida);
        Ok(self.cache.obter(&chave, agora_s).cloned())
    }

    pub fn gravar_cache(
        &mut self,
        etag_forte: &str,
        tipo_saida: TipoSaidaOffice,
        dados: Vec<u8>,
        agora_s: i64,
    ) -> bool {
        let tam = dados.len() as u64;
        let chave = Self::chave_cache(etag_forte, tipo_saida);
        self.cache.inserir(chave, dados, tam, agora_s)
    }

    pub fn cache_bytes_usados(&self) -> u64 {
        self.cache.bytes_usados()
    }

    /// Adquire execução imediata (`true`) ou entra na fila (`false`, máx `8`; acima → `429`).
    pub fn solicitar_conversao(&mut self) -> Result<bool, ErroC5> {
        if self.em_execucao < OFFICE_MAX_CONVERSOES_SIMULTANEAS {
            self.em_execucao += 1;
            return Ok(true);
        }
        if self.fila_espera >= OFFICE_MAX_FILA_CONVERSAO {
            return Err(ErroC5::muitas_requisicoes(
                "previa.fila_cheia",
                "Fila de conversões Office cheia (máximo 8 pedidos em espera).",
            )
            .com_detalhes(json!({ "retry_after_s": 10 })));
        }
        self.fila_espera += 1;
        Ok(false)
    }

    pub fn concluir_conversao(&mut self) {
        if self.fila_espera > 0 {
            self.fila_espera -= 1;
        } else {
            self.em_execucao = self.em_execucao.saturating_sub(1);
        }
    }
}

impl Default for ControladorConversaoOffice {
    fn default() -> Self {
        Self::novo()
    }
}

// =========================================================================
// 7. Evento efêmero `abrir_arquivo` (`C5-17`, `REC-07`, `W-82`, `PS-C1`)
// =========================================================================

/// Tipo de alvo da ferramenta MCP `abrir_arquivo` (`C5-17.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAlvoAbrirArquivo {
    Arquivo,
    Pasta,
}

/// Pedido da ferramenta MCP `abrir_arquivo` (`C5-17.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PedidoAbrirArquivo {
    pub area_sessao: String,
    pub area_alvo: String,
    pub no_id: String,
    pub sessao_id: String,
    pub dono_sessao: String,
    pub caminho_bruto: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linha: Option<u32>,
    pub tipo: TipoAlvoAbrirArquivo,
    pub eh_symlink: bool,
}

/// Evento SSE efêmero emitido exclusivamente ao vivo para o `dono_sessao` (`C5-17.2/.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoEfemeroAbrirArquivo {
    pub nome_evento_sse: String,
    pub incluir_id_cursor: bool,
    pub persistir_em_replay: bool,
    pub destinatario_exclusivo: String,
    pub area: String,
    pub no: String,
    pub sessao: String,
    pub caminho: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linha: Option<u32>,
}

/// Controlador de taxa (`10 eventos/min` por sessão, LRU `O(1)` + relógio fail-closed) e validação
/// completa de `abrir_arquivo` (`C5-17`).
#[derive(Debug, Clone)]
pub struct ControladorAbrirArquivo {
    limitador_taxa: LimitadorTaxaLru,
}

impl ControladorAbrirArquivo {
    pub fn novo(capacidade_sessoes_lru: usize) -> Self {
        Self {
            limitador_taxa: LimitadorTaxaLru::novo(
                capacidade_sessoes_lru,
                ABRIR_ARQUIVO_JANELA_S,
                ABRIR_ARQUIVO_TAXA_MAX_POR_MIN,
            ),
        }
    }

    /// Valida `C5-04`, `S-22`, pertencimento à área da sessão, `C5-05..C5-07`, `linha` `1..=1_000_000`,
    /// proíbe symlinks/terminal/navegador/`/pdf/original` e aplica taxa `10/min` por sessão.
    pub fn preparar_evento(
        &mut self,
        ctx: &ContextoAutorizacaoC5,
        pedido: &PedidoAbrirArquivo,
        agora_s: i64,
        aditivas: &RegrasCaminhoAditivas,
    ) -> Result<EventoEfemeroAbrirArquivo, ErroC5> {
        // Primeiro valida C5-04 + S-22 (zero oráculo antes de inspecionar caminho).
        validar_autorizacao_c5(ctx, TipoOperacaoC5::Leitura, true, true)?;
        validar_id_area(&pedido.area_sessao)?;
        validar_id_area(&pedido.area_alvo)?;
        if pedido.area_sessao != pedido.area_alvo {
            return Err(ErroC5::proibido(
                "abrir_arquivo.area_divergente",
                "abrir_arquivo só pode abrir caminhos pertencentes à área da sessão.",
            ));
        }
        if pedido.sessao_id.trim().is_empty() || pedido.dono_sessao.trim().is_empty() {
            return Err(ErroC5::invalido(
                "abrir_arquivo.sessao_invalida",
                "Sessão ou dono da sessão inválido.",
            ));
        }
        // Recusa explícita de prefixos de esquema ou rota de API (`PS-C1`), sem bloquear arquivos
        // legítimos do repositório como `src/terminal/mod.rs`, `docs/pdf/original.md` ou `api/routes.rs`.
        let low = pedido.caminho_bruto.trim().to_ascii_lowercase();
        if low.starts_with("/api/")
            || low.starts_with("api/v1/")
            || low.starts_with("http://")
            || low.starts_with("https://")
            || low.starts_with("javascript:")
            || low.starts_with("data:")
            || low.starts_with("file:")
        {
            return Err(ErroC5::proibido(
                "abrir_arquivo.destino_proibido",
                "abrir_arquivo nunca aciona terminal, navegador nem /pdf/original (PS-C1).",
            ));
        }

        // Valida `C5-05..C5-07` ANTES de `eh_symlink` para que `.git/HEAD` symlink devolva `404`
        // sem oráculo (em vez de `403 arquivo.symlink_recusado`).
        let dec = avaliar_acesso_caminho_arquivo(
            ctx,
            &pedido.area_alvo,
            &pedido.caminho_bruto,
            false,
            false,
            false,
            false,
            aditivas,
        )?;
        if pedido.eh_symlink {
            return Err(ErroC5::proibido(
                "arquivo.symlink_recusado",
                "abrir_arquivo recusa links simbólicos.",
            ));
        }
        if let Some(linha) = pedido.linha
            && !(ABRIR_ARQUIVO_LINHA_MIN..=ABRIR_ARQUIVO_LINHA_MAX).contains(&linha)
        {
            return Err(ErroC5::invalido(
                "abrir_arquivo.linha_invalida",
                "linha deve ser inteiro positivo entre 1 e 1.000.000.",
            ));
        }

        if let DecisaoTaxaLru::Limitado { retry_after_s } =
            self.limitador_taxa.registrar(&pedido.sessao_id, agora_s)
        {
            return Err(ErroC5::muitas_requisicoes(
                "abrir_arquivo.limite_taxa",
                "Limite de 10 eventos abrir_arquivo por minuto na sessão atingido.",
            )
            .com_detalhes(json!({ "retry_after_s": retry_after_s })));
        }

        let nome_evento_sse = match pedido.tipo {
            TipoAlvoAbrirArquivo::Arquivo => "tela.abrir_arquivo".to_owned(),
            TipoAlvoAbrirArquivo::Pasta => "tela.abrir_pasta".to_owned(),
        };

        Ok(EventoEfemeroAbrirArquivo {
            nome_evento_sse,
            incluir_id_cursor: false,
            persistir_em_replay: false,
            destinatario_exclusivo: pedido.dono_sessao.clone(),
            area: pedido.area_alvo.clone(),
            no: pedido.no_id.clone(),
            sessao: pedido.sessao_id.clone(),
            caminho: dec.caminho_normalizado,
            linha: match pedido.tipo {
                TipoAlvoAbrirArquivo::Arquivo => pedido.linha,
                TipoAlvoAbrirArquivo::Pasta => None,
            },
        })
    }
}
