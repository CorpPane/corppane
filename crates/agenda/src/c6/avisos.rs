//! Domínio puro de avisos do Caderno 6 (`C6-15`, `C6-16.1`, `C6-17.1/.2/.3`):
//! - `PoliticaAviso` (`quando_precisar`, `sempre`, `so_erro`) com normalização de kebab-case;
//! - Extração segura de `[avisar]` no texto final do agente (ignorando blocos cercados
//!   ```` ```...``` ```` e `~~~...~~~`, fechados ou não fechados, olhando só as últimas `5`
//!   linhas não vazias);
//! - Matriz de decisão no fechamento da rotina (`C6-15.2/.3`);
//! - Validação anti-Open-Redirect `validar_rota_destino` (`C6-16.1`, `W-92`);
//! - Geração de `ref_push` opaco CSPRNG `>= 128 bits` (`32` hex minúsculos);
//! - Validação estrita de `chave_dedupe` de rede (`rede.<tipo>:<ref>`, `EP11-07`);
//! - Constantes e avaliador determinístico de limites de taxa, deduplicação (`6 h`),
//!   cooldown de push (`60 s`) e aviso consolidado de supressão (`15 min`).

use std::collections::{BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};

use crate::c6::redacao::{
    RedatorSegredos, SINAL_M73_CONTROLE, SINAL_M73_DIRECAO, SINAL_M73_LARGURA_ZERO,
    remover_controles_e_ansi, truncar_utf8_chars,
};

/// Quantidade máxima de linhas não vazias ao final da resposta analisadas para `[avisar]`.
pub const MAX_LINHAS_FINAIS_AVISAR: usize = 5;

/// Limites de texto de `avisos_central` (`C6-15`, `C6-17.3`).
pub const MAX_TITULO_AVISO_CHARS: usize = 140;
pub const MAX_DETALHE_AVISO_CHARS: usize = 300;
pub const MAX_CHAVE_DEDUPE_CHARS: usize = 128;
pub const MAX_ROTA_DESTINO_BYTES: usize = 512;

/// Tamanho de `ref_push` CSPRNG (`16` bytes = `128` bits = `32` chars hex minúsculos).
pub const REF_PUSH_BYTES: usize = 16;
pub const REF_PUSH_HEX_LEN: usize = 32;

/// Constantes de taxa, deduplicação, cooldown e supressão (`C6-17.1/.2`).
pub const LIMITE_AVISOS_HORA_ROTINA_SCRIPT: u32 = 10;
pub const RAJADA_AVISOS_ROTINA_SCRIPT: u32 = 3;
pub const LIMITE_AVISOS_HORA_CLI_OU_APP: u32 = 60;
pub const JANELA_RATE_LIMIT_AVISOS_S: i64 = 3_600;
pub const COOLDOWN_PUSH_AVISO_S: i64 = 60;
pub const JANELA_DEDUPE_AVISO_S: i64 = 6 * 3_600;
pub const JANELA_SUPRESSAO_CONSOLIDADA_S: i64 = 15 * 60;

/// Intervalo de reposição de 1 token para rotina/script (`3600 / 10 = 360 s`).
const INTERVALO_REPOSICAO_ROTINA_S: i64 =
    JANELA_RATE_LIMIT_AVISOS_S / LIMITE_AVISOS_HORA_ROTINA_SCRIPT as i64;

const ESQUEMAS_PROIBIDOS_ROTA: &[&str] = &[
    "http:",
    "https:",
    "javascript:",
    "vbscript:",
    "data:",
    "file:",
    "ftp:",
    "ws:",
    "wss:",
    "blob:",
    "about:",
    "mailto:",
];

/// Erro tipado do domínio de avisos (`C6-15..C6-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroAvisoC6 {
    pub codigo: String,
    pub mensagem: String,
}

impl ErroAvisoC6 {
    pub fn novo(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
        }
    }
}

impl fmt::Display for ErroAvisoC6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.codigo, self.mensagem)
    }
}

impl Error for ErroAvisoC6 {}

impl From<ErroAvisoC6> for Recusa {
    fn from(erro: ErroAvisoC6) -> Self {
        if erro.codigo == "aviso.entropia_indisponivel" {
            Recusa::erro_interno(erro.mensagem)
        } else {
            Recusa::entrada_invalida(erro.mensagem)
        }
    }
}

// =============================================================================
// C6-15 — Política de aviso, parser `[avisar]` e matriz de decisão
// =============================================================================

/// Política de aviso de uma rotina de agente (`C6-15.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaAviso {
    #[default]
    #[serde(alias = "quando-precisar")]
    QuandoPrecisar,
    Sempre,
    #[serde(alias = "so-erro")]
    SoErro,
}

impl PoliticaAviso {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuandoPrecisar => "quando_precisar",
            Self::Sempre => "sempre",
            Self::SoErro => "so_erro",
        }
    }

    /// Interpreta `politica_aviso`, aceitando `"quando-precisar"` e `"so-erro"` do frontmatter
    /// `.md` e normalizando para os valores canônicos `snake_case`.
    pub fn parse(s: &str) -> Result<Self, ErroAvisoC6> {
        let norm = s.trim().to_ascii_lowercase();
        match norm.as_str() {
            "quando_precisar" | "quando-precisar" => Ok(Self::QuandoPrecisar),
            "sempre" => Ok(Self::Sempre),
            "so_erro" | "so-erro" => Ok(Self::SoErro),
            _ => Err(ErroAvisoC6::novo(
                "aviso.politica_invalida",
                format!(
                    "politica_aviso inválida '{}'; esperado quando_precisar, sempre ou so_erro.",
                    s.trim()
                ),
            )),
        }
    }
}

impl FromStr for PoliticaAviso {
    type Err = ErroAvisoC6;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Gravidade de um aviso (`avisos_central.gravidade`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GravidadeAviso {
    #[default]
    Info,
    Atencao,
    Critico,
}

impl GravidadeAviso {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Atencao => "atencao",
            Self::Critico => "critico",
        }
    }
}

/// Sinal explícito de aviso capturado no fechamento do turno (`[avisar]` ou ferramenta `sinalizar_aviso`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origem", rename_all = "snake_case")]
pub enum SinalAvisoTurno {
    MarcadorTexto {
        texto: String,
    },
    FerramentaSinalizar {
        texto: String,
        gravidade: Option<GravidadeAviso>,
    },
}

impl SinalAvisoTurno {
    pub fn texto(&self) -> &str {
        match self {
            Self::MarcadorTexto { texto } | Self::FerramentaSinalizar { texto, .. } => texto,
        }
    }

    pub fn gravidade(&self) -> Option<GravidadeAviso> {
        match self {
            Self::MarcadorTexto { .. } => None,
            Self::FerramentaSinalizar { gravidade, .. } => *gravidade,
        }
    }
}

/// Motivo da decisão de emitir aviso no fechamento de rotina (`C6-15.2/.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoDecisaoAviso {
    FalhaTecnica,
    MarcadorOuFerramenta,
    PoliticaSempreComMarcador,
    PoliticaSempreResumo,
}

/// Resultado da matriz de decisão [`decidir_aviso_rotina`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoAvisoRotina {
    Silenciar,
    Emitir {
        motivo: MotivoDecisaoAviso,
        gravidade: GravidadeAviso,
        mensagem: String,
        rota_destino: Option<String>,
    },
}

/// Extrai o marcador `^\[avisar\]\s+(.+)$` (case-insensitive em `[avisar]`) do texto final
/// produzido pelo agente no fechamento do turno (`C6-15.3`):
/// - Remove blocos cercados de código (```` ```...``` ```` e `~~~...~~~`, fechados ou não fechados até o fim);
/// - Considera exclusivamente as **últimas `5` linhas não vazias** fora de blocos de código;
/// - Normaliza a mensagem (`1..=300` escalares UTF-8, removendo controles C0/DEL/C1).
///
/// Havendo mais de um marcador válido nas últimas 5 linhas não vazias, retorna o último
/// (mais próximo do encerramento do turno).
pub fn extrair_marcador_avisar(texto_final_agente: &str) -> Option<String> {
    let fora_de_codigo = remover_blocos_cercados(texto_final_agente);
    let nao_vazias: Vec<&str> = fora_de_codigo
        .into_iter()
        .filter(|linha| !linha.trim().is_empty())
        .collect();
    if nao_vazias.is_empty() {
        return None;
    }

    let inicio = nao_vazias.len().saturating_sub(MAX_LINHAS_FINAIS_AVISAR);
    let ultimas = &nao_vazias[inicio..];

    for &linha in ultimas.iter().rev() {
        if let Some(msg) = extrair_de_linha_avisar(linha) {
            return Some(msg);
        }
    }
    None
}

/// Deduplica eventual chamada à ferramenta interna `sinalizar_aviso` contra o marcador `[avisar]`
/// do mesmo turno (`C6-15.3`), retornando no máximo 1 sinal unificado.
pub fn unificar_sinal_aviso_turno(
    texto_final_agente: &str,
    ferramenta_sinalizar: Option<(&str, Option<GravidadeAviso>)>,
) -> Option<SinalAvisoTurno> {
    if let Some((texto_ferramenta, gravidade)) = ferramenta_sinalizar
        && let Some(norm) = normalizar_mensagem_aviso(texto_ferramenta, MAX_DETALHE_AVISO_CHARS)
    {
        return Some(SinalAvisoTurno::FerramentaSinalizar {
            texto: norm,
            gravidade,
        });
    }
    extrair_marcador_avisar(texto_final_agente)
        .map(|texto| SinalAvisoTurno::MarcadorTexto { texto })
}

/// Gravidade do aviso de `[avisar]`/`sinalizar_aviso` sem gravidade explícita: é chamado ao dono
/// (`C6-15.3`), então entra em "Precisa de ti" (`atencao`), não em `info`.
pub const GRAVIDADE_CHAMADO_AO_DONO: GravidadeAviso = GravidadeAviso::Atencao;

/// Implementa exatamente a matriz de decisão de `C6-15.2/.3`:
/// - **Falha técnica** avisa sempre, independentemente de `politica`;
/// - **`so_erro`** silencia em conclusão bem-sucedida (ignorando `[avisar]`/`sinalizar_aviso`);
/// - **`quando_precisar`** avisa em sucesso somente com `[avisar]`/`sinalizar_aviso`, definindo
///   `rota_destino = "/conversas/<sessao_id>"` quando `sessao_id` é válido, com gravidade
///   [`GRAVIDADE_CHAMADO_AO_DONO`] quando o sinal não traz a sua;
/// - **`sempre`** avisa em todo sucesso usando o texto de `[avisar]`/`sinalizar_aviso` se houver,
///   ou `resumo_opcional` normalizado em `<= 140` chars UTF-8.
pub fn decidir_aviso_rotina(
    politica: PoliticaAviso,
    falha_tecnica: bool,
    marcador_ou_ferramenta: Option<&SinalAvisoTurno>,
    resumo_opcional: Option<&str>,
    sessao_id: Option<&str>,
) -> DecisaoAvisoRotina {
    let rota_destino = montar_rota_conversa(sessao_id);

    if falha_tecnica {
        let mensagem = resumo_opcional
            .and_then(|r| normalizar_mensagem_aviso(r, MAX_DETALHE_AVISO_CHARS))
            .unwrap_or_else(|| "Falha técnica na execução da rotina.".to_owned());
        return DecisaoAvisoRotina::Emitir {
            motivo: MotivoDecisaoAviso::FalhaTecnica,
            gravidade: GravidadeAviso::Atencao,
            mensagem,
            rota_destino,
        };
    }

    match politica {
        PoliticaAviso::SoErro => DecisaoAvisoRotina::Silenciar,
        PoliticaAviso::QuandoPrecisar => {
            let Some(sinal) = marcador_ou_ferramenta else {
                return DecisaoAvisoRotina::Silenciar;
            };
            let Some(mensagem) = normalizar_mensagem_aviso(sinal.texto(), MAX_DETALHE_AVISO_CHARS)
            else {
                return DecisaoAvisoRotina::Silenciar;
            };
            DecisaoAvisoRotina::Emitir {
                motivo: MotivoDecisaoAviso::MarcadorOuFerramenta,
                gravidade: sinal.gravidade().unwrap_or(GRAVIDADE_CHAMADO_AO_DONO),
                mensagem,
                rota_destino,
            }
        }
        PoliticaAviso::Sempre => {
            if let Some(sinal) = marcador_ou_ferramenta
                && let Some(mensagem) =
                    normalizar_mensagem_aviso(sinal.texto(), MAX_DETALHE_AVISO_CHARS)
            {
                return DecisaoAvisoRotina::Emitir {
                    motivo: MotivoDecisaoAviso::PoliticaSempreComMarcador,
                    gravidade: sinal.gravidade().unwrap_or(GRAVIDADE_CHAMADO_AO_DONO),
                    mensagem,
                    rota_destino,
                };
            }
            let mensagem = resumo_opcional
                .and_then(|r| normalizar_mensagem_aviso(r, MAX_TITULO_AVISO_CHARS))
                .unwrap_or_else(|| "Rotina concluída.".to_owned());
            DecisaoAvisoRotina::Emitir {
                motivo: MotivoDecisaoAviso::PoliticaSempreResumo,
                gravidade: GravidadeAviso::Info,
                mensagem,
                rota_destino,
            }
        }
    }
}

/// Texto de aviso pronto para persistência/notificação (`C6-17.3`): redigido, limpo de controles,
/// dentro dos limites `titulo <= 140` / `detalhe <= 300` chars UTF-8 e com sinais `M-73`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextoAvisoSanitizado {
    pub titulo: String,
    pub detalhe: String,
    pub sinais_texto: Vec<String>,
    pub segredos_redigidos_qtd: usize,
}

/// Aplica redação obrigatória pré-persistência (`C6-17.3`) sobre `titulo` (`1..=140` chars) e
/// `detalhe` (`0..=300` chars), preservando os sinais `M-73` detectados no texto original.
pub fn preparar_texto_aviso(
    titulo_bruto: &str,
    detalhe_bruto: &str,
    redator: &RedatorSegredos,
) -> Result<TextoAvisoSanitizado, ErroAvisoC6> {
    let red_titulo = redator.redigir(titulo_bruto);
    let red_detalhe = redator.redigir(detalhe_bruto);

    let mut sinais_set: BTreeSet<String> = red_titulo.sinais_texto.into_iter().collect();
    sinais_set.extend(red_detalhe.sinais_texto);
    let mut sinais_texto = Vec::with_capacity(sinais_set.len());
    for canon in [
        SINAL_M73_DIRECAO,
        SINAL_M73_LARGURA_ZERO,
        SINAL_M73_CONTROLE,
    ] {
        if sinais_set.remove(canon) {
            sinais_texto.push(canon.to_owned());
        }
    }

    let titulo_limpo = normalizar_linha_unica(&red_titulo.texto, MAX_TITULO_AVISO_CHARS)
        .ok_or_else(|| {
            ErroAvisoC6::novo(
                "aviso.titulo_vazio",
                "titulo do aviso não pode ser vazio após sanitização.",
            )
        })?;

    let detalhe_limpo =
        normalizar_mensagem_aviso(&red_detalhe.texto, MAX_DETALHE_AVISO_CHARS).unwrap_or_default();

    Ok(TextoAvisoSanitizado {
        titulo: titulo_limpo,
        detalhe: detalhe_limpo,
        sinais_texto,
        segredos_redigidos_qtd: red_titulo
            .segredos_redigidos_qtd
            .saturating_add(red_detalhe.segredos_redigidos_qtd),
    })
}

fn remover_blocos_cercados(texto: &str) -> Vec<&str> {
    let mut saida = Vec::new();
    let mut cerca_ativa: Option<(u8, usize)> = None;

    for linha_bruta in texto.split('\n') {
        let linha = linha_bruta.strip_suffix('\r').unwrap_or(linha_bruta);
        if let Some((ch_cerca, min_len)) = cerca_ativa {
            if eh_fechamento_cerca(linha, ch_cerca, min_len) {
                cerca_ativa = None;
            }
            continue;
        }
        if let Some(abertura) = detectar_abertura_cerca(linha) {
            cerca_ativa = Some(abertura);
            continue;
        }
        saida.push(linha);
    }

    saida
}

fn detectar_abertura_cerca(linha: &str) -> Option<(u8, usize)> {
    let trimmed = linha.trim_start_matches([' ', '\t']);
    let bytes = trimmed.as_bytes();
    let primeiro = *bytes.first()?;
    if primeiro != b'`' && primeiro != b'~' {
        return None;
    }
    let mut n = 0usize;
    while n < bytes.len() && bytes[n] == primeiro {
        n += 1;
    }
    if n < 3 {
        return None;
    }
    // Em CommonMark, código inline na mesma linha (ex.: ```[avisar] x```) contém crases na info string;
    // uma cerca real de crase não contém outra crase na linha de abertura.
    let resto = &bytes[n..];
    if primeiro == b'`' && resto.contains(&b'`') {
        return None;
    }
    if primeiro == b'~' && resto.contains(&b'~') {
        return None;
    }
    Some((primeiro, n))
}

fn eh_fechamento_cerca(linha: &str, ch_cerca: u8, min_len: usize) -> bool {
    let trimmed = linha.trim_start_matches([' ', '\t']);
    let bytes = trimmed.as_bytes();
    let mut n = 0usize;
    while n < bytes.len() && bytes[n] == ch_cerca {
        n += 1;
    }
    if n < min_len {
        return false;
    }
    bytes[n..].iter().all(|&b| b == b' ' || b == b'\t')
}

fn extrair_de_linha_avisar(linha: &str) -> Option<String> {
    const PREFIXO: &str = "[avisar]";
    if linha.len() <= PREFIXO.len() || !linha.is_char_boundary(PREFIXO.len()) {
        return None;
    }
    if !linha[..PREFIXO.len()].eq_ignore_ascii_case(PREFIXO) {
        return None;
    }
    let resto = &linha[PREFIXO.len()..];
    // Exige pelo menos 1 caractere de espaço/tab (`^\[avisar\]\s+(.+)$`).
    let primeiro_apos = resto.chars().next()?;
    if !primeiro_apos.is_whitespace() {
        return None;
    }
    normalizar_mensagem_aviso(resto, MAX_DETALHE_AVISO_CHARS)
}

fn normalizar_mensagem_aviso(bruto: &str, max_chars: usize) -> Option<String> {
    let sem_ctrl = remover_controles_e_ansi(bruto);
    let colapsado = colapsar_espacos_linha(&sem_ctrl);
    if colapsado.is_empty() {
        return None;
    }
    let (cortado, _) = truncar_utf8_chars(&colapsado, max_chars);
    let final_trim = cortado.trim();
    if final_trim.is_empty() {
        None
    } else {
        Some(final_trim.to_owned())
    }
}

fn normalizar_linha_unica(bruto: &str, max_chars: usize) -> Option<String> {
    normalizar_mensagem_aviso(bruto, max_chars)
}

fn colapsar_espacos_linha(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut ultimo_espaco = true;
    for c in s.chars() {
        if c.is_whitespace() {
            if !ultimo_espaco {
                out.push(' ');
                ultimo_espaco = true;
            }
        } else {
            out.push(c);
            ultimo_espaco = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn montar_rota_conversa(sessao_id: Option<&str>) -> Option<String> {
    let sid = sessao_id?.trim();
    if sid.is_empty()
        || sid.contains('/')
        || sid.contains('\\')
        || sid.contains("..")
        || sid.contains('?')
        || sid.contains('#')
        || sid.chars().any(char::is_whitespace)
    {
        return None;
    }
    let candidata = format!("/conversas/{sid}");
    validar_rota_destino(&candidata).ok()
}

// =============================================================================
// C6-16.1 — `validar_rota_destino` (W-92) e `gerar_ref_push` (CSPRNG >= 128 bits)
// =============================================================================

/// Valida `rota_destino` como caminho relativo interno único começando com `/` (`C6-16.1`, `W-92`):
/// recusa vazio, ausência de `/` inicial, `//`, `\`, esquemas (`http:`, `javascript:`, etc.),
/// controles C0/DEL/C1, espaços em branco e travessia `..` (inclusive percent-encoded).
pub fn validar_rota_destino(rota: &str) -> Result<String, ErroAvisoC6> {
    if rota.is_empty() {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_vazia",
            "rota_destino não pode ser vazia.",
        ));
    }
    if rota.len() > MAX_ROTA_DESTINO_BYTES {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_muito_longa",
            format!("rota_destino excede {MAX_ROTA_DESTINO_BYTES} bytes."),
        ));
    }
    if !rota.starts_with('/') {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_nao_relativa",
            "rota_destino deve começar com '/'.",
        ));
    }
    if rota.contains("//") {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_barra_dupla",
            "rota_destino não pode conter '//'.",
        ));
    }
    if rota.contains('\\') {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_contrabarra",
            "rota_destino não pode conter '\\'.",
        ));
    }
    if rota.contains("..") {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_travessia",
            "rota_destino não pode conter '..'.",
        ));
    }
    for c in rota.chars() {
        let u = c as u32;
        if u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u) || c.is_whitespace() {
            return Err(ErroAvisoC6::novo(
                "aviso.rota_controle",
                "rota_destino não pode conter caracteres de controle ou espaços.",
            ));
        }
    }

    let lower = rota.to_ascii_lowercase();
    if lower.contains("://")
        || ESQUEMAS_PROIBIDOS_ROTA
            .iter()
            .any(|esq| lower.contains(esq))
    {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_esquema_proibido",
            "rota_destino não pode conter esquemas externos ou executáveis.",
        ));
    }

    // Bloqueia tentativas de ofuscação via percent-encoding de `..`, `\`, `//` ou controles C0.
    if contem_percent_encoding_perigoso(&lower) {
        return Err(ErroAvisoC6::novo(
            "aviso.rota_ofuscada",
            "rota_destino contém sequência percent-encoded proibida.",
        ));
    }

    Ok(rota.to_owned())
}

fn contem_percent_encoding_perigoso(lower: &str) -> bool {
    if lower.starts_with("/%2f")
        || lower.starts_with("/%5c")
        || lower.contains("%5c")
        || lower.contains("%2e%2e")
        || lower.contains("%2e.")
        || lower.contains(".%2e")
        || lower.contains("%2f%2f")
        || lower.contains("%00")
        || lower.contains("%0a")
        || lower.contains("%0d")
    {
        return true;
    }

    // Decodifica uma passagem de `%XX` e aplica as mesmas travas sobre a forma UTF-8 decodificada
    // (cobre `/%2f`, `/a/%2fb`, `/a%2f/b`, `/%5c`, controles C0/DEL/C1 e esquemas ofuscados,
    // preservando bytes de continuação UTF-8 válidos como `%C3%93` = `Ó` ou `%E2%82%AC` = `€`,
    // e recusando bytes isolados inválidos como `/%85evil` ou C1 UTF-8 como `/%C2%85evil`).
    let b = lower.as_bytes();
    let mut decod = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2]))
        {
            let val = (hi << 4) | lo;
            if val <= 0x1F || val == 0x7F {
                return true;
            }
            decod.push(val);
            i += 3;
            continue;
        }
        decod.push(b[i]);
        i += 1;
    }

    let Ok(decod_utf8) = std::str::from_utf8(&decod) else {
        return true;
    };
    let decod_str = decod_utf8.to_ascii_lowercase();
    if decod_str.contains("//")
        || decod_str.contains('\\')
        || decod_str.contains("..")
        || decod_str.contains("://")
        || ESQUEMAS_PROIBIDOS_ROTA
            .iter()
            .any(|esq| decod_str.contains(esq))
        || decod_str.chars().any(|c| {
            let u = c as u32;
            u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u) || c.is_whitespace()
        })
    {
        return true;
    }
    false
}

/// Gera um `ref_push` opaco CSPRNG com `16` bytes (`128` bits) codificado em `32` caracteres
/// hexadecimais minúsculos (`C6-16.1`, `CM-24`).
pub fn gerar_ref_push() -> Result<String, ErroAvisoC6> {
    let mut bytes = [0u8; REF_PUSH_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| {
        ErroAvisoC6::novo(
            "aviso.entropia_indisponivel",
            "Falha ao obter entropia CSPRNG para gerar ref_push.",
        )
    })?;
    Ok(codificar_hex(&bytes))
}

/// Verifica se `ref_push` possui pelo menos 32 caracteres hexadecimais minúsculos (`>= 128 bits`).
pub fn ref_push_valido(ref_push: &str) -> bool {
    ref_push.len() >= REF_PUSH_HEX_LEN
        && ref_push
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// =============================================================================
// C6-17.1 — Chave de deduplicação de rede (`EP11-07`)
// =============================================================================

/// Tipos fechados de chave de deduplicação de avisos de rede (`EP11-07`, `C6-17.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAvisoRede {
    Cota,
    Deriva,
    Exposicao,
    Pico,
    Escudo,
    Volta,
}

impl TipoAvisoRede {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cota => "cota",
            Self::Deriva => "deriva",
            Self::Exposicao => "exposicao",
            Self::Pico => "pico",
            Self::Escudo => "escudo",
            Self::Volta => "volta",
        }
    }

    fn parse_estrito(s: &str) -> Option<Self> {
        match s {
            "cota" => Some(Self::Cota),
            "deriva" => Some(Self::Deriva),
            "exposicao" => Some(Self::Exposicao),
            "pico" => Some(Self::Pico),
            "escudo" => Some(Self::Escudo),
            "volta" => Some(Self::Volta),
            _ => None,
        }
    }
}

/// Chave validada no espaço `rede.<tipo>:<ref>` (`C6-17.1`, `EP11-07`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChaveDedupeRede {
    pub tipo: TipoAvisoRede,
    pub referencia: String,
    pub chave: String,
}

/// Valida o formato estrito `rede.<tipo>:<ref>` (`tipo` ∈ `{cota, deriva, exposicao, pico,
/// escudo, volta}`, `1..=128` chars sem caracteres de controle nem espaço).
pub fn validar_chave_dedupe_rede(chave: &str) -> Result<ChaveDedupeRede, ErroAvisoC6> {
    let chars_len = chave.chars().count();
    if chave.is_empty()
        || chars_len > MAX_CHAVE_DEDUPE_CHARS
        || chave.len() > MAX_CHAVE_DEDUPE_CHARS
    {
        return Err(ErroAvisoC6::novo(
            "aviso.chave_dedupe_rede_tamanho",
            format!("chave_dedupe de rede deve ter entre 1 e {MAX_CHAVE_DEDUPE_CHARS} caracteres."),
        ));
    }
    for c in chave.chars() {
        let u = c as u32;
        if u <= 0x1F || u == 0x7F || (0x80..=0x9F).contains(&u) || c.is_whitespace() {
            return Err(ErroAvisoC6::novo(
                "aviso.chave_dedupe_rede_controle",
                "chave_dedupe de rede não aceita controles nem espaços em branco.",
            ));
        }
    }
    let Some(resto) = chave.strip_prefix("rede.") else {
        return Err(ErroAvisoC6::novo(
            "aviso.chave_dedupe_rede_prefixo",
            "chave_dedupe de rede deve começar com 'rede.'.",
        ));
    };
    let Some((tipo_str, referencia)) = resto.split_once(':') else {
        return Err(ErroAvisoC6::novo(
            "aviso.chave_dedupe_rede_formato",
            "chave_dedupe de rede deve seguir o formato 'rede.<tipo>:<ref>'.",
        ));
    };
    let Some(tipo) = TipoAvisoRede::parse_estrito(tipo_str) else {
        return Err(ErroAvisoC6::novo(
            "aviso.chave_dedupe_rede_tipo",
            format!(
                "Tipo de aviso de rede inválido '{tipo_str}'; esperado cota, deriva, exposicao, pico, escudo ou volta."
            ),
        ));
    };
    if referencia.is_empty() {
        return Err(ErroAvisoC6::novo(
            "aviso.chave_dedupe_rede_ref_vazia",
            "Referência após ':' em chave_dedupe de rede não pode ser vazia.",
        ));
    }

    Ok(ChaveDedupeRede {
        tipo,
        referencia: referencia.to_owned(),
        chave: chave.to_owned(),
    })
}

// =============================================================================
// C6-17.1/.2 — Deduplicação (6 h), cooldown de push (60 s) e limites de taxa
// =============================================================================

/// Classe de origem para aplicação de teto de taxa (`C6-17.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemTaxaAviso {
    /// Por item de rotina ou script (`origem_id`): `10/h` com rajada `3`.
    RotinaOuScript,
    /// Por usuário OS via CLI `orq-aviso`: `60/h`.
    CliOrqAviso,
    /// Por app hospedado (`APP-36`): `60/h`.
    AppHospedado,
}

impl OrigemTaxaAviso {
    pub const fn limite_por_hora(self) -> u32 {
        match self {
            Self::RotinaOuScript => LIMITE_AVISOS_HORA_ROTINA_SCRIPT,
            Self::CliOrqAviso | Self::AppHospedado => LIMITE_AVISOS_HORA_CLI_OU_APP,
        }
    }

    pub const fn rajada_maxima(self) -> Option<u32> {
        match self {
            Self::RotinaOuScript => Some(RAJADA_AVISOS_ROTINA_SCRIPT),
            Self::CliOrqAviso | Self::AppHospedado => None,
        }
    }
}

/// Decisão determinística do avaliador de limite de taxa (`C6-17.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoTaxaAviso {
    Permitido {
        restantes_na_hora: u32,
    },
    Limitado {
        /// Valor sugerido para cabeçalho `Retry-After` (sempre `>= 1 s`).
        retry_after_s: i64,
        /// `true` quando já decorreram `>= 15 min` desde o último aviso consolidado de supressão.
        emitir_aviso_supressao: bool,
        /// Código de saída determinístico para CLI `orq-aviso` (`4`) e HTTP (`429`).
        status_http: u16,
        codigo_saida_cli: i32,
    },
}

/// Verifica se existe deduplicação ativa (`C6-17.1`): `chave_dedupe` não vazia, aviso ainda não
/// lido (`lido_em.is_none()`) e idade `<= 6 horas` (`21_600 s`).
pub fn dedupe_aviso_ativo(
    chave_dedupe: &str,
    lido_em: Option<i64>,
    referencia_em_s: i64,
    agora_s: i64,
) -> bool {
    !chave_dedupe.is_empty()
        && lido_em.is_none()
        && agora_s >= referencia_em_s
        && agora_s.saturating_sub(referencia_em_s) <= JANELA_DEDUPE_AVISO_S
}

/// Indica se o push para o mesmo aviso está em cooldown mínimo de `60 s` (`C6-17.1`, `AVI-06`).
pub fn push_em_cooldown(ultimo_push_em_s: Option<i64>, agora_s: i64) -> bool {
    segundos_restantes_cooldown_push(ultimo_push_em_s, agora_s) > 0
}

/// Segundos restantes até liberar novo push para o mesmo aviso (`0` se já liberado).
pub fn segundos_restantes_cooldown_push(ultimo_push_em_s: Option<i64>, agora_s: i64) -> i64 {
    let Some(ultimo) = ultimo_push_em_s else {
        return 0;
    };
    if agora_s < ultimo {
        return COOLDOWN_PUSH_AVISO_S;
    }
    let decorrido = agora_s.saturating_sub(ultimo);
    COOLDOWN_PUSH_AVISO_S.saturating_sub(decorrido).max(0)
}

/// Indica se já pode emitir `1` aviso consolidado de supressão (`>= 15 min` desde o anterior).
pub fn pode_emitir_aviso_supressao(ultima_supressao_em_s: Option<i64>, agora_s: i64) -> bool {
    match ultima_supressao_em_s {
        None => true,
        Some(ultima) => agora_s.saturating_sub(ultima) >= JANELA_SUPRESSAO_CONSOLIDADA_S,
    }
}

/// Avaliador puro de taxa de avisos (`C6-17.2`):
/// - `RotinaOuScript`: `10/h` na janela deslizante de `3600 s` E rajada máxima de `3` na janela
///   de reposição (`360 s`);
/// - `CliOrqAviso` / `AppHospedado`: `60/h` na janela deslizante de `3600 s`;
/// - Ao atingir o teto, sinaliza `emitir_aviso_supressao` no máximo `1` vez a cada `15 min`.
pub fn avaliar_taxa_aviso(
    origem: OrigemTaxaAviso,
    emissoes_anteriores_s: &[i64],
    ultima_supressao_em_s: Option<i64>,
    agora_s: i64,
) -> DecisaoTaxaAviso {
    let limite_hora = origem.limite_por_hora() as usize;
    let corte_hora = agora_s.saturating_sub(JANELA_RATE_LIMIT_AVISOS_S);

    let mut na_hora: Vec<i64> = emissoes_anteriores_s
        .iter()
        .copied()
        .filter(|&ts| ts > corte_hora && ts <= agora_s)
        .collect();
    na_hora.sort_unstable();

    let mut retry_after_s: Option<i64> = None;

    // 1. Verifica teto horário (`10/h` ou `60/h`).
    if na_hora.len() >= limite_hora {
        let mais_antigo_idx = na_hora.len() - limite_hora;
        let libera_em = na_hora[mais_antigo_idx].saturating_add(JANELA_RATE_LIMIT_AVISOS_S);
        let espera = libera_em.saturating_sub(agora_s).max(1);
        retry_after_s = Some(retry_after_s.map_or(espera, |atual| atual.max(espera)));
    }

    // 2. Verifica rajada máxima (`3` na janela de reposição de 360 s) para rotina/script.
    if let Some(rajada) = origem.rajada_maxima() {
        let rajada_usize = rajada as usize;
        let corte_rajada = agora_s.saturating_sub(INTERVALO_REPOSICAO_ROTINA_S);
        let na_rajada: Vec<i64> = na_hora
            .iter()
            .copied()
            .filter(|&ts| ts > corte_rajada)
            .collect();
        if na_rajada.len() >= rajada_usize {
            let mais_antigo_idx = na_rajada.len() - rajada_usize;
            let libera_em = na_rajada[mais_antigo_idx].saturating_add(INTERVALO_REPOSICAO_ROTINA_S);
            let espera = libera_em.saturating_sub(agora_s).max(1);
            retry_after_s = Some(retry_after_s.map_or(espera, |atual| atual.max(espera)));
        }
    }

    if let Some(retry) = retry_after_s {
        return DecisaoTaxaAviso::Limitado {
            retry_after_s: retry,
            emitir_aviso_supressao: pode_emitir_aviso_supressao(ultima_supressao_em_s, agora_s),
            status_http: 429,
            codigo_saida_cli: 4,
        };
    }

    let restantes = limite_hora.saturating_sub(na_hora.len().saturating_add(1));
    DecisaoTaxaAviso::Permitido {
        restantes_na_hora: u32::try_from(restantes).unwrap_or(0),
    }
}

/// Estado limitado em memória para acompanhamento de taxa e supressão de uma única origem
/// (sem acesso a relógio de sistema — `agora_s` sempre injetado pelo chamador).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstadoTaxaAviso {
    origem: OrigemTaxaAviso,
    emissoes_s: VecDeque<i64>,
    ultima_supressao_em_s: Option<i64>,
}

impl EstadoTaxaAviso {
    pub fn novo(origem: OrigemTaxaAviso) -> Self {
        Self {
            origem,
            emissoes_s: VecDeque::new(),
            ultima_supressao_em_s: None,
        }
    }

    pub fn origem(&self) -> OrigemTaxaAviso {
        self.origem
    }

    /// Avalia e registra a tentativa no instante `agora_s`:
    /// - Se permitida, grava `agora_s` no histórico limitado à janela de 1 h;
    /// - Se limitada e `emitir_aviso_supressao == true`, atualiza `ultima_supressao_em_s`.
    pub fn tentar_registrar(&mut self, agora_s: i64) -> DecisaoTaxaAviso {
        let corte_hora = agora_s.saturating_sub(JANELA_RATE_LIMIT_AVISOS_S);
        while let Some(&frente) = self.emissoes_s.front() {
            if frente <= corte_hora {
                self.emissoes_s.pop_front();
            } else {
                break;
            }
        }

        let historico: Vec<i64> = self.emissoes_s.iter().copied().collect();
        let decisao =
            avaliar_taxa_aviso(self.origem, &historico, self.ultima_supressao_em_s, agora_s);

        match &decisao {
            DecisaoTaxaAviso::Permitido { .. } => {
                self.emissoes_s.push_back(agora_s);
            }
            DecisaoTaxaAviso::Limitado {
                emitir_aviso_supressao: true,
                ..
            } => {
                self.ultima_supressao_em_s = Some(agora_s);
            }
            DecisaoTaxaAviso::Limitado {
                emitir_aviso_supressao: false,
                ..
            } => {}
        }

        decisao
    }
}

fn codificar_hex(bytes: &[u8]) -> String {
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TAB[(b >> 4) as usize] as char);
        out.push(TAB[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}
