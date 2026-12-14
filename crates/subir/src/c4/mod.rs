#![forbid(unsafe_code)]

//! Domínio puro do Caderno 4 (`N4c` · v1.4 — `C4-02..C4-06`, `C4-09`, `C4-11..C4-13`,
//! `C4-27..C4-31`):
//! - [`dominios_e_proxy`]: arquitetura de dois domínios registráveis separados (PSL),
//!   bilhetes `One-Time POST Exchange`, 5 travas obrigatórias do proxy e tabela fechada CSP (`CM-21`);
//! - [`manifesto_e_acesso`]: parser estrito `nucleo-app.json` (`deny_unknown_fields`), resolução
//!   determinística de `papel_app` e guarda `so_apps`, cabeçalho `x-nucleo-identidade` assinado
//!   via HMAC-SHA256 e descarte de cabeçalhos na entrada;
//! - [`publicados`]: modos `foto`, `aovivo`, `docker` e `porta` (`EP11-03`), visibilidade e
//!   rate-limit IPv6 `/64`, `config_hash_sha256` (`PUB-15`) e domínio próprio anti-SSRF (`R12`).
//!
//! Todos os contratos de serialização usam `snake_case`, `#![forbid(unsafe_code)]` e zero
//! `unwrap`/`expect`/`panic!` em produção.

use std::error::Error;
use std::fmt;
use std::hint::black_box;

use nucleo_agenda::c6::redacao::detectar_sinais_m73;
use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod ciclo_vida_e_ponte;
pub mod dominios_e_proxy;
pub mod manifesto_e_acesso;
pub mod mcp_e_range;
pub mod plugins;
pub mod plugins_revisao;
pub mod publicados;
pub mod repositorio;

// ── Códigos canônicos de erro do Caderno 4 (envelope S-44) ──────────────────────────────────

pub const ERRO_HOSPEDAGEM_DOMINIOS_NAO_DISTINTOS: &str = "hospedagem.dominios_nao_distintos";
pub const ERRO_HOSPEDAGEM_COLISAO_DOMINIO_PUBLICADO: &str = "hospedagem.colisao_dominio_publicado";
pub const ERRO_HOSPEDAGEM_DOMINIO_PUBLICADOS_AUSENTE: &str =
    "hospedagem.dominio_publicados_ausente";
pub const ERRO_HOSPEDAGEM_DOMINIO_INVALIDO: &str = "hospedagem.dominio_invalido";
pub const ERRO_HOSPEDAGEM_BILHETE_INVALIDO: &str = "hospedagem.bilhete_invalido";
pub const ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA: &str = "hospedagem.origem_nao_autorizada";
pub const ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO: &str = "hospedagem.metodo_nao_permitido";
pub const ERRO_HOSPEDAGEM_CORPO_GRANDE_DEMAIS: &str = "hospedagem.corpo_grande_demais";
pub const ERRO_HOSPEDAGEM_CONTENT_TYPE_NAO_SUPORTADO: &str =
    "hospedagem.content_type_nao_suportado";
pub const ERRO_HOSPEDAGEM_CAMINHO_INVALIDO: &str = "hospedagem.caminho_invalido";
pub const ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA: &str = "hospedagem.mutacao_bloqueada";
pub const ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL: &str = "hospedagem.entropia_indisponivel";
pub const ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA: &str = "hospedagem.colisao_slug_ou_porta";

pub const ERRO_APP_MANIFESTO_INVALIDO: &str = "app.manifesto_invalido";
pub const ERRO_APP_ROTA_PUBLICA_INVALIDA: &str = "app.rota_publica_invalida";
pub const ERRO_APP_LIMITE_TAREFAS: &str = "app.limite_tarefas";
pub const ERRO_APP_EMBUTIR_NAO_AUTORIZADO: &str = "app.embutir_nao_autorizado";
pub const ERRO_APP_WEBSOCKET_DESABILITADO: &str = "app.websocket_desabilitado";
pub const ERRO_APP_IDENTIDADE_INVALIDA: &str = "app.identidade_invalida";
pub const ERRO_APP_ACESSO_NEGADO: &str = "app.acesso_negado";

pub const ERRO_ACESSO_NAO_AUTENTICADO: &str = "acesso.nao_autenticado";
pub const ERRO_ACESSO_SOMENTE_APPS: &str = "acesso.somente_apps";

pub const ERRO_PUBLICADO_SLUG_INVALIDO: &str = "publicado.slug_invalido";
pub const ERRO_PUBLICADO_COLISAO_SLUG: &str = "publicado.colisao_slug";
pub const ERRO_PUBLICADO_ORIGEM_INVALIDA: &str = "publicado.origem_invalida";
pub const ERRO_PUBLICADO_EXTENSAO_NAO_PERMITIDA: &str = "publicado.extensao_nao_permitida";
pub const ERRO_PUBLICADO_CAMINHO_PROIBIDO: &str = "publicado.caminho_proibido";
pub const ERRO_PUBLICADO_LIMITE_ITENS: &str = "publicado.limite_itens";
pub const ERRO_PUBLICADO_TAMANHO_EXCEDIDO: &str = "publicado.tamanho_excedido";
pub const ERRO_PUBLICADO_PORTA_INVALIDA: &str = "publicado.porta_invalida";
pub const ERRO_PUBLICADO_PORTA_RESTRITA: &str = "publicado.porta_restrita";
pub const ERRO_PUBLICADO_COLISAO_PORTA: &str = "publicado.colisao_porta";
pub const ERRO_PUBLICADO_BIND_NAO_LOOPBACK: &str = "publicado.bind_nao_loopback";
pub const ERRO_PUBLICADO_RECURSOS_INVALIDOS: &str = "publicado.recursos_invalidos";
pub const ERRO_PUBLICADO_CONFIRMACAO_SERVICO_OBRIGATORIA: &str =
    "publicado.confirmacao_servico_obrigatoria";
pub const ERRO_PUBLICADO_SENHA_INVALIDA: &str = "publicado.senha_invalida";
pub const ERRO_PUBLICADO_INDEXACAO_NAO_PERMITIDA: &str = "publicado.indexacao_nao_permitida";
pub const ERRO_PUBLICADO_EMBED_MIDIA_NAO_PERMITIDO: &str = "publicado.embed_midia_nao_permitido";
pub const ERRO_PUBLICADO_LIMITE_TENTATIVAS_SENHA: &str = "publicado.limite_tentativas_senha";
pub const ERRO_PUBLICADO_HASH_DIVERGENTE: &str = "publicado.hash_divergente";
pub const ERRO_PUBLICADO_DOMINIO_INVALIDO: &str = "publicado.dominio_invalido";
pub const ERRO_PUBLICADO_DOMINIO_EM_USO: &str = "publicado.dominio_em_uso";
pub const ERRO_PUBLICADO_DOMINIO_RESERVADO: &str = "publicado.dominio_reservado";
pub const ERRO_PUBLICADO_DOMINIO_SSRF_RECUSADO: &str = "publicado.dominio_ssrf_recusado";
pub const ERRO_PUBLICADO_UPSTREAM_INDISPONIVEL: &str = "publicado.upstream_indisponivel";
pub const ERRO_PUBLICADO_NAO_ENCONTRADO: &str = "publicado.nao_encontrado";
/// `titulo`/`descricao` fora do tamanho do DDL de `publicados` (`C4` §6.1) ou com controle/`M-73`.
pub const ERRO_PUBLICADO_TEXTO_INVALIDO: &str = "publicado.texto_invalido";
/// Ligar ou desligar publicado em estado que não volta por esta via (`erro_manifesto`, `orfao`).
pub const ERRO_PUBLICADO_ESTADO_INVALIDO: &str = "publicado.estado_invalido";
/// Ligar, desligar ou republicar publicado de processo (`docker`/`porta`): só com o ajudante.
pub const ERRO_PUBLICADO_MODO_EXIGE_AJUDANTE: &str = "publicado.modo_exige_ajudante";
/// Republicar vale só para a cópia (`foto`); `aovivo` acompanha a pasta.
pub const ERRO_PUBLICADO_REPUBLICAR_SO_FOTO: &str = "publicado.republicar_so_foto";

/// Slugs reservados do núcleo que nunca podem ser usados por apps ou publicados (`C4-09.3`, `C4-27.1`).
///
/// Além dos prefixos do núcleo (`portal`, `api`, `auth`, `www`, `previas`), entram os segmentos
/// estáticos de `/api/v1/apps/*` (`atalhos`, `manifestos`, `fixados`, `telas`): um app com um
/// desses nomes ficaria sombreado pela rota fixa (PLANO-Z R6). O `CHECK` da migração 051 só
/// conhece os cinco primeiros; a recusa dos quatro novos é aqui, na validação de domínio.
///
/// `plugins` (F1 da frente de plugins): `plugins.<dominio_apps>` é a origem que serve as
/// vistas de plugin; um app com esse nome teria o host tomado por ela.
pub const SLUGS_RESERVADOS: &[&str] = &[
    "portal",
    "api",
    "auth",
    "www",
    "previas",
    "atalhos",
    "manifestos",
    "fixados",
    "telas",
    "plugins",
];

/// Erro tipado de domínio do Caderno 4 alinhado ao envelope único `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ErroC4 {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campo: Option<String>,
}

impl ErroC4 {
    pub fn nova(
        status: u16,
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        pode_repetir: bool,
        regra: Option<&str>,
    ) -> Self {
        Self {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            pode_repetir,
            regra: regra.map(str::to_owned),
            campo: None,
        }
    }

    pub fn entrada_invalida(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(400, codigo, mensagem, false, None)
    }

    pub fn nao_autenticado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(401, codigo, mensagem, false, None)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(403, codigo, mensagem, false, None)
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(404, codigo, mensagem, false, None)
    }

    pub fn metodo_nao_permitido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(405, codigo, mensagem, false, None)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(409, codigo, mensagem, false, None)
    }

    pub fn payload_grande(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(413, codigo, mensagem, false, None)
    }

    pub fn tipo_midia_nao_suportado(
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
    ) -> Self {
        Self::nova(415, codigo, mensagem, false, None)
    }

    pub fn entidade_improcesavel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(422, codigo, mensagem, false, None)
    }

    pub fn muitas_requisicoes(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(429, codigo, mensagem, true, None)
    }

    pub fn erro_interno(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(500, codigo, mensagem, true, None)
    }

    pub fn nao_implementado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(501, codigo, mensagem, false, None)
    }

    pub fn indisponivel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(503, codigo, mensagem, true, None)
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn com_campo(mut self, campo: impl Into<String>) -> Self {
        self.campo = Some(campo.into());
        self
    }

    pub fn para_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("{}: {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroC4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.codigo, self.mensagem)
    }
}

impl Error for ErroC4 {}

impl From<ErroC4> for Recusa {
    fn from(erro: ErroC4) -> Self {
        erro.para_recusa()
    }
}

// ── Proteção de segredos em memória (`C4-39.5`, sem `unsafe`) ───────────────────────────────

/// Buffer textual sensível com `Debug` redigido e limpeza explícita na queda (`Drop`, `C4-39.5`).
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoTexto {
    bytes: Vec<u8>,
}

impl SegredoTexto {
    pub fn novo(valor: String) -> Self {
        Self {
            bytes: valor.into_bytes(),
        }
    }

    /// Expõe o valor em claro apenas no ponto exato da serialização HTTP controlada.
    pub fn expor(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SegredoTexto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SegredoTexto {
    fn drop(&mut self) {
        self.bytes.fill(0);
        let _ = black_box(&mut self.bytes);
    }
}

// ── Primitivas criptográficas e de codificação puras ────────────────────────────────────────

const HEX_DIGITOS: &[u8; 16] = b"0123456789abcdef";
const BASE64URL_ALFABETO: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Codifica bytes em hexadecimal ASCII minúsculo.
pub fn codificar_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITOS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITOS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Calcula `SHA-256` em 64 caracteres hexadecimais minúsculos.
pub fn sha256_hex(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    codificar_hex(&digest)
}

/// Codifica bytes em Base64URL (RFC 4648 §5) sem padding (`=`).
pub fn codificar_base64url_sem_padding(dados: &[u8]) -> String {
    let mut out = String::with_capacity(dados.len().div_ceil(3) * 4);
    let (chunks, resto) = dados.as_chunks::<3>();

    for &[b0, b1, b2] in chunks {
        out.push(BASE64URL_ALFABETO[(b0 >> 2) as usize] as char);
        out.push(BASE64URL_ALFABETO[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(BASE64URL_ALFABETO[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(BASE64URL_ALFABETO[(b2 & 0x3f) as usize] as char);
    }

    match resto {
        [b0] => {
            out.push(BASE64URL_ALFABETO[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALFABETO[((b0 & 0x03) << 4) as usize] as char);
        }
        [b0, b1] => {
            out.push(BASE64URL_ALFABETO[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALFABETO[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(BASE64URL_ALFABETO[((b1 & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }

    out
}

fn valor_b64url(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodifica Base64URL estrito (RFC 4648 §5) sem padding, rejeitando `=`, caracteres inválidos
/// e bits de cauda não canônicos.
pub fn decodificar_base64url_sem_padding(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    let (chunks, resto) = bytes.as_chunks::<4>();

    for &[c0, c1, c2, c3] in chunks {
        let v0 = valor_b64url(c0)?;
        let v1 = valor_b64url(c1)?;
        let v2 = valor_b64url(c2)?;
        let v3 = valor_b64url(c3)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match resto {
        [] => {}
        [c0, c1] => {
            let v0 = valor_b64url(*c0)?;
            let v1 = valor_b64url(*c1)?;
            if (v1 & 0x0f) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let v0 = valor_b64url(*c0)?;
            let v1 = valor_b64url(*c1)?;
            let v2 = valor_b64url(*c2)?;
            if (v2 & 0x03) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return None,
    }

    Some(out)
}

/// Comparação em tempo constante para blocos fixos de 32 bytes (`[u8; 32]`).
pub fn igual_tempo_constante_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

/// Comparação em tempo constante para fatias de mesmo tamanho.
pub fn igual_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x) ^ black_box(y);
    }
    black_box(diff) == 0
}

/// Implementação pura RFC 2104 `HMAC-SHA256` sobre `sha2::Sha256`, limpando buffers de chave
/// temporários na pilha antes de retornar (`C4-11`, `C4-39.5`).
pub fn hmac_sha256(chave: &[u8], mensagem: &[u8]) -> [u8; 32] {
    const BLOCO_SHA256: usize = 64;
    let mut chave_bloco = [0u8; BLOCO_SHA256];

    if chave.len() > BLOCO_SHA256 {
        let mut resumo = Sha256::digest(chave);
        chave_bloco[..32].copy_from_slice(&resumo);
        resumo.as_mut_slice().fill(0);
        let _ = black_box(&mut resumo);
    } else {
        chave_bloco[..chave.len()].copy_from_slice(chave);
    }

    let mut ipad = [0x36u8; BLOCO_SHA256];
    let mut opad = [0x5cu8; BLOCO_SHA256];
    for i in 0..BLOCO_SHA256 {
        ipad[i] ^= chave_bloco[i];
        opad[i] ^= chave_bloco[i];
    }

    let mut interno = Sha256::new();
    interno.update(ipad);
    interno.update(mensagem);
    let mut digest_interno = interno.finalize();

    let mut externo = Sha256::new();
    externo.update(opad);
    externo.update(digest_interno);
    let digest_externo = externo.finalize();

    let mut saida = [0u8; 32];
    saida.copy_from_slice(&digest_externo);

    chave_bloco.fill(0);
    ipad.fill(0);
    opad.fill(0);
    digest_interno.as_mut_slice().fill(0);
    let _ = black_box(&mut chave_bloco);
    let _ = black_box(&mut ipad);
    let _ = black_box(&mut opad);
    let _ = black_box(&mut digest_interno);

    saida
}

// ── Helpers compartilhados de higiene textual e slug ────────────────────────────────────────

/// Retorna `true` se o texto contém qualquer caractere de controle C0 (`<= 0x1F`), DEL (`0x7F`)
/// ou C1 (`0x80..=0x9F`).
pub(crate) fn tem_controle_c0_c1(texto: &str) -> bool {
    texto.chars().any(|c| {
        let u = c as u32;
        u <= 0x1f || (0x7f..=0x9f).contains(&u)
    })
}

/// Retorna os sinais `M-73` presentes no texto (`direcao`, `largura_zero`, `controle`),
/// estendendo `nucleo_agenda::c6::redacao::detectar_sinais_m73` com separadores de linha/parágrafo
/// (`U+2028`, `U+2029`) e caracteres invisíveis/preenchedores (`U+00AD`, `U+180E`, `U+034F`,
/// `U+115F`, `U+1160`, `U+3164`, `U+FFA0`) (`C4-21`).
pub(crate) fn detectar_sinais_m73_completo(texto: &str) -> Vec<&'static str> {
    let base = detectar_sinais_m73(texto);
    let dir = base.contains(&"direcao");
    let mut zero = base.contains(&"largura_zero");
    let mut ctrl = base.contains(&"controle");
    for c in texto.chars() {
        match c as u32 {
            0x00AD | 0x180E | 0x034F | 0x115F | 0x1160 | 0x3164 | 0xFFA0 => zero = true,
            0x2028 | 0x2029 => ctrl = true,
            _ => {}
        }
    }
    let mut out = Vec::new();
    if dir {
        out.push("direcao");
    }
    if zero {
        out.push("largura_zero");
    }
    if ctrl {
        out.push("controle");
    }
    out
}

/// Remove os caracteres extras da camada `M-73` (`U+2028`, `U+2029`, `U+00AD`, `U+180E`, `U+034F`,
/// `U+115F`, `U+1160`, `U+3164`, `U+FFA0`) ao sanitizar texto de exibição (`C4-21`).
pub(crate) fn remover_invisiveis_m73_extras(texto: &str) -> String {
    texto
        .chars()
        .filter(|c| {
            !matches!(
                *c as u32,
                0x00AD | 0x180E | 0x034F | 0x115F | 0x1160 | 0x2028 | 0x2029 | 0x3164 | 0xFFA0
            )
        })
        .collect()
}

/// Retorna `true` se o texto contém controles C0/DEL/C1 ou qualquer sinal `M-73`
/// (`direcao`, `largura_zero`, `controle`, incluindo `U+2028`/`U+2029` e invisíveis).
pub(crate) fn tem_controle_ou_m73(texto: &str) -> bool {
    tem_controle_c0_c1(texto) || !detectar_sinais_m73_completo(texto).is_empty()
}

/// Valida slug minúsculo (`[a-z0-9]`, hifens internos, sem reservados nem prefixo `pv`) até `max_len`.
pub(crate) fn validar_slug_com_max(slug: &str, max_len: usize) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }
    if SLUGS_RESERVADOS.contains(&slug) || slug.starts_with("pv") {
        return false;
    }
    // `pl` + 30 hex é o nome das unidades de plugin de nível 3 (`orq-app@pl…`, F4).
    if plugins::eh_unidade_plugin_n3(slug) {
        return false;
    }
    true
}

/// Verifica se `s` é hexadecimal ASCII minúsculo com comprimento exato `len`.
pub(crate) fn eh_hex_minusculo_exato(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Retorna `true` se o caminho possuir qualquer segmento `.` ou `..` (RFC 3986 §5.2.4).
pub(crate) fn contem_segmento_ponto(caminho: &str) -> bool {
    caminho.split('/').any(|seg| seg == "." || seg == "..")
}
