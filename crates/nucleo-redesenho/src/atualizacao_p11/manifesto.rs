//! Manifesto assinado de release (`release-manifest.json` + `.minisig`), verificação offline
//! contra exatamente `2` chaves públicas Ed25519 pinadas, validação SSRF `R12` + `url_rel`,
//! compatibilidade de alvo/contrato, orçamento de tamanho/disco e extração segura anti-tar-bomb (`C8-06`, `C8-08`, `C8-09`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    EsquemaHttp, UrlValidada, ip_privado_ou_reservado, validar_url_sintaxe,
};
use serde::{Deserialize, Serialize};
use url::Url;

use super::{
    comparar_tempo_constante, detectar_sinais_m73, eh_hex_exato, sha256_hex, validar_semver_estrito,
};

pub const PRODUTO_OFICIAL: &str = "orquestrador-nucleo";
pub const FORMATO_VERSAO_ATUAL: u32 = 1;
pub const MAX_MANIFESTO_BYTES: usize = 256 * 1024;
pub const MAX_PACOTE_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_EXTRACAO_DESCOMPRIMIDA_BYTES: u64 = 128 * 1024 * 1024;
pub const TETO_BINARIO_LINUX_BYTES: u64 = 30 * 1024 * 1024;
pub const TETO_BINARIO_WINDOWS_BYTES: u64 = 35 * 1024 * 1024;
pub const JANELA_FUTURO_PUBLICACAO_S: i64 = 300;
pub const MAX_VALIDADE_MANIFESTO_S: i64 = 7_776_000;
pub const MIN_DISCO_LIVRE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanalAtualizacao {
    Estavel,
    Previa,
}

impl CanalAtualizacao {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::Estavel => "estavel",
            Self::Previa => "previa",
        }
    }

    pub fn de_str(valor: &str) -> Option<Self> {
        match valor {
            "estavel" => Some(Self::Estavel),
            "previa" => Some(Self::Previa),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlvoRelease {
    #[serde(rename = "linux-x86_64-base")]
    LinuxX86_64Base,
    #[serde(rename = "linux-aarch64-base")]
    LinuxAarch64Base,
    #[serde(rename = "windows-x86_64-desktop")]
    WindowsX86_64Desktop,
    #[serde(rename = "ios-arm64-capacitor8")]
    IosArm64Capacitor8,
    #[serde(rename = "android-universal-capacitor8")]
    AndroidUniversalCapacitor8,
}

impl AlvoRelease {
    pub const fn como_str(self) -> &'static str {
        match self {
            Self::LinuxX86_64Base => "linux-x86_64-base",
            Self::LinuxAarch64Base => "linux-aarch64-base",
            Self::WindowsX86_64Desktop => "windows-x86_64-desktop",
            Self::IosArm64Capacitor8 => "ios-arm64-capacitor8",
            Self::AndroidUniversalCapacitor8 => "android-universal-capacitor8",
        }
    }

    pub const fn teto_binario_principal_bytes(self) -> Option<u64> {
        match self {
            Self::LinuxX86_64Base | Self::LinuxAarch64Base => Some(TETO_BINARIO_LINUX_BYTES),
            Self::WindowsX86_64Desktop => Some(TETO_BINARIO_WINDOWS_BYTES),
            Self::IosArm64Capacitor8 | Self::AndroidUniversalCapacitor8 => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormatoArtefato {
    #[serde(rename = "tar.zst")]
    TarZst,
    #[serde(rename = "velopack-nupkg")]
    VelopackNupkg,
    #[serde(rename = "testflight")]
    Testflight,
    #[serde(rename = "play-internal")]
    PlayInternal,
    #[serde(rename = "apk-assinado")]
    ApkAssinado,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtefatoRelease {
    pub alvo: AlvoRelease,
    pub formato: FormatoArtefato,
    pub arquivo: String,
    pub url_rel: String,
    pub tamanho_bytes: u64,
    pub sha256: String,
    pub binario_principal_bytes: u64,
    #[serde(default)]
    pub delta_de_versao: Option<String>,
    #[serde(default)]
    pub delta_arquivo: Option<String>,
    #[serde(default)]
    pub delta_sha256: Option<String>,
    #[serde(default)]
    pub delta_tamanho_bytes: Option<u64>,
    pub papeis_incluidos: Vec<String>,
    #[serde(default)]
    pub authenticode_thumbprint_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestoRelease {
    pub formato_versao: u32,
    pub produto: String,
    pub versao: String,
    pub versao_seq: i64,
    pub canal: CanalAtualizacao,
    pub publicado_em: i64,
    pub expira_em: i64,
    pub min_versao_upgrade: String,
    pub contrato_motor_min: u32,
    pub contrato_motor_max: u32,
    pub migracao_nucleo_max: u32,
    pub migracao_eventos_max: u32,
    pub notas_resumo: String,
    #[serde(default)]
    pub chaves_revogadas: Vec<String>,
    pub artefatos: Vec<ArtefatoRelease>,
}

/// Uma chave pública Minisign Ed25519 compilada/fixada em modo offline (`C8-06.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChavePublicaMinisignPinada {
    pub key_id: String,
    pub chave_publica_b64: String,
}

/// Par estritamente fechado de exatamente `2` chaves públicas offline (`chave_primaria` + `chave_rotacao`).
/// Nunca aceita chaves externas recebidas do servidor de releases, cabeçalhos HTTP ou API (`P11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChavesPublicasPinadas {
    chave_primaria: ChavePublicaMinisignPinada,
    chave_rotacao: ChavePublicaMinisignPinada,
}

impl ChavesPublicasPinadas {
    pub fn novas(
        chave_primaria: ChavePublicaMinisignPinada,
        chave_rotacao: ChavePublicaMinisignPinada,
    ) -> Result<Self, Recusa> {
        validar_chave_pinada(&chave_primaria)?;
        validar_chave_pinada(&chave_rotacao)?;
        if chave_primaria
            .key_id
            .eq_ignore_ascii_case(&chave_rotacao.key_id)
        {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: chave_primaria e chave_rotacao devem ter key_id distintos",
            ));
        }
        Ok(Self {
            chave_primaria: ChavePublicaMinisignPinada {
                key_id: chave_primaria.key_id.to_ascii_lowercase(),
                chave_publica_b64: chave_primaria.chave_publica_b64,
            },
            chave_rotacao: ChavePublicaMinisignPinada {
                key_id: chave_rotacao.key_id.to_ascii_lowercase(),
                chave_publica_b64: chave_rotacao.chave_publica_b64,
            },
        })
    }

    pub fn chave_primaria(&self) -> &ChavePublicaMinisignPinada {
        &self.chave_primaria
    }

    pub fn chave_rotacao(&self) -> &ChavePublicaMinisignPinada {
        &self.chave_rotacao
    }

    pub fn ambas(&self) -> [&ChavePublicaMinisignPinada; 2] {
        [&self.chave_primaria, &self.chave_rotacao]
    }

    pub fn buscar_por_key_id(&self, key_id: &str) -> Option<&ChavePublicaMinisignPinada> {
        let norm = key_id.to_ascii_lowercase();
        if self.chave_primaria.key_id == norm {
            Some(&self.chave_primaria)
        } else if self.chave_rotacao.key_id == norm {
            Some(&self.chave_rotacao)
        } else {
            None
        }
    }
}

fn validar_chave_pinada(chave: &ChavePublicaMinisignPinada) -> Result<(), Recusa> {
    if !eh_hex_exato(&chave.key_id, 16, false) {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: key_id Minisign pinado deve ter exatamente 16 hex",
        ));
    }
    if chave.chave_publica_b64.is_empty()
        || chave.chave_publica_b64.len() > 256
        || chave
            .chave_publica_b64
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: chave pública Minisign pinada inválida",
        ));
    }
    Ok(())
}

/// Resultado da verificação criptográfica offline de um `.minisig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssinaturaMinisignVerificada {
    pub key_id: String,
    pub trusted_comment: String,
}

/// Trait puro de verificação Minisign Ed25519 (isolando `minisign-verify` para promoção em `D1-WIRE`).
pub trait VerificadorAssinaturaMinisign: Send + Sync {
    fn verificar(
        &self,
        mensagem: &[u8],
        assinatura_minisig: &str,
        chaves_pinadas: &ChavesPublicasPinadas,
    ) -> Result<AssinaturaMinisignVerificada, Recusa>;
}

/// Comentário autenticado canônico obrigatório em `.minisig` (`C8-06.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedCommentCanonica {
    pub produto: String,
    pub versao: String,
    pub versao_seq: i64,
    pub canal: CanalAtualizacao,
    pub sha256: String,
}

impl TrustedCommentCanonica {
    pub fn formatar(&self) -> String {
        format!(
            "produto={} versao={} versao_seq={} canal={} sha256={}",
            self.produto,
            self.versao,
            self.versao_seq,
            self.canal.como_str(),
            self.sha256
        )
    }

    pub fn de_manifesto(manifesto: &ManifestoRelease, manifesto_bytes: &[u8]) -> Self {
        Self {
            produto: manifesto.produto.clone(),
            versao: manifesto.versao.clone(),
            versao_seq: manifesto.versao_seq,
            canal: manifesto.canal,
            sha256: sha256_hex(manifesto_bytes),
        }
    }

    /// Parseia estritamente os `5` pares `k=v` obrigatórios separados por espaço ASCII único (`' '`),
    /// sem extras, duplicatas, omissões, TAB/whitespace Unicode ou `versao_seq` não-canônico (`#11`).
    pub fn parsear(bruto: &str) -> Result<Self, Recusa> {
        if !detectar_sinais_m73(bruto).is_empty()
            || bruto.contains('\n')
            || bruto.contains('\r')
            || bruto.contains('\t')
            || bruto.chars().any(|c| c.is_whitespace() && c != ' ')
        {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment contém controles ou whitespace não-canônico",
            ));
        }
        let tokens: Vec<&str> = bruto.split(' ').collect();
        if tokens.len() != 5 || tokens.iter().any(|t| t.is_empty()) {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment deve conter exatamente 5 pares canônicos separados por espaço único",
            ));
        }

        let mut produto: Option<String> = None;
        let mut versao: Option<String> = None;
        let mut versao_seq: Option<i64> = None;
        let mut canal: Option<CanalAtualizacao> = None;
        let mut sha256: Option<String> = None;

        for tok in tokens {
            let Some((k, v)) = tok.split_once('=') else {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: par malformado no trusted comment",
                ));
            };
            if v.is_empty() {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.assinatura_invalida: valor vazio no trusted comment",
                ));
            }
            match k {
                "produto" => {
                    if produto.replace(v.to_owned()).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo produto duplicado no trusted comment",
                        ));
                    }
                }
                "versao" => {
                    if versao.replace(v.to_owned()).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo versao duplicado no trusted comment",
                        ));
                    }
                }
                "versao_seq" => {
                    if !v.bytes().all(|b| b.is_ascii_digit()) || v.starts_with('0') {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: versao_seq deve ser inteiro positivo canônico sem sinal nem zero à esquerda",
                        ));
                    }
                    let parsed = v.parse::<i64>().map_err(|_| {
                        Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: versao_seq inválido no trusted comment",
                        )
                    })?;
                    if parsed < 1 {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: versao_seq deve ser >= 1",
                        ));
                    }
                    if versao_seq.replace(parsed).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo versao_seq duplicado no trusted comment",
                        ));
                    }
                }
                "canal" => {
                    let c = CanalAtualizacao::de_str(v).ok_or_else(|| {
                        Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: canal inválido no trusted comment",
                        )
                    })?;
                    if canal.replace(c).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo canal duplicado no trusted comment",
                        ));
                    }
                }
                "sha256" => {
                    if !eh_hex_exato(v, 64, true) {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: sha256 inválido no trusted comment",
                        ));
                    }
                    if sha256.replace(v.to_owned()).is_some() {
                        return Err(Recusa::nova(
                            422,
                            "atualizacao.assinatura_invalida: campo sha256 duplicado no trusted comment",
                        ));
                    }
                }
                _ => {
                    return Err(Recusa::nova(
                        422,
                        "atualizacao.assinatura_invalida: campo desconhecido no trusted comment",
                    ));
                }
            }
        }

        match (produto, versao, versao_seq, canal, sha256) {
            (Some(produto), Some(versao), Some(versao_seq), Some(canal), Some(sha256)) => {
                Ok(Self {
                    produto,
                    versao,
                    versao_seq,
                    canal,
                    sha256,
                })
            }
            _ => Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment incompleto",
            )),
        }
    }

    pub fn conferir_contra_manifesto(
        &self,
        manifesto: &ManifestoRelease,
        manifesto_bytes: &[u8],
    ) -> Result<(), Recusa> {
        let sha_real = sha256_hex(manifesto_bytes);
        if self.produto != manifesto.produto
            || self.versao != manifesto.versao
            || self.versao_seq != manifesto.versao_seq
            || self.canal != manifesto.canal
            || !comparar_tempo_constante(self.sha256.as_bytes(), sha_real.as_bytes())
        {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: trusted comment diverge do manifesto assinado",
            ));
        }
        Ok(())
    }
}

/// Valida `url_rel` estritamente relativa (sem `..`, sem `:`, sem esquema, sem `@`, `\`, `?`, `#`, controles).
pub fn validar_url_rel(url_rel: &str) -> Result<(), Recusa> {
    if url_rel.is_empty()
        || url_rel.len() > 256
        || url_rel.starts_with('/')
        || url_rel.contains(':')
        || url_rel.contains('\\')
        || url_rel.contains('@')
        || url_rel.contains('?')
        || url_rel.contains('#')
        || url_rel.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || url_rel.chars().any(char::is_whitespace)
        || !detectar_sinais_m73(url_rel).is_empty()
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: url_rel do artefato inválida",
        ));
    }
    for seg in url_rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: url_rel contém segmento proibido",
            ));
        }
    }
    Ok(())
}

/// Valida sintaticamente um `feed_url` (`https://`, sem espaços/controles/`M-73`, sem `@`/`\`/`?`/`#`,
/// sem host interno nem IP privado literal — `#10`, `#11`).
pub fn validar_feed_url_sintaxe_estrita(feed_url: &str) -> Result<UrlValidada, Recusa> {
    if feed_url.is_empty()
        || feed_url.len() > 512
        || feed_url.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || feed_url.chars().any(char::is_whitespace)
        || !detectar_sinais_m73(feed_url).is_empty()
        || feed_url.contains('@')
        || feed_url.contains('\\')
        || feed_url.contains('?')
        || feed_url.contains('#')
    {
        return Err(Recusa::entrada_invalida(
            "atualizacao.feed_url_invalida: feed_url contém caracteres, query ou fragmento proibidos",
        ));
    }
    let validada = validar_url_sintaxe(feed_url)?;
    if validada.esquema != EsquemaHttp::Https {
        return Err(Recusa::entrada_invalida(
            "atualizacao.feed_url_invalida: feed_url exige estritamente https://",
        ));
    }
    if validada.url.query().is_some() || validada.url.fragment().is_some() {
        return Err(Recusa::entrada_invalida(
            "atualizacao.feed_url_invalida: query e fragmento são proibidos no feed_url",
        ));
    }
    Ok(validada)
}

/// Valida `feed_url` (`https://` + SSRF `R12` + pinning sobre `ips_resolvidos`) e resolve `url_rel`
/// garantindo que a URL final permaneça `https://`, no mesmo host e mesma porta e sem IP privado/reservado (`C8-08.1`, `#11`).
pub fn validar_feed_url_e_url_rel(
    feed_url: &str,
    url_rel: &str,
    ips_resolvidos: &[IpAddr],
) -> Result<Url, Recusa> {
    let validada = validar_feed_url_sintaxe_estrita(feed_url)?;
    if ips_resolvidos.is_empty() {
        return Err(Recusa::entrada_invalida(
            "atualizacao.feed_url_invalida: resolução DNS do feed vazia",
        ));
    }
    for &ip in ips_resolvidos {
        if ip_privado_ou_reservado(ip) {
            return Err(Recusa::entrada_invalida(
                "atualizacao.feed_url_invalida: feed_url resolve para endereço interno/reservado (R12)",
            ));
        }
    }
    validar_url_rel(url_rel)?;

    let base_str = if feed_url.ends_with('/') {
        feed_url.to_owned()
    } else {
        format!("{feed_url}/")
    };
    let base = Url::parse(&base_str)
        .map_err(|_| Recusa::entrada_invalida("atualizacao.feed_url_invalida"))?;
    let final_url = base.join(url_rel).map_err(|_| {
        Recusa::nova(
            422,
            "atualizacao.checksum_invalido: falha ao resolver url_rel",
        )
    })?;

    let final_validada = validar_url_sintaxe(final_url.as_str())?;
    if final_validada.esquema != EsquemaHttp::Https
        || final_validada.host != validada.host
        || final_validada.porta != validada.porta
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: url_rel escapou do esquema, host ou porta do feed",
        ));
    }
    Ok(final_url)
}

const PAPEIS_VALIDOS_ARTEFATO: &[&str] = &[
    "servico",
    "motor",
    "executor",
    "janela",
    "ajudante",
    "casca_mobile",
];

fn validar_nome_arquivo_simples(nome: &str) -> bool {
    !nome.is_empty()
        && nome.len() <= 160
        && !nome.contains('/')
        && !nome.contains('\\')
        && !nome.contains("..")
        && !nome.contains(':')
        && !nome.bytes().any(|b| b <= 0x20 || b == 0x7F)
        && detectar_sinais_m73(nome).is_empty()
}

/// Compara duas versões SemVer estritas (`X.Y.Z[-pre][+build]`) segundo SemVer 2.0.0 (`#9`).
pub fn comparar_semver_nucleo(a: &str, b: &str) -> Result<Ordering, Recusa> {
    struct SemVerDecomposto<'a> {
        nucleo: (u64, u64, u64),
        pre: Option<&'a str>,
    }

    fn decompor(v: &str) -> Result<SemVerDecomposto<'_>, Recusa> {
        if !validar_semver_estrito(v, 5) {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: versão SemVer inválida para comparação",
            ));
        }
        let sem_build = v.split('+').next().unwrap_or("");
        let (nucleo, pre) = match sem_build.split_once('-') {
            Some((n, p)) => (n, Some(p)),
            None => (sem_build, None),
        };
        let mut it = nucleo.split('.');
        let maj = it
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| Recusa::nova(422, "atualizacao.assinatura_invalida"))?;
        let min = it
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| Recusa::nova(422, "atualizacao.assinatura_invalida"))?;
        let pat = it
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| Recusa::nova(422, "atualizacao.assinatura_invalida"))?;
        Ok(SemVerDecomposto {
            nucleo: (maj, min, pat),
            pre,
        })
    }

    let da = decompor(a)?;
    let db = decompor(b)?;
    match da.nucleo.cmp(&db.nucleo) {
        Ordering::Equal => match (da.pre, db.pre) {
            (None, None) => Ok(Ordering::Equal),
            (None, Some(_)) => Ok(Ordering::Greater),
            (Some(_), None) => Ok(Ordering::Less),
            (Some(sa), Some(sb)) => {
                let ia: Vec<&str> = sa.split('.').collect();
                let ib: Vec<&str> = sb.split('.').collect();
                for (xa, xb) in ia.iter().zip(ib.iter()) {
                    let ord = match (xa.parse::<u64>(), xb.parse::<u64>()) {
                        (Ok(ua), Ok(ub)) => ua.cmp(&ub),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        (Err(_), Err(_)) => xa.cmp(xb),
                    };
                    if ord != Ordering::Equal {
                        return Ok(ord);
                    }
                }
                Ok(ia.len().cmp(&ib.len()))
            }
        },
        other => Ok(other),
    }
}

/// Remove sinais `M-73` e controles C0/DEL/C1 (preservando `\t` e `\n`) de `notas_resumo` (`#9`).
pub fn sanitizar_notas_resumo(notas: &str) -> String {
    notas
        .chars()
        .filter(|&ch| {
            let cp = ch as u32;
            let proibido = matches!(
                cp,
                0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
            ) || matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF)
                || (0xE0000..=0xE007F).contains(&cp)
                || ((cp < 0x20) && !matches!(ch, '\t' | '\n'))
                || cp == 0x7F
                || (0x80..=0x9F).contains(&cp);
            !proibido
        })
        .collect()
}

/// Parseia estritamente `release-manifest.json` (`<= 256 KiB`, `#[serde(deny_unknown_fields)]`)
/// e valida suas invariantes estruturais (`C8-06`).
pub fn parsear_manifesto_estrito(manifesto_bytes: &[u8]) -> Result<ManifestoRelease, Recusa> {
    if manifesto_bytes.is_empty() {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: manifesto vazio",
        ));
    }
    if manifesto_bytes.len() > MAX_MANIFESTO_BYTES {
        return Err(Recusa::nova(
            422,
            "atualizacao.tamanho_excedido: release-manifest.json excede 256 KiB",
        ));
    }
    let manifesto: ManifestoRelease = serde_json::from_slice(manifesto_bytes).map_err(|e| {
        Recusa::nova(
            422,
            format!("atualizacao.assinatura_invalida: manifesto JSON rejeitado ({e})"),
        )
    })?;

    if manifesto.formato_versao != FORMATO_VERSAO_ATUAL {
        return Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: formato_versao do manifesto não suportado",
        ));
    }
    if manifesto.produto != PRODUTO_OFICIAL {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: produto do manifesto diverge do oficial",
        ));
    }
    if !validar_semver_estrito(&manifesto.versao, 5)
        || !validar_semver_estrito(&manifesto.min_versao_upgrade, 5)
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: versão SemVer do manifesto inválida",
        ));
    }
    if manifesto.versao_seq < 1 {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: versao_seq deve ser >= 1",
        ));
    }
    if manifesto.contrato_motor_min > manifesto.contrato_motor_max {
        return Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: faixa de contrato do motor inválida",
        ));
    }
    if manifesto.notas_resumo.len() > 16_384 {
        return Err(Recusa::nova(
            422,
            "atualizacao.tamanho_excedido: notas_resumo excede 16 KiB",
        ));
    }
    for key_id in &manifesto.chaves_revogadas {
        if !eh_hex_exato(key_id, 16, false) {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: key_id em chaves_revogadas deve ter 16 hex",
            ));
        }
    }
    if manifesto.artefatos.is_empty() {
        return Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: manifesto sem artefatos",
        ));
    }
    let mut alvos_vistos: BTreeSet<&'static str> = BTreeSet::new();
    for art in &manifesto.artefatos {
        if !alvos_vistos.insert(art.alvo.como_str()) {
            return Err(Recusa::nova(
                422,
                "atualizacao.alvo_incompativel: alvo duplicado na lista de artefatos",
            ));
        }
        if !validar_nome_arquivo_simples(&art.arquivo) {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: nome de arquivo do artefato inválido",
            ));
        }
        validar_url_rel(&art.url_rel)?;
        if !eh_hex_exato(&art.sha256, 64, true) {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: sha256 do artefato deve ser 64 hex minúsculo",
            ));
        }
        if art.papeis_incluidos.is_empty() {
            return Err(Recusa::nova(
                422,
                "atualizacao.alvo_incompativel: papeis_incluidos não pode ser vazio",
            ));
        }
        let mut papeis_vistos: BTreeSet<&str> = BTreeSet::new();
        for papel in &art.papeis_incluidos {
            if !PAPEIS_VALIDOS_ARTEFATO.contains(&papel.as_str())
                || !papeis_vistos.insert(papel.as_str())
            {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.alvo_incompativel: papel inválido ou duplicado em papeis_incluidos",
                ));
            }
        }
        // Coerência integral de campos `delta_*` (`#9`)
        let tem_algum_delta = art.delta_de_versao.is_some()
            || art.delta_arquivo.is_some()
            || art.delta_sha256.is_some()
            || art.delta_tamanho_bytes.is_some();
        if tem_algum_delta {
            let (Some(d_ver), Some(d_arq), Some(d_sha), Some(d_tam)) = (
                art.delta_de_versao.as_deref(),
                art.delta_arquivo.as_deref(),
                art.delta_sha256.as_deref(),
                art.delta_tamanho_bytes,
            ) else {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: metadados delta_* incompletos",
                ));
            };
            if !validar_semver_estrito(d_ver, 5) {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: delta_de_versao não é SemVer válido",
                ));
            }
            if !validar_nome_arquivo_simples(d_arq) {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: delta_arquivo inválido",
                ));
            }
            if !eh_hex_exato(d_sha, 64, true) {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: delta_sha256 deve ser 64 hex minúsculo",
                ));
            }
            if d_tam == 0 || d_tam > MAX_PACOTE_DOWNLOAD_BYTES {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.tamanho_excedido: delta_tamanho_bytes fora de 1..=64 MiB",
                ));
            }
        }
        if let Some(ref thumb) = art.authenticode_thumbprint_sha256
            && !eh_hex_exato(thumb, 64, true)
        {
            return Err(Recusa::nova(
                422,
                "atualizacao.assinatura_invalida: authenticode_thumbprint_sha256 deve ser 64 hex minúsculo",
            ));
        }
    }
    Ok(manifesto)
}

/// Verifica assinatura Minisign offline, garante que o `key_id` pertence estritamente ao par pinado,
/// parseia o manifesto e valida 1:1 o `trusted comment` (`C8-06.2`, `C8-06.3`, `C8-08.2`).
pub fn verificar_manifesto_assinado_offline(
    manifesto_bytes: &[u8],
    assinatura_minisig: &str,
    chaves_pinadas: &ChavesPublicasPinadas,
    verificador: &dyn VerificadorAssinaturaMinisign,
) -> Result<(ManifestoRelease, String, String), Recusa> {
    if manifesto_bytes.len() > MAX_MANIFESTO_BYTES {
        return Err(Recusa::nova(
            422,
            "atualizacao.tamanho_excedido: release-manifest.json excede 256 KiB",
        ));
    }
    let assinada = verificador.verificar(manifesto_bytes, assinatura_minisig, chaves_pinadas)?;
    let key_id_norm = assinada.key_id.to_ascii_lowercase();
    if chaves_pinadas.buscar_por_key_id(&key_id_norm).is_none() {
        return Err(Recusa::nova(
            422,
            "atualizacao.assinatura_invalida: assinatura não pertence às 2 chaves públicas pinadas",
        ));
    }

    let manifesto = parsear_manifesto_estrito(manifesto_bytes)?;
    let tc = TrustedCommentCanonica::parsear(&assinada.trusted_comment)?;
    tc.conferir_contra_manifesto(&manifesto, manifesto_bytes)?;

    let manifesto_sha256 = sha256_hex(manifesto_bytes);
    Ok((manifesto, key_id_norm, manifesto_sha256))
}

/// Valida frescor anti-freeze do manifesto (`publicado_em <= agora + 300`,
/// `publicado_em < expira_em <= publicado_em + 7_776_000`, `agora <= expira_em` — `C8-06.4`).
pub fn validar_janela_temporal(manifesto: &ManifestoRelease, agora_s: i64) -> Result<(), Recusa> {
    if manifesto.publicado_em <= 0
        || manifesto.expira_em <= manifesto.publicado_em
        || manifesto.expira_em.saturating_sub(manifesto.publicado_em) > MAX_VALIDADE_MANIFESTO_S
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.manifesto_expirado: janela de validade do manifesto inválida (> 90 dias)",
        ));
    }
    if manifesto.publicado_em > agora_s.saturating_add(JANELA_FUTURO_PUBLICACAO_S) {
        return Err(Recusa::nova(
            422,
            "atualizacao.manifesto_expirado: manifesto com carimbo publicado_em no futuro (> 300 s)",
        ));
    }
    if agora_s > manifesto.expira_em {
        return Err(Recusa::nova(
            422,
            "atualizacao.manifesto_expirado: manifesto vencido (anti-freeze)",
        ));
    }
    Ok(())
}

/// Parâmetros do host local usados para checar compatibilidade do manifesto (`C8-08.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilidadeHost {
    pub alvo_esperado: AlvoRelease,
    pub canal_esperado: CanalAtualizacao,
    pub contrato_motor_suportado_min: u32,
    pub contrato_motor_suportado_max: u32,
    pub migracao_nucleo_atual: u32,
    pub migracao_eventos_atual: u32,
}

/// Seleciona o artefato compatível e impõe compatibilidade de canal, contrato, migração e tetos de tamanho (`C8-08.4`, `C8-08.7`).
pub fn selecionar_artefato_compativel<'a>(
    manifesto: &'a ManifestoRelease,
    host: &CompatibilidadeHost,
) -> Result<&'a ArtefatoRelease, Recusa> {
    if manifesto.canal != host.canal_esperado {
        return Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: canal do manifesto diverge do canal configurado",
        ));
    }
    let inter_min = manifesto
        .contrato_motor_min
        .max(host.contrato_motor_suportado_min);
    let inter_max = manifesto
        .contrato_motor_max
        .min(host.contrato_motor_suportado_max);
    if inter_min > inter_max {
        return Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: faixa de contrato do motor incompatível",
        ));
    }
    if manifesto.migracao_nucleo_max < host.migracao_nucleo_atual
        || manifesto.migracao_eventos_max < host.migracao_eventos_atual
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.alvo_incompativel: manifesto não suporta a versão atual do banco SQLite",
        ));
    }

    let art = manifesto
        .artefatos
        .iter()
        .find(|a| a.alvo == host.alvo_esperado)
        .ok_or_else(|| {
            Recusa::nova(
                422,
                "atualizacao.alvo_incompativel: artefato ausente para o alvo deste host",
            )
        })?;

    if art.tamanho_bytes == 0 || art.tamanho_bytes > MAX_PACOTE_DOWNLOAD_BYTES {
        return Err(Recusa::nova(
            422,
            "atualizacao.tamanho_excedido: pacote excede o teto de download de 64 MiB",
        ));
    }
    if let Some(teto_bin) = art.alvo.teto_binario_principal_bytes()
        && (art.binario_principal_bytes == 0 || art.binario_principal_bytes > teto_bin)
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.tamanho_excedido: binário principal deve ser > 0 e <= teto da plataforma",
        ));
    }

    Ok(art)
}

/// Impõe o espaço livre mínimo obrigatório `>= max(512 MiB, 3 * tamanho_descomprimido)` (`C8-08.7`).
pub fn validar_espaco_disco(
    disco_livre_bytes: u64,
    tamanho_descomprimido_bytes: u64,
) -> Result<(), Recusa> {
    let necessario = MIN_DISCO_LIVRE_BYTES.max(tamanho_descomprimido_bytes.saturating_mul(3));
    if disco_livre_bytes < necessario {
        return Err(Recusa::nova(
            507,
            format!(
                "atualizacao.disco_insuficiente: livre={disco_livre_bytes} B, mínimo={necessario} B"
            ),
        ));
    }
    Ok(())
}

/// Confere `SHA-256` em tempo constante sobre os bytes fornecidos (`C8-08.6`).
pub fn conferir_sha256_bytes(dados: &[u8], sha256_esperado: &str) -> Result<(), Recusa> {
    if !eh_hex_exato(sha256_esperado, 64, true) {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: hash esperado inválido",
        ));
    }
    let calculado = sha256_hex(dados);
    if !comparar_tempo_constante(calculado.as_bytes(), sha256_esperado.as_bytes()) {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: divergência de SHA-256",
        ));
    }
    Ok(())
}

/// Tipo de entrada em um arquivo empacotado (`tar.zst` / `nupkg` / `zip`) para validação pré-extração.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TipoEntradaArquivo {
    ArquivoRegular,
    Diretorio,
    Symlink { alvo: String },
    Hardlink { alvo: String },
    DispositivoEspecial,
}

/// Metadados de uma entrada a extrair em diretório isolado (`C8-08.6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntradaArquivoPlano {
    pub caminho: String,
    pub tipo: TipoEntradaArquivo,
    pub tamanho_descomprimido: u64,
    pub modo_unix: u32,
}

fn validar_caminho_relativo_seguro(caminho: &str) -> Result<Vec<String>, Recusa> {
    if caminho.is_empty()
        || caminho.starts_with('/')
        || caminho.contains('\\')
        || caminho.contains('\0')
        || !detectar_sinais_m73(caminho).is_empty()
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: entrada com caminho absoluto ou proibido",
        ));
    }
    let bytes = caminho.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: entrada com prefixo de drive Windows",
        ));
    }
    let mut segs = Vec::new();
    for seg in caminho.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: path traversal ('..') proibido na extração",
            ));
        }
        segs.push(seg.to_owned());
    }
    if segs.is_empty() {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: entrada de extração vazia",
        ));
    }
    Ok(segs)
}

fn validar_e_resolver_alvo_link_seguro(
    segs_entrada: &[String],
    alvo: &str,
    relativo_ao_pai: bool,
    symlinks_vistos: &BTreeSet<String>,
    arquivos_regulares: &BTreeSet<String>,
) -> Result<String, Recusa> {
    if alvo.is_empty()
        || alvo.starts_with('/')
        || alvo.contains('\\')
        || alvo.contains('\0')
        || !detectar_sinais_m73(alvo).is_empty()
    {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: link aponta para caminho absoluto ou inválido",
        ));
    }
    let bytes = alvo.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: link aponta para prefixo de drive Windows",
        ));
    }

    let mut resolvido: Vec<String> = if relativo_ao_pai {
        segs_entrada[..segs_entrada.len().saturating_sub(1)].to_vec()
    } else {
        Vec::new()
    };

    let mut tem_segmento_alvo = false;
    for seg in alvo.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            // Proíbe `..` em links (fecha tar-slip / zip-slip por cadeia de symlinks, `#1`)
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: segmento '..' proibido em alvo de symlink/hardlink",
            ));
        }
        tem_segmento_alvo = true;
        resolvido.push(seg.to_owned());
        let caminho_parcial = resolvido.join("/");
        if symlinks_vistos.contains(&caminho_parcial) {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: link atravessa ou encadeia outro symlink",
            ));
        }
    }

    if !tem_segmento_alvo || resolvido.is_empty() {
        return Err(Recusa::nova(
            422,
            "atualizacao.checksum_invalido: alvo de link vazio ou aponta para a própria raiz",
        ));
    }

    // Nenhum prefixo intermediário do alvo resolvido pode ser arquivo regular
    for k in 1..resolvido.len() {
        let pref = resolvido[..k].join("/");
        if arquivos_regulares.contains(&pref) {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: prefixo de alvo de link colide com arquivo regular",
            ));
        }
    }

    Ok(resolvido.join("/"))
}

/// Valida integralmente um plano de extração contra traversal, cadeia de symlinks (tar-slip/zip-slip),
/// caminhos duplicados, hardlinks para alvos inexistentes/symlinks, dispositivos especiais,
/// bits SUID/SGID (`0o6000`) e expansão descomprimida `> 128 MiB` (`C8-08.6`, `#1`).
pub fn validar_plano_extracao_segura(
    _destino_raiz: &Path,
    entradas: &[EntradaArquivoPlano],
) -> Result<u64, Recusa> {
    let mut total_descomprimido: u64 = 0;
    let mut todos_caminhos: BTreeSet<String> = BTreeSet::new();
    let mut diretorios: BTreeSet<String> = BTreeSet::new();
    let mut arquivos_regulares: BTreeSet<String> = BTreeSet::new();
    let mut symlinks: BTreeSet<String> = BTreeSet::new();

    for ent in entradas {
        let segs = validar_caminho_relativo_seguro(&ent.caminho)?;
        if (ent.modo_unix & 0o6000) != 0 {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: entrada com bit SUID/SGID proibida",
            ));
        }

        let chave = segs.join("/");
        if !todos_caminhos.insert(chave.clone()) {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: caminho duplicado no arquivo de extração",
            ));
        }

        // Nenhum prefixo pai pode atravessar symlink ou arquivo regular já registrado (`#1`)
        for k in 1..segs.len() {
            let pref = segs[..k].join("/");
            if symlinks.contains(&pref) {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: entrada atravessa prefixo pai que é symlink",
                ));
            }
            if arquivos_regulares.contains(&pref) {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: prefixo pai colide com arquivo regular",
                ));
            }
            diretorios.insert(pref);
        }

        match &ent.tipo {
            TipoEntradaArquivo::ArquivoRegular => {
                if diretorios.contains(&chave) {
                    return Err(Recusa::nova(
                        422,
                        "atualizacao.checksum_invalido: arquivo regular colide com diretório já existente",
                    ));
                }
                arquivos_regulares.insert(chave);
            }
            TipoEntradaArquivo::Diretorio => {
                diretorios.insert(chave);
            }
            TipoEntradaArquivo::Symlink { alvo } => {
                if diretorios.contains(&chave) {
                    return Err(Recusa::nova(
                        422,
                        "atualizacao.checksum_invalido: symlink colide com diretório já existente",
                    ));
                }
                let _alvo_canon = validar_e_resolver_alvo_link_seguro(
                    &segs,
                    alvo,
                    true,
                    &symlinks,
                    &arquivos_regulares,
                )?;
                symlinks.insert(chave);
            }
            TipoEntradaArquivo::Hardlink { alvo } => {
                if diretorios.contains(&chave) {
                    return Err(Recusa::nova(
                        422,
                        "atualizacao.checksum_invalido: hardlink colide com diretório já existente",
                    ));
                }
                let alvo_canon = validar_e_resolver_alvo_link_seguro(
                    &segs,
                    alvo,
                    false,
                    &symlinks,
                    &arquivos_regulares,
                )?;
                if !arquivos_regulares.contains(&alvo_canon) {
                    return Err(Recusa::nova(
                        422,
                        "atualizacao.checksum_invalido: hardlink exige alvo já existente como arquivo regular dentro do destino",
                    ));
                }
                arquivos_regulares.insert(chave);
            }
            TipoEntradaArquivo::DispositivoEspecial => {
                return Err(Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: dispositivo especial proibido na extração",
                ));
            }
        }

        total_descomprimido = total_descomprimido
            .checked_add(ent.tamanho_descomprimido)
            .ok_or_else(|| {
                Recusa::nova(
                    422,
                    "atualizacao.checksum_invalido: overflow na soma de bytes descomprimidos",
                )
            })?;
        if total_descomprimido > MAX_EXTRACAO_DESCOMPRIMIDA_BYTES {
            return Err(Recusa::nova(
                422,
                "atualizacao.checksum_invalido: expansão descomprimida excede 128 MiB (anti-bomb)",
            ));
        }
    }

    Ok(total_descomprimido)
}

/// Resumo retornado por um extrator concreto de pacotes (`tar.zst` / `nupkg` em `D1-WIRE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoExtracao {
    pub diretorio_destino: PathBuf,
    pub total_descomprimido_bytes: u64,
    pub caminho_binario_principal: PathBuf,
    pub sha256_binario_principal: String,
}

/// Trait puro de extração segura de pacotes (isolando `ruzstd`/`tar` para `D1-WIRE`).
pub trait ExtratorPacote: Send + Sync {
    fn extrair_em(
        &self,
        arquivo_pacote: &Path,
        destino_isolado: &Path,
        limite_descomprimido_bytes: u64,
    ) -> Result<ResultadoExtracao, Recusa>;
}
