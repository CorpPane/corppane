#![forbid(unsafe_code)]

//! Domínio puro de Cofres locais HKDF-R13 e externos (`Proton Pass`, `1Password`) — `C5-39` e `C5-40`:
//! - Tipos fechados (`ProvedorCofre`, `EscopoCofreCadastro`, `EstadoCofre`, `ReferenciaChave`) com
//!   parser estrito para `cofre://<escopo>/<NOME>`, `pass://<Cofre>/<Item>/<Campo>` e
//!   `op://<Cofre>/<Item>/<Campo>`;
//! - Validação de chave mestra local (`>= 32` chars de alta entropia, sem controles/`M-73`) e
//!   empacotamento/desempacotamento cifrado exclusivamente em `v2` via `nucleo_fundacao::cofre::Cofre`
//!   (`HKDF-SHA256` + `AES-256-GCM`, `Zeroizing<String>` e `Debug` `[REDACTED]`);
//! - Matriz fechada de autorização `C5-40` (incluindo teto de `20` cofres restritos → `422 cofre.limite_restritos`);
//! - Projeção pública segura (`CofrePublico` sem credencial e com `lista_acesso` restrita a admin);
//! - Proteção `ON DELETE RESTRICT` (`409 cofre.tem_chaves` e `409 chave.referenciada_por_conta_agente`
//!   com sigilo de dependentes alheios — `C5-40.4` / `EP10-11`);
//! - Validação obrigatória de `TesteConexaoCofre` pré-persistência/rotação com timeout `<= 15 s`,
//!   endpoint HTTPS validado sob `R12` (`nucleo_fundacao::ssrf`) e sanitização estrita de erro.

use std::collections::BTreeMap;
use std::fmt;

use nucleo_arquivos_eventos::texto::cortar_chars;
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::ssrf::{
    DestinoPinado, EsquemaHttp, ResolvedorDns, UrlValidada, resolver_e_validar_url_com,
    validar_url_sintaxe,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::c5_cofres::pedidos_e_chaves::RedatorSegredos;
use crate::c5_cofres::{
    AtorCofre, ERRO_ACESSO_NEGADO, ERRO_APARELHO_SOMENTE_LEITURA, ERRO_CHAVE_MESTRA_INVALIDA,
    ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE, ERRO_COFRE_INVALIDO, ERRO_COFRE_TEM_CHAVES,
    ERRO_CREDENCIAL_INVALIDA, ERRO_CRIPTOGRAFIA_INDISPONIVEL, ERRO_ENDPOINT_SSRF_BLOQUEADO,
    ERRO_LIMITE_RESTRITOS, ERRO_REFERENCIA_INVALIDA, ERRO_TESTE_CONEXAO_FALHOU,
    ERRO_TESTE_CONEXAO_OBRIGATORIO, ERRO_TIMEOUT_INVALIDO, ErroC5Cofres, EscopoAparelho,
    PapelConta, ProvaNivel3Admin, ProvaReautenticacaoTitular, base64_variantes_3_offsets,
    codificar_url_percent, contem_controle_ou_m73, exigir_ator_pessoa_completo,
    identificador_pessoa_valido, pessoa_igual, validar_nivel3_administrativo,
    validar_reautenticacao_titular,
};

// ── Constantes normativas C5-39 e C5-40 ──────────────────────────────────────────────────────

/// Comprimento mínimo em caracteres Unicode da chave mestra do cofre local (`C5-39.2`).
pub const MIN_CHAVE_MESTRA_CHARS: usize = 32;

/// Teto em bytes da chave mestra do cofre local.
pub const MAX_CHAVE_MESTRA_BYTES: usize = 4_096;

/// Mínimo de símbolos distintos exigidos para alta entropia na chave mestra (`C5-39.2`).
pub const MIN_SIMBOLOS_DISTINTOS_CHAVE_MESTRA: usize = 10;

/// Entropia mínima total (em bits de Shannon) exigida para a chave mestra local.
pub const MIN_ENTROPIA_TOTAL_BITS: f64 = 96.0;

/// Entropia mínima média por caractere (em bits de Shannon) exigida para a chave mestra local.
pub const MIN_ENTROPIA_POR_CHAR_BITS: f64 = 2.8;

/// Teto em bytes de uma credencial de acesso a cofre externo.
pub const MAX_CREDENCIAL_COFRE_BYTES: usize = 8_192;

/// Teto máximo de cofres restritos por instalação (`C5-40.1`).
pub const MAX_COFRES_RESTRITOS: usize = 20;

/// Comprimento máximo do nome de um cofre (`§8.1 cofres_externos.nome`).
pub const MAX_NOME_COFRE_CHARS: usize = 64;

/// Comprimento máximo de uma referência de chave (`cofre://`, `pass://`, `op://`).
pub const MAX_REFERENCIA_CHAVE_BYTES: usize = 512;

/// Comprimento máximo de um segmento individual em `pass://` ou `op://`.
pub const MAX_SEGMENTO_REFERENCIA_CHARS: usize = 128;

/// Timeout máximo permitido para o teste de conexão de um cofre externo (`15 s`, `C5-40.2`).
pub const TIMEOUT_TESTE_COFRE_MAX_MS: u64 = 15_000;

/// Tamanho máximo do resumo sanitizado de erro de conexão com provedor de cofre.
pub const MAX_ERRO_SANITIZADO_CHARS: usize = 240;

// ── Enums fechados de domínio (`snake_case` estrito) ─────────────────────────────────────────

/// Os 3 provedores nativos de cofre suportados (`C5-39.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvedorCofre {
    LocalHkdf,
    ProtonPass,
    Onepassword,
}

impl ProvedorCofre {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalHkdf => "local_hkdf",
            Self::ProtonPass => "proton_pass",
            Self::Onepassword => "onepassword",
        }
    }

    pub const fn eh_externo(self) -> bool {
        !matches!(self, Self::LocalHkdf)
    }
}

/// Os 3 escopos de cadastro de cofres (`C5-40.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoCofreCadastro {
    Pessoal,
    Restrito,
    Time,
}

impl EscopoCofreCadastro {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pessoal => "pessoal",
            Self::Restrito => "restrito",
            Self::Time => "time",
        }
    }
}

/// Estado operacional do cofre após o teste de conectividade (`§8.1 cofres_externos.estado`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoCofre {
    Ativo,
    Erro,
    NaoTestado,
}

/// Escopo lógico aceito na URI `cofre://<escopo>/<NOME>` (`C5-39.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoReferenciaLocal {
    Pessoal,
    Restrito,
    Time,
    App,
}

impl EscopoReferenciaLocal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pessoal => "pessoal",
            Self::Restrito => "restrito",
            Self::Time => "time",
            Self::App => "app",
        }
    }

    pub fn parsear(bruto: &str) -> Option<Self> {
        match bruto {
            "pessoal" => Some(Self::Pessoal),
            "restrito" => Some(Self::Restrito),
            "time" => Some(Self::Time),
            "app" => Some(Self::App),
            _ => None,
        }
    }
}

/// Referência estrita a uma chave em cofre local ou externo (`C5-39.3`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "provedor", rename_all = "snake_case")]
pub enum ReferenciaChave {
    LocalHkdf {
        escopo: EscopoReferenciaLocal,
        nome: String,
    },
    ProtonPass {
        cofre: String,
        item: String,
        campo: String,
    },
    Onepassword {
        cofre: String,
        item: String,
        campo: String,
    },
}

impl ReferenciaChave {
    /// Parser estrito para `cofre://<escopo>/<NOME>`, `pass://<Cofre>/<Item>/<Campo>` e
    /// `op://<Cofre>/<Item>/<Campo>`. Rejeita controles, NUL, `M-73`, `..`, segmentos vazios,
    /// barras invertidas, query/fragmento, espaços nas bordas e esquemas desconhecidos.
    pub fn parsear(bruto: &str) -> Result<Self, ErroC5Cofres> {
        if bruto.is_empty() || bruto.len() > MAX_REFERENCIA_CHAVE_BYTES {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_REFERENCIA_INVALIDA,
                "Referência de chave vazia ou acima do limite permitido.",
            )
            .com_regra("C5-39.3"));
        }
        if bruto != bruto.trim() {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_REFERENCIA_INVALIDA,
                "Referência de chave não pode conter espaços nas bordas.",
            )
            .com_regra("C5-39.3"));
        }
        if contem_controle_ou_m73(bruto) || bruto.contains('\0') {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_REFERENCIA_INVALIDA,
                "Referência de chave contém caracteres de controle, NUL ou anômalos (M-73).",
            )
            .com_regra("C5-39.3"));
        }
        if bruto.contains('\\')
            || bruto.contains("..")
            || bruto.contains('?')
            || bruto.contains('#')
        {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_REFERENCIA_INVALIDA,
                "Referência de chave contém sequência proibida (.., \\, ? ou #).",
            )
            .com_regra("C5-39.3"));
        }

        if let Some(resto) = bruto.strip_prefix("cofre://") {
            let partes: Vec<&str> = resto.split('/').collect();
            if partes.len() != 2 {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_REFERENCIA_INVALIDA,
                    "Referência cofre:// deve seguir exatamente o formato cofre://<escopo>/<NOME>.",
                )
                .com_regra("C5-39.3"));
            }
            let (escopo_raw, nome_raw) = (partes[0], partes[1]);
            validar_segmento_basico(escopo_raw, "escopo")?;
            validar_segmento_basico(nome_raw, "nome")?;
            let escopo = EscopoReferenciaLocal::parsear(escopo_raw).ok_or_else(|| {
                ErroC5Cofres::entrada_invalida(
                    ERRO_REFERENCIA_INVALIDA,
                    "Escopo desconhecido em referência cofre:// (aceitos: pessoal, restrito, time, app).",
                )
                .com_regra("C5-39.3")
            })?;
            if !nome_chave_valido_lexico(nome_raw) {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_REFERENCIA_INVALIDA,
                    "Nome de chave em cofre:// deve casar com ^[A-Z0-9_]{2,64}$.",
                )
                .com_regra("C5-39.3"));
            }
            return Ok(Self::LocalHkdf {
                escopo,
                nome: nome_raw.to_owned(),
            });
        }

        if let Some(resto) = bruto.strip_prefix("pass://") {
            let (cofre, item, campo) = parsear_tres_segmentos(resto, "pass://")?;
            return Ok(Self::ProtonPass { cofre, item, campo });
        }

        if let Some(resto) = bruto.strip_prefix("op://") {
            let (cofre, item, campo) = parsear_tres_segmentos(resto, "op://")?;
            return Ok(Self::Onepassword { cofre, item, campo });
        }

        Err(ErroC5Cofres::entrada_invalida(
            ERRO_REFERENCIA_INVALIDA,
            "Esquema de referência de chave desconhecido (aceitos: cofre://, pass://, op://).",
        )
        .com_regra("C5-39.3"))
    }

    /// Retorna o provedor correspondente à referência.
    pub const fn provedor(&self) -> ProvedorCofre {
        match self {
            Self::LocalHkdf { .. } => ProvedorCofre::LocalHkdf,
            Self::ProtonPass { .. } => ProvedorCofre::ProtonPass,
            Self::Onepassword { .. } => ProvedorCofre::Onepassword,
        }
    }

    /// Serializa a referência em sua forma canônica URI.
    pub fn canonica(&self) -> String {
        match self {
            Self::LocalHkdf { escopo, nome } => format!("cofre://{}/{nome}", escopo.as_str()),
            Self::ProtonPass { cofre, item, campo } => format!("pass://{cofre}/{item}/{campo}"),
            Self::Onepassword { cofre, item, campo } => format!("op://{cofre}/{item}/{campo}"),
        }
    }
}

fn validar_segmento_basico(seg: &str, rotulo: &str) -> Result<(), ErroC5Cofres> {
    if seg.is_empty() || seg.chars().count() > MAX_SEGMENTO_REFERENCIA_CHARS {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_REFERENCIA_INVALIDA,
            format!("Segmento {rotulo} vazio ou acima do limite na referência."),
        )
        .com_regra("C5-39.3"));
    }
    if seg != seg.trim() {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_REFERENCIA_INVALIDA,
            format!("Segmento {rotulo} contém espaços nas bordas."),
        )
        .com_regra("C5-39.3"));
    }
    if seg == "." || seg == ".." {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_REFERENCIA_INVALIDA,
            format!("Segmento {rotulo} não pode ser '.' nem '..'."),
        )
        .com_regra("C5-39.3"));
    }
    Ok(())
}

fn parsear_tres_segmentos(
    resto: &str,
    esquema: &str,
) -> Result<(String, String, String), ErroC5Cofres> {
    let partes: Vec<&str> = resto.split('/').collect();
    if partes.len() != 3 {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_REFERENCIA_INVALIDA,
            format!("Referência {esquema} deve seguir exatamente o formato {esquema}<Cofre>/<Item>/<Campo>."),
        )
        .com_regra("C5-39.3"));
    }
    validar_segmento_basico(partes[0], "cofre")?;
    validar_segmento_basico(partes[1], "item")?;
    validar_segmento_basico(partes[2], "campo")?;
    Ok((
        partes[0].to_owned(),
        partes[1].to_owned(),
        partes[2].to_owned(),
    ))
}

/// Validação léxica canônica de nome de chave: `^[A-Z0-9_]{2,64}$` (sem nenhum prefixo reservado, `EP10-11`).
pub(crate) fn nome_chave_valido_lexico(nome: &str) -> bool {
    let b = nome.as_bytes();
    (2..=64).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

// ── Chave mestra local e empacotamento HKDF-R13 (`C5-39.1`, `C5-39.2`) ──────────────────────

/// Chave mestra local validada (`>= 32` chars de alta entropia, sem controles), mantida em
/// `Zeroizing<String>` e sempre redatada em `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ChaveMestraLocal {
    material: Zeroizing<String>,
}

impl fmt::Debug for ChaveMestraLocal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaveMestraLocal")
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl ChaveMestraLocal {
    /// Valida e encapsula uma chave mestra local sob `C5-39.2`.
    pub fn validar(bruta: &str) -> Result<Self, ErroC5Cofres> {
        validar_chave_mestra_local(bruta)?;
        Ok(Self {
            material: Zeroizing::new(bruta.to_owned()),
        })
    }

    /// Abre o cofre criptográfico `nucleo_fundacao::cofre::Cofre` (HKDF-SHA256 + AES-256-GCM `v2`).
    pub fn abrir_cofre(&self) -> Result<Cofre, ErroC5Cofres> {
        let cofre = Cofre::novo(self.material.as_str());
        if !cofre.pronto() {
            return Err(ErroC5Cofres::indisponivel(
                ERRO_CRIPTOGRAFIA_INDISPONIVEL,
                "Cofre HKDF não pôde ser inicializado com a chave mestra fornecida.",
            )
            .com_regra("C5-39.1"));
        }
        Ok(cofre)
    }
}

/// Valida os requisitos de comprimento, controles e alta entropia da chave mestra local (`C5-39.2`).
pub fn validar_chave_mestra_local(bruta: &str) -> Result<(), ErroC5Cofres> {
    if bruta.is_empty() || bruta.len() > MAX_CHAVE_MESTRA_BYTES {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            "Chave mestra ausente ou acima do tamanho máximo permitido.",
        )
        .com_regra("C5-39.2"));
    }
    if bruta != bruta.trim() {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            "Chave mestra não pode conter espaços em branco nas bordas.",
        )
        .com_regra("C5-39.2"));
    }
    if contem_controle_ou_m73(bruta) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            "Chave mestra não pode conter caracteres de controle, NUL ou anômalos (M-73).",
        )
        .com_regra("C5-39.2"));
    }

    let chars: Vec<char> = bruta.chars().collect();
    if chars.len() < MIN_CHAVE_MESTRA_CHARS {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            format!(
                "Chave mestra curta demais: exige no mínimo {MIN_CHAVE_MESTRA_CHARS} caracteres."
            ),
        )
        .com_regra("C5-39.2"));
    }

    let mut freq: BTreeMap<char, usize> = BTreeMap::new();
    let (mut tem_min, mut tem_mai, mut tem_dig, mut tem_simb) = (false, false, false, false);
    for &c in &chars {
        *freq.entry(c).or_insert(0) += 1;
        if c.is_ascii_lowercase() {
            tem_min = true;
        } else if c.is_ascii_uppercase() {
            tem_mai = true;
        } else if c.is_ascii_digit() {
            tem_dig = true;
        } else {
            tem_simb = true;
        }
    }

    let classes =
        usize::from(tem_min) + usize::from(tem_mai) + usize::from(tem_dig) + usize::from(tem_simb);
    if freq.len() < MIN_SIMBOLOS_DISTINTOS_CHAVE_MESTRA || classes < 2 {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            "Chave mestra com baixa entropia (poucos símbolos distintos ou classe única).",
        )
        .com_regra("C5-39.2"));
    }

    if eh_repeticao_periodica(&chars, 12) || eh_sequencia_monotonica(&chars) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            "Chave mestra com padrão previsível (repetição periódica ou sequência linear).",
        )
        .com_regra("C5-39.2"));
    }

    let n = chars.len() as f64;
    let entropia_char = freq
        .values()
        .map(|&contagem| {
            let p = (contagem as f64) / n;
            -p * p.log2()
        })
        .sum::<f64>();
    let entropia_total = entropia_char * n;

    if entropia_char < MIN_ENTROPIA_POR_CHAR_BITS || entropia_total < MIN_ENTROPIA_TOTAL_BITS {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CHAVE_MESTRA_INVALIDA,
            "Chave mestra não atinge o piso mínimo de entropia exigido (C5-39.2).",
        )
        .com_regra("C5-39.2"));
    }

    Ok(())
}

fn eh_repeticao_periodica(chars: &[char], max_periodo: usize) -> bool {
    let limite = max_periodo.min(chars.len() / 2);
    for periodo in 1..=limite {
        if chars
            .iter()
            .enumerate()
            .all(|(i, &c)| c == chars[i % periodo])
        {
            return true;
        }
    }
    false
}

fn eh_sequencia_monotonica(chars: &[char]) -> bool {
    if chars.len() < 2 {
        return true;
    }
    let passos = chars.len() - 1;
    let previsiveis = chars
        .windows(2)
        .filter(|w| {
            let d = (w[1] as i64) - (w[0] as i64);
            d == 0 || d == 1 || d == -1
        })
        .count();
    previsiveis * 4 >= passos * 3
}

/// Credencial de acesso a cofre externo mantida exclusivamente em `Zeroizing<String>`, sem
/// `Serialize` e com `Debug` `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct CredencialCofre {
    valor: Zeroizing<String>,
}

impl fmt::Debug for CredencialCofre {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredencialCofre")
            .field("valor", &"[REDACTED]")
            .finish()
    }
}

impl CredencialCofre {
    /// Valida e encapsula uma credencial de cofre externo (linha única, sem controles/`M-73`,
    /// sem espaços nas bordas, `1..=8.192` bytes).
    pub fn nova(bruta: &str) -> Result<Self, ErroC5Cofres> {
        if bruta.is_empty() || bruta.len() > MAX_CREDENCIAL_COFRE_BYTES {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_CREDENCIAL_INVALIDA,
                "Credencial do cofre vazia ou acima de 8.192 bytes.",
            )
            .com_regra("C5-39.1"));
        }
        if bruta != bruta.trim() {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_CREDENCIAL_INVALIDA,
                "Credencial do cofre não pode conter espaços nas bordas.",
            )
            .com_regra("C5-39.1"));
        }
        if contem_controle_ou_m73(bruta) {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_CREDENCIAL_INVALIDA,
                "Credencial do cofre não pode conter quebras de linha, NUL, controles ou M-73.",
            )
            .com_regra("C5-39.1"));
        }
        Ok(Self {
            valor: Zeroizing::new(bruta.to_owned()),
        })
    }

    pub fn expor(&self) -> &str {
        self.valor.as_str()
    }
}

/// Deriva o `EscopoCofre` HKDF-R13 canônico para amarrar criptograficamente a credencial de um cofre.
pub fn escopo_hkdf_para_cofre(
    escopo: EscopoCofreCadastro,
    cofre_id: &str,
    dono_pessoa: Option<&str>,
) -> Result<EscopoCofre, ErroC5Cofres> {
    if cofre_id.is_empty()
        || cofre_id != cofre_id.trim()
        || cofre_id.len() > 80
        || contem_controle_ou_m73(cofre_id)
    {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_COFRE_INVALIDO,
            "Identificador de cofre inválido para derivação HKDF.",
        )
        .com_regra("C5-39.1"));
    }
    match escopo {
        EscopoCofreCadastro::Pessoal => {
            let dono = dono_pessoa
                .filter(|d| identificador_pessoa_valido(d))
                .ok_or_else(|| {
                    ErroC5Cofres::entrada_invalida(
                        ERRO_COFRE_INVALIDO,
                        "Cofre pessoal exige dono_pessoa válido.",
                    )
                    .com_regra("C5-40.1")
                })?;
            Ok(EscopoCofre::Personalizado {
                escopo: format!("cofre_pessoal:{}", dono.to_ascii_lowercase()),
                id: cofre_id.to_owned(),
            })
        }
        EscopoCofreCadastro::Restrito => {
            if dono_pessoa.is_some() {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_COFRE_INVALIDO,
                    "Cofre restrito não pode definir dono_pessoa.",
                )
                .com_regra("C5-40.1"));
            }
            Ok(EscopoCofre::Personalizado {
                escopo: "cofre_restrito".to_owned(),
                id: cofre_id.to_owned(),
            })
        }
        EscopoCofreCadastro::Time => {
            if dono_pessoa.is_some() {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_COFRE_INVALIDO,
                    "Cofre do time não pode definir dono_pessoa.",
                )
                .com_regra("C5-40.1"));
            }
            Ok(EscopoCofre::Personalizado {
                escopo: "cofre_time".to_owned(),
                id: cofre_id.to_owned(),
            })
        }
    }
}

/// Cifra uma credencial de cofre externo exclusivamente em formato HKDF-R13 `v2`.
pub fn empacotar_credencial_cofre(
    cofre_hkdf: &Cofre,
    escopo: EscopoCofreCadastro,
    cofre_id: &str,
    dono_pessoa: Option<&str>,
    credencial: &CredencialCofre,
) -> Result<String, ErroC5Cofres> {
    if !cofre_hkdf.pronto() {
        return Err(ErroC5Cofres::indisponivel(
            ERRO_CRIPTOGRAFIA_INDISPONIVEL,
            "Cofre HKDF-R13 inativo; não é possível cifrar credencial.",
        )
        .com_regra("C5-39.1"));
    }
    let escopo_hkdf = escopo_hkdf_para_cofre(escopo, cofre_id, dono_pessoa)?;
    let cifrado = cofre_hkdf
        .cifrar_no_escopo(&escopo_hkdf, credencial.expor())
        .map_err(|r| {
            ErroC5Cofres::indisponivel(ERRO_CRIPTOGRAFIA_INDISPONIVEL, r.mensagem)
                .com_regra("C5-39.1")
        })?;
    if !cifrado.starts_with("v2:") {
        return Err(ErroC5Cofres::indisponivel(
            ERRO_CRIPTOGRAFIA_INDISPONIVEL,
            "Formato cifrado fora de HKDF-R13 v2 recusado.",
        )
        .com_regra("C5-39.1"));
    }
    Ok(cifrado)
}

/// Decifra uma credencial de cofre externo garantindo formato HKDF-R13 `v2` (sem downgrade `v1`)
/// e devolvendo imediatamente em `CredencialCofre` (`Zeroizing<String>` + `Debug` `[REDACTED]`).
pub fn desempacotar_credencial_cofre(
    cofre_hkdf: &Cofre,
    escopo: EscopoCofreCadastro,
    cofre_id: &str,
    dono_pessoa: Option<&str>,
    credencial_enc: &str,
) -> Result<CredencialCofre, ErroC5Cofres> {
    if !cofre_hkdf.pronto() {
        return Err(ErroC5Cofres::indisponivel(
            ERRO_CRIPTOGRAFIA_INDISPONIVEL,
            "Cofre HKDF-R13 inativo; não é possível abrir credencial.",
        )
        .com_regra("C5-39.1"));
    }
    if !credencial_enc.starts_with("v2:") {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_CREDENCIAL_INVALIDA,
            "Credencial cifrada deve usar exclusivamente o formato HKDF-R13 v2.",
        )
        .com_regra("C5-39.1"));
    }
    let escopo_hkdf = escopo_hkdf_para_cofre(escopo, cofre_id, dono_pessoa)?;
    let aberta = cofre_hkdf
        .abrir_no_escopo(&escopo_hkdf, credencial_enc)
        .ok_or_else(|| {
            ErroC5Cofres::proibido(
                ERRO_CREDENCIAL_INVALIDA,
                "Falha ao decifrar credencial do cofre (escopo, chave ou integridade divergentes).",
            )
            .com_regra("C5-39.1")
        })?;
    let protegida = Zeroizing::new(aberta);
    CredencialCofre::nova(protegida.as_str())
}

// ── Matriz fechada de autorização e limites (`C5-40.1`, `C5-40.3`, `C5-46`) ──────────────────

/// Operação sobre o ciclo de vida de um cofre (`C5-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperacaoCofre {
    Listar,
    Consultar,
    Criar,
    Testar,
    RotacionarCredencial,
    AlterarAcessos,
    Remover,
}

/// Avalia a matriz fechada de autorização `C5-40` para uma operação sobre cofre.
#[allow(clippy::too_many_arguments)]
pub fn autorizar_operacao_cofre(
    ator: &AtorCofre,
    operacao: OperacaoCofre,
    escopo: EscopoCofreCadastro,
    dono_pessoa: Option<&str>,
    lista_acesso: &[String],
    prova_titular: Option<&ProvaReautenticacaoTitular>,
    prova_nivel3: Option<&ProvaNivel3Admin>,
    hash_acao_esperado: &str,
    agora_s: i64,
) -> Result<(), ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, "C5-40.1")?;

    match operacao {
        OperacaoCofre::Listar => Ok(()),
        OperacaoCofre::Consultar => {
            if cofre_visivel_para_ator(escopo, dono_pessoa, lista_acesso, ator) {
                Ok(())
            } else {
                Err(ErroC5Cofres::proibido(
                    ERRO_ACESSO_NEGADO,
                    "Pessoa sem permissão para acessar este cofre.",
                )
                .com_regra("C5-40.3"))
            }
        }
        OperacaoCofre::Testar => {
            if ator.escopo_aparelho == EscopoAparelho::Leitura {
                return Err(ErroC5Cofres::proibido(
                    ERRO_APARELHO_SOMENTE_LEITURA,
                    "Aparelho leitura não pode executar teste mutável de cofre.",
                )
                .com_regra("C5-04.1.5"));
            }
            match escopo {
                EscopoCofreCadastro::Pessoal => {
                    if dono_pessoa.is_some_and(|d| pessoa_igual(&ator.pessoa, d)) {
                        Ok(())
                    } else {
                        Err(ErroC5Cofres::proibido(
                            ERRO_ACESSO_NEGADO,
                            "Apenas o próprio titular pode testar seu cofre pessoal.",
                        )
                        .com_regra("C5-40.1"))
                    }
                }
                EscopoCofreCadastro::Restrito | EscopoCofreCadastro::Time => {
                    if ator.eh_administrador() {
                        Ok(())
                    } else {
                        Err(ErroC5Cofres::proibido(
                            ERRO_ACESSO_NEGADO,
                            "Apenas administrador pode testar cofres restritos ou do time.",
                        )
                        .com_regra("C5-40.1"))
                    }
                }
            }
        }
        OperacaoCofre::Criar | OperacaoCofre::RotacionarCredencial | OperacaoCofre::Remover => {
            if ator.escopo_aparelho == EscopoAparelho::Leitura {
                return Err(ErroC5Cofres::proibido(
                    ERRO_APARELHO_SOMENTE_LEITURA,
                    "Aparelho com escopo leitura não pode criar, rotacionar ou remover cofres.",
                )
                .com_regra("C5-40.1"));
            }
            match escopo {
                EscopoCofreCadastro::Pessoal => {
                    if !dono_pessoa.is_some_and(|d| pessoa_igual(&ator.pessoa, d)) {
                        return Err(ErroC5Cofres::proibido(
                            ERRO_ACESSO_NEGADO,
                            "Apenas o próprio titular pode gerir seu cofre pessoal.",
                        )
                        .com_regra("C5-40.1"));
                    }
                    validar_reautenticacao_titular(
                        ator,
                        prova_titular,
                        hash_acao_esperado,
                        agora_s,
                        "C5-40.1",
                    )
                }
                EscopoCofreCadastro::Restrito | EscopoCofreCadastro::Time => {
                    validar_nivel3_administrativo(
                        ator,
                        prova_nivel3,
                        hash_acao_esperado,
                        agora_s,
                        "C5-40.1",
                    )
                }
            }
        }
        OperacaoCofre::AlterarAcessos => {
            validar_nivel3_administrativo(
                ator,
                prova_nivel3,
                hash_acao_esperado,
                agora_s,
                "C5-40.1",
            )?;
            if escopo == EscopoCofreCadastro::Pessoal {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_COFRE_INVALIDO,
                    "Cofre pessoal não suporta lista de acesso compartilhada.",
                )
                .com_regra("C5-40.1"));
            }
            Ok(())
        }
    }
}

/// Impõe o teto de `20` cofres restritos por instalação (`422 cofre.limite_restritos`, `C5-40.1`).
pub fn validar_limite_cofres_restritos(
    escopo: EscopoCofreCadastro,
    restritos_existentes: usize,
) -> Result<(), ErroC5Cofres> {
    if escopo == EscopoCofreCadastro::Restrito && restritos_existentes >= MAX_COFRES_RESTRITOS {
        return Err(ErroC5Cofres::nao_processavel(
            ERRO_LIMITE_RESTRITOS,
            format!(
                "Limite máximo de {MAX_COFRES_RESTRITOS} cofres restritos por instalação atingido."
            ),
        )
        .com_regra("C5-40.1")
        .com_detalhes(json!({
            "atual": restritos_existentes,
            "limite": MAX_COFRES_RESTRITOS,
        })));
    }
    Ok(())
}

/// Determina se um cofre é visível/resolvível para o ator (`C5-40.3`).
pub fn cofre_visivel_para_ator(
    escopo: EscopoCofreCadastro,
    dono_pessoa: Option<&str>,
    lista_acesso: &[String],
    ator: &AtorCofre,
) -> bool {
    match escopo {
        EscopoCofreCadastro::Pessoal => dono_pessoa.is_some_and(|d| pessoa_igual(&ator.pessoa, d)),
        EscopoCofreCadastro::Restrito => {
            ator.eh_administrador() || lista_acesso.iter().any(|p| pessoa_igual(p, &ator.pessoa))
        }
        EscopoCofreCadastro::Time => {
            ator.eh_administrador()
                || lista_acesso.is_empty()
                || lista_acesso.iter().any(|p| pessoa_igual(p, &ator.pessoa))
        }
    }
}

// ── Projeção pública segura (`C5-40.3`) ──────────────────────────────────────────────────────

/// Registro interno completo de cofre (nunca serializado diretamente para HTTP; `Debug` redatado).
#[derive(Clone, PartialEq, Eq)]
pub struct CofreRegistro {
    pub id: String,
    pub nome: String,
    pub provedor: ProvedorCofre,
    pub escopo: EscopoCofreCadastro,
    pub dono_pessoa: Option<String>,
    pub prioridade: i32,
    pub credencial_enc: Option<String>,
    pub estado: EstadoCofre,
    pub cofres_visiveis: Vec<String>,
    pub ultimo_teste_em: Option<i64>,
    pub erro_resumo_sanitizado: Option<String>,
    pub lista_acesso: Vec<String>,
}

impl fmt::Debug for CofreRegistro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CofreRegistro")
            .field("id", &self.id)
            .field("nome", &self.nome)
            .field("provedor", &self.provedor)
            .field("escopo", &self.escopo)
            .field("dono_pessoa", &self.dono_pessoa)
            .field("prioridade", &self.prioridade)
            .field(
                "credencial_enc",
                &self.credencial_enc.as_ref().map(|_| "[REDACTED]"),
            )
            .field("estado", &self.estado)
            .field("cofres_visiveis", &self.cofres_visiveis)
            .field("ultimo_teste_em", &self.ultimo_teste_em)
            .field("erro_resumo_sanitizado", &self.erro_resumo_sanitizado)
            .field("lista_acesso_qtd", &self.lista_acesso.len())
            .finish()
    }
}

/// Projeção pública segura devolvida por `GET /api/v1/conexoes/cofres` (`C5-40.3`).
/// Nunca contém `credencial` nem `credencial_enc`; `lista_acesso` é omitida para não-admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CofrePublico {
    pub id: String,
    pub nome: String,
    pub provedor: ProvedorCofre,
    pub escopo: EscopoCofreCadastro,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dono_pessoa: Option<String>,
    pub prioridade: i32,
    pub estado: EstadoCofre,
    pub cofres_visiveis: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_teste_em: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub erro_resumo_sanitizado: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lista_acesso: Option<Vec<String>>,
}

/// Projeta um único cofre para o ator com verificação de acesso (`403` fora de `cofres_acessos`).
pub fn projetar_cofre_para_ator(
    cofre: &CofreRegistro,
    ator: &AtorCofre,
) -> Result<CofrePublico, ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, "C5-40.3")?;
    if !cofre_visivel_para_ator(
        cofre.escopo,
        cofre.dono_pessoa.as_deref(),
        &cofre.lista_acesso,
        ator,
    ) {
        return Err(ErroC5Cofres::proibido(
            ERRO_ACESSO_NEGADO,
            "Cofre restrito ou alheio indisponível para este usuário.",
        )
        .com_regra("C5-40.3"));
    }

    let lista_acesso = if ator.papel == PapelConta::Administrador {
        let mut ordenada = cofre.lista_acesso.clone();
        ordenada.sort();
        ordenada.dedup();
        Some(ordenada)
    } else {
        None
    };

    Ok(CofrePublico {
        id: cofre.id.clone(),
        nome: cofre.nome.clone(),
        provedor: cofre.provedor,
        escopo: cofre.escopo,
        dono_pessoa: cofre.dono_pessoa.clone(),
        prioridade: cofre.prioridade,
        estado: cofre.estado,
        cofres_visiveis: cofre.cofres_visiveis.clone(),
        ultimo_teste_em: cofre.ultimo_teste_em,
        erro_resumo_sanitizado: cofre.erro_resumo_sanitizado.clone(),
        lista_acesso,
    })
}

/// Lista todos os cofres visíveis para o ator (omitindo cofres pessoais alheios e cofres restritos
/// sem acesso), ordenados de forma determinística na ordem de busca efetiva (`pessoal` → `restrito`
/// por `(prioridade, id)` → `time` por `(prioridade, id)`).
pub fn listar_cofres_visiveis(
    cofres: &[CofreRegistro],
    ator: &AtorCofre,
) -> Result<Vec<CofrePublico>, ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, "C5-40.3")?;
    let mut filtrados: Vec<&CofreRegistro> = cofres
        .iter()
        .filter(|c| {
            cofre_visivel_para_ator(c.escopo, c.dono_pessoa.as_deref(), &c.lista_acesso, ator)
        })
        .collect();

    filtrados.sort_by(|a, b| {
        ordem_escopo_listagem(a.escopo)
            .cmp(&ordem_escopo_listagem(b.escopo))
            .then_with(|| {
                let a_local = usize::from(a.provedor != ProvedorCofre::LocalHkdf);
                let b_local = usize::from(b.provedor != ProvedorCofre::LocalHkdf);
                if a.escopo == EscopoCofreCadastro::Pessoal {
                    a_local.cmp(&b_local)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.prioridade.cmp(&b.prioridade))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut saida = Vec::with_capacity(filtrados.len());
    for c in filtrados {
        saida.push(projetar_cofre_para_ator(c, ator)?);
    }
    Ok(saida)
}

const fn ordem_escopo_listagem(escopo: EscopoCofreCadastro) -> u8 {
    match escopo {
        EscopoCofreCadastro::Pessoal => 0,
        EscopoCofreCadastro::Restrito => 1,
        EscopoCofreCadastro::Time => 2,
    }
}

// ── Proteção `ON DELETE RESTRICT` (`C5-40.4` / `EP10-11`) ────────────────────────────────────

/// Recusa `DELETE /api/v1/conexoes/cofres/{id}` com `409 cofre.tem_chaves` e `{ chaves_qtd }`
/// quando houver chaves dependentes, sem vazar nomes de chaves alheias (`C5-40.4`).
pub fn validar_remocao_cofre_sem_chaves(chaves_qtd: usize) -> Result<(), ErroC5Cofres> {
    if chaves_qtd > 0 {
        return Err(ErroC5Cofres::conflito(
            ERRO_COFRE_TEM_CHAVES,
            "Não é possível remover o cofre enquanto existirem chaves vinculadas a ele.",
        )
        .com_regra("C5-40.4")
        .com_detalhes(json!({ "chaves_qtd": chaves_qtd })));
    }
    Ok(())
}

/// Metadado de conta de agente referenciando `chaves_cofre.id` via `agentes_contas.chave_cofre_id`
/// (`C5-40.4` / `EP10-11` / `C10-10.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContaAgenteDependente {
    pub conta_id: String,
    pub apelido: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dono_pessoa: Option<String>,
    pub escopo_time: bool,
    pub pessoas_autorizadas: Vec<String>,
}

impl ContaAgenteDependente {
    /// Define se os dados da conta dependente (`conta_id`, `apelido`) podem ser exibidos ao ator.
    pub fn visivel_para(&self, ator: &AtorCofre) -> bool {
        if ator.eh_administrador() {
            return true;
        }
        if self
            .dono_pessoa
            .as_deref()
            .is_some_and(|d| pessoa_igual(d, &ator.pessoa))
        {
            return true;
        }
        if self.escopo_time
            && (self.pessoas_autorizadas.is_empty()
                || self
                    .pessoas_autorizadas
                    .iter()
                    .any(|p| pessoa_igual(p, &ator.pessoa)))
        {
            return true;
        }
        false
    }
}

/// Recusa a remoção de chave ainda referenciada por `agentes_contas.chave_cofre_id` (`409`, `EP10-11`),
/// expondo `{ conta_id, apelido }` exclusivamente quando a conta dependente for visível ao ator.
pub fn validar_remocao_chave_sem_conta_agente(
    contas_dependentes: &[ContaAgenteDependente],
    ator: &AtorCofre,
) -> Result<(), ErroC5Cofres> {
    if contas_dependentes.is_empty() {
        return Ok(());
    }
    if let Some(visivel) = contas_dependentes.iter().find(|c| c.visivel_para(ator)) {
        return Err(ErroC5Cofres::conflito(
            ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE,
            "Chave ainda referenciada por uma conta de agente ativa.",
        )
        .com_regra("EP10-11")
        .com_detalhes(json!({
            "conta_id": visivel.conta_id,
            "apelido": visivel.apelido,
        })));
    }
    Err(ErroC5Cofres::conflito(
        ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE,
        "Chave ainda referenciada por uma conta de agente dependente.",
    )
    .com_regra("EP10-11")
    .com_detalhes(json!({
        "dependentes_qtd": contas_dependentes.len(),
    })))
}

// ── Validação de `TesteConexaoCofre`, SSRF R12 e sanitização de erros (`C5-40.2`) ───────────

/// Configuração de teste de conectividade de um cofre antes de persistir ou rotacionar (`C5-40.2`).
/// Não implementa `Serialize` para jamais serializar `erro_bruto` ou credenciais em respostas;
/// `Debug` redige `erro_bruto` e `endpoint_https` (`[REDACTED]`).
#[derive(Clone, PartialEq, Eq)]
pub struct TesteConexaoCofre {
    pub provedor: ProvedorCofre,
    pub endpoint_https: Option<String>,
    pub timeout_ms: u64,
    pub executado: bool,
    pub sucesso: bool,
    pub duracao_ms: u64,
    pub cofres_visiveis: Vec<String>,
    pub testado_em: Option<i64>,
    pub erro_bruto: Option<Zeroizing<String>>,
}

impl fmt::Debug for TesteConexaoCofre {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TesteConexaoCofre")
            .field("provedor", &self.provedor)
            .field(
                "endpoint_https",
                &self.endpoint_https.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_ms", &self.timeout_ms)
            .field("executado", &self.executado)
            .field("sucesso", &self.sucesso)
            .field("duracao_ms", &self.duracao_ms)
            .field("cofres_visiveis", &self.cofres_visiveis)
            .field("testado_em", &self.testado_em)
            .field(
                "erro_bruto",
                &self.erro_bruto.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Resultado verificado e aprovado do teste pré-persistência de um cofre (`C5-40.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TesteConexaoAprovado {
    pub provedor: ProvedorCofre,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_validado: Option<String>,
    pub cofres_visiveis: Vec<String>,
    pub duracao_ms: u64,
    pub testado_em: i64,
}

fn host_interno_bloqueado_cofre(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return true;
    }
    matches!(
        h.as_str(),
        "localhost" | "local" | "internal" | "arpa" | "home.arpa" | "metadata.google.internal"
    ) || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".arpa")
        || h.ends_with(".home.arpa")
}

/// Valida sintaticamente um endpoint HTTPS de cofre sob a guarda única SSRF `R12`
/// (`nucleo_fundacao::ssrf`), exigindo estritamente esquema `https://` e bloqueando hosts
/// internos (`localhost`, `*.localhost`, `local`, `*.local`, `internal`, `*.internal`, `arpa`,
/// `*.arpa`, `home.arpa`, `*.home.arpa`), qualquer `@` na autoridade (inclusive userinfo vazio),
/// IPs privados/reservados (IPv4 e IPv6, inclusive IPv4-mapped/SIIT/NAT64) e porta `0`.
pub fn validar_endpoint_cofre_https(endpoint: &str) -> Result<UrlValidada, ErroC5Cofres> {
    if endpoint.is_empty() || endpoint != endpoint.trim() || contem_controle_ou_m73(endpoint) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_ENDPOINT_SSRF_BLOQUEADO,
            "Endpoint de cofre vazio, com espaços nas bordas ou caracteres inválidos.",
        )
        .com_regra("C5-40.2"));
    }
    if let Some(pos_esq) = endpoint.find("://") {
        let apos_esq = &endpoint[pos_esq + 3..];
        let fim_autoridade = apos_esq.find(['/', '?', '#']).unwrap_or(apos_esq.len());
        if apos_esq[..fim_autoridade].contains('@') {
            return Err(ErroC5Cofres::entrada_invalida(
                ERRO_ENDPOINT_SSRF_BLOQUEADO,
                "Endpoint de cofre não pode conter '@' ou userinfo na autoridade.",
            )
            .com_regra("R12"));
        }
    }
    let validada = validar_url_sintaxe(endpoint).map_err(|r| {
        ErroC5Cofres::entrada_invalida(ERRO_ENDPOINT_SSRF_BLOQUEADO, r.mensagem).com_regra("R12")
    })?;
    if validada.esquema != EsquemaHttp::Https {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_ENDPOINT_SSRF_BLOQUEADO,
            "Endpoint de provedor de cofre exige exclusivamente HTTPS (https://).",
        )
        .com_regra("C5-40.2"));
    }
    if host_interno_bloqueado_cofre(&validada.host) {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_ENDPOINT_SSRF_BLOQUEADO,
            "Host interno ou reservado (.local, .internal, .arpa, localhost) não é permitido.",
        )
        .com_regra("R12"));
    }
    Ok(validada)
}

/// Valida e fixa DNS (DNS pinning `R12`) para um endpoint HTTPS de cofre externo.
pub async fn validar_endpoint_cofre_https_com_dns(
    endpoint: &str,
    dns: &dyn ResolvedorDns,
) -> Result<DestinoPinado, ErroC5Cofres> {
    let _ = validar_endpoint_cofre_https(endpoint)?;
    let destino = resolver_e_validar_url_com(endpoint, dns)
        .await
        .map_err(|r| {
            ErroC5Cofres::entrada_invalida(ERRO_ENDPOINT_SSRF_BLOQUEADO, r.mensagem)
                .com_regra("R12")
        })?;
    if destino.esquema != EsquemaHttp::Https {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_ENDPOINT_SSRF_BLOQUEADO,
            "Endpoint de provedor de cofre exige exclusivamente HTTPS (https://).",
        )
        .com_regra("C5-40.2"));
    }
    Ok(destino)
}

/// Remove qualquer vestígio da credencial fornecida (literal, Base64 padrão/URL-safe nos 3 offsets,
/// percent-encoding de qualquer caixa e intercalação `M-73`) e padrões de autenticação (`Basic`,
/// `Bearer`, `Token`, URLs com múltiplos `@` na senha, prefixos de chave e pares `chave=valor`) em
/// erros de provedor.
pub fn sanitizar_erro_cofre(erro_bruto: &str, credencial: Option<&CredencialCofre>) -> String {
    let mut limpo = erro_bruto.to_owned();

    if let Some(cred) = credencial {
        let bruto = cred.expor();
        if !bruto.is_empty() {
            if bruto.len() >= crate::c5_cofres::pedidos_e_chaves::MIN_BYTES_REDACAO_SEGREDO {
                let mut redator = RedatorSegredos::novo();
                redator.registrar("CREDENCIAL", bruto);
                limpo = redator
                    .redigir_texto(&limpo)
                    .replace("[SEGREDO_REDIGIDO:CREDENCIAL]", "[CREDENCIAL_OMITIDA]");
            } else {
                let mut candidatos: Vec<Zeroizing<String>> = vec![
                    Zeroizing::new(bruto.to_owned()),
                    Zeroizing::new(codificar_url_percent(bruto, true, false)),
                    Zeroizing::new(codificar_url_percent(bruto, false, false)),
                    Zeroizing::new(codificar_url_percent(bruto, true, true)),
                    Zeroizing::new(codificar_url_percent(bruto, false, true)),
                ];
                candidatos.extend(base64_variantes_3_offsets(bruto.as_bytes(), 4));
                candidatos.sort_by_key(|c| std::cmp::Reverse(c.len()));
                for cand in &candidatos {
                    if !cand.is_empty() && limpo.contains(cand.as_str()) {
                        limpo = limpo.replace(cand.as_str(), "[CREDENCIAL_OMITIDA]");
                    }
                }
            }
        }
    }

    limpo = redigir_padroes_credencial_em_erro(&limpo);
    let sem_controles: String = limpo
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\t' || crate::c5_cofres::eh_char_controle_ou_m73(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let compacto = sem_controles
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ");
    if compacto.is_empty() {
        "Falha ao autenticar ou listar cofres no provedor externo.".to_owned()
    } else {
        cortar_chars(&compacto, MAX_ERRO_SANITIZADO_CHARS, true)
    }
}

fn redigir_urls_com_userinfo(texto: &str) -> String {
    let mut saida = String::with_capacity(texto.len());
    let mut cursor = 0usize;
    while let Some(rel) = texto[cursor..].find("://") {
        let pos_esq = cursor + rel;
        let inicio_aut = pos_esq + 3;
        let resto = &texto[inicio_aut..];
        let fim_rel = resto
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '}' | ',' | ';'
                    )
            })
            .unwrap_or(resto.len());
        let autoridade = &resto[..fim_rel];
        // Usa o ÚLTIMO `@` antes da primeira `/` da autoridade para cobrir senhas contendo `@`.
        if let Some(ultimo_arroba) = autoridade.rfind('@') {
            saida.push_str(&texto[cursor..inicio_aut]);
            saida.push_str("[CREDENCIAL_OMITIDA]");
            cursor = inicio_aut + ultimo_arroba;
        } else {
            saida.push_str(&texto[cursor..inicio_aut]);
            cursor = inicio_aut;
        }
    }
    saida.push_str(&texto[cursor..]);
    saida
}

fn redigir_esquemas_auth_em_texto(texto: &str) -> String {
    let low = texto.to_ascii_lowercase();
    let bytes = texto.as_bytes();
    let low_bytes = low.as_bytes();
    let mut saida = String::with_capacity(texto.len());
    let mut i = 0usize;
    let n = texto.len();

    while i < n {
        let mut casou_esquema: Option<usize> = None;
        for esq in ["bearer", "basic", "token"] {
            let len = esq.len();
            if i + len < n && &low_bytes[i..i + len] == esq.as_bytes() {
                let antes_ok =
                    i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
                let sep = bytes[i + len];
                if antes_ok && (sep == b' ' || sep == b'\t') {
                    casou_esquema = Some(len);
                    break;
                }
            }
        }
        if let Some(len) = casou_esquema {
            let mut j = i + len;
            while j < n && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let aspas = bytes[j];
                j += 1;
                let inicio_tok = j;
                while j < n {
                    let b = bytes[j];
                    if b == b'\r' || b == b'\n' || b == aspas {
                        break;
                    }
                    if aspas == b'"' && b == b'\\' {
                        j += 1;
                        if j < n {
                            if bytes[j] == b'\r' || bytes[j] == b'\n' {
                                break;
                            }
                            if let Some(ch) = texto[j..].chars().next() {
                                j += ch.len_utf8();
                            } else {
                                break;
                            }
                        }
                        continue;
                    }
                    if let Some(ch) = texto[j..].chars().next() {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if j > inicio_tok {
                    saida.push_str(&texto[i..inicio_tok]);
                    saida.push_str("[CREDENCIAL_OMITIDA]");
                    i = j;
                    continue;
                }
            } else if j + 1 < n
                && bytes[j] == b'\\'
                && (bytes[j + 1] == b'"' || bytes[j + 1] == b'\'')
            {
                let aspas = bytes[j + 1];
                j += 2;
                let inicio_tok = j;
                while j < n {
                    let b = bytes[j];
                    if b == b'\r' || b == b'\n' || b == aspas {
                        break;
                    }
                    if b == b'\\' && j + 1 < n && bytes[j + 1] == aspas {
                        break;
                    }
                    if let Some(ch) = texto[j..].chars().next() {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if j > inicio_tok {
                    saida.push_str(&texto[i..inicio_tok]);
                    saida.push_str("[CREDENCIAL_OMITIDA]");
                    i = j;
                    continue;
                }
            } else {
                let inicio_tok = j;
                while j < n {
                    let b = bytes[j];
                    if b.is_ascii_whitespace()
                        || matches!(b, b'"' | b'\'' | b',' | b'}' | b']' | b')' | b';')
                    {
                        break;
                    }
                    j += 1;
                }
                if j > inicio_tok {
                    saida.push_str(&texto[i..inicio_tok]);
                    saida.push_str("[CREDENCIAL_OMITIDA]");
                    i = j;
                    continue;
                }
            }
        }
        if let Some(ch) = texto[i..].chars().next() {
            saida.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    saida
}

fn redigir_padroes_credencial_em_erro(texto: &str) -> String {
    let passo1 = redigir_urls_com_userinfo(texto);
    let passo2 = redigir_esquemas_auth_em_texto(&passo1);
    let mut tokens: Vec<String> = Vec::new();
    for parte in passo2.split_whitespace() {
        let nucleo = parte.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':'
            )
        });
        let low = nucleo.to_ascii_lowercase();
        if low.starts_with("ops_")
            || low.starts_with("pass_")
            || low.starts_with("eyj")
            || low.starts_with("sk-")
            || low.starts_with("sk_")
            || low.starts_with("ghp_")
        {
            tokens.push("[CREDENCIAL_OMITIDA]".to_owned());
            continue;
        }
        if let Some((esq, _dir)) = parte.split_once('=') {
            let esq_low = esq
                .trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | '[' | '-'))
                .to_ascii_lowercase();
            if esq_low.contains("token")
                || esq_low.contains("secret")
                || esq_low.contains("password")
                || esq_low.contains("senha")
                || esq_low.contains("credential")
                || esq_low.contains("api_key")
                || esq_low == "authorization"
            {
                tokens.push(format!("{esq}=[CREDENCIAL_OMITIDA]"));
                continue;
            }
        }
        tokens.push(parte.to_owned());
    }
    tokens.join(" ")
}

/// Valida o teste de conectividade obrigatório pré-persistência/rotação (`C5-40.2`).
pub fn validar_teste_conexao_cofre(
    teste: &TesteConexaoCofre,
    credencial: Option<&CredencialCofre>,
) -> Result<TesteConexaoAprovado, ErroC5Cofres> {
    if teste.timeout_ms == 0 || teste.timeout_ms > TIMEOUT_TESTE_COFRE_MAX_MS {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_TIMEOUT_INVALIDO,
            format!(
                "Timeout do teste de cofre deve estar entre 1 ms e {TIMEOUT_TESTE_COFRE_MAX_MS} ms."
            ),
        )
        .com_regra("C5-40.2"));
    }

    let endpoint_validado = if let Some(ep) = teste.endpoint_https.as_deref() {
        let validada = validar_endpoint_cofre_https(ep)?;
        Some(validada.url.to_string())
    } else {
        None
    };

    if !teste.executado {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_TESTE_CONEXAO_OBRIGATORIO,
            "É obrigatório executar o teste de conexão com o provedor antes de persistir ou rotacionar.",
        )
        .com_regra("C5-40.2"));
    }

    if teste.duracao_ms > teste.timeout_ms {
        return Err(ErroC5Cofres::erro_provedor(
            ERRO_TESTE_CONEXAO_FALHOU,
            "Teste de conexão excedeu o timeout máximo de 15 s; nada foi persistido.",
        )
        .com_regra("C5-40.2"));
    }

    if !teste.sucesso {
        let erro_limpo = sanitizar_erro_cofre(
            teste
                .erro_bruto
                .as_ref()
                .map(|z| z.as_str())
                .unwrap_or("Falha no teste de autenticação do cofre."),
            credencial,
        );
        return Err(
            ErroC5Cofres::erro_provedor(ERRO_TESTE_CONEXAO_FALHOU, erro_limpo).com_regra("C5-40.2"),
        );
    }

    let testado_em = teste.testado_em.ok_or_else(|| {
        ErroC5Cofres::entrada_invalida(
            ERRO_TESTE_CONEXAO_OBRIGATORIO,
            "Carimbo de tempo testado_em obrigatório para teste de conexão aprovado.",
        )
        .com_regra("C5-40.2")
    })?;

    Ok(TesteConexaoAprovado {
        provedor: teste.provedor,
        endpoint_validado,
        cofres_visiveis: teste.cofres_visiveis.clone(),
        duracao_ms: teste.duracao_ms,
        testado_em,
    })
}

/// Valida o nome de um cofre (`1..=64` chars, sem espaços nas bordas, controles ou `M-73`).
pub fn validar_nome_cofre(nome: &str) -> Result<(), ErroC5Cofres> {
    let chars = nome.chars().count();
    if chars == 0
        || chars > MAX_NOME_COFRE_CHARS
        || nome != nome.trim()
        || contem_controle_ou_m73(nome)
    {
        return Err(ErroC5Cofres::entrada_invalida(
            ERRO_COFRE_INVALIDO,
            "Nome do cofre deve ter entre 1 e 64 caracteres sem espaços nas bordas ou controles.",
        )
        .com_regra("C5-40.1"));
    }
    Ok(())
}

/// Entrada pura para validar e empacotar o cadastro de um novo cofre antes da gravação no banco.
pub struct EntradaCadastroCofre<'a> {
    pub cofre_id: &'a str,
    pub nome: &'a str,
    pub provedor: ProvedorCofre,
    pub escopo: EscopoCofreCadastro,
    pub dono_pessoa: Option<&'a str>,
    pub prioridade: i32,
    pub lista_acesso: &'a [String],
    pub credencial: Option<&'a CredencialCofre>,
    pub teste_conexao: Option<&'a TesteConexaoCofre>,
    pub restritos_existentes: usize,
}

/// Valida integralmente autorização, coerência de escopo/provedor, teto de 20 restritos, teste
/// pré-persistência e empacotamento HKDF-R13 `v2` da credencial antes de persistir o cofre (`C5-39`, `C5-40`).
#[allow(clippy::too_many_arguments)]
pub fn preparar_cadastro_cofre(
    entrada: &EntradaCadastroCofre<'_>,
    ator: &AtorCofre,
    cofre_hkdf: &Cofre,
    prova_titular: Option<&ProvaReautenticacaoTitular>,
    prova_nivel3: Option<&ProvaNivel3Admin>,
    hash_acao_esperado: &str,
    agora_s: i64,
) -> Result<CofreRegistro, ErroC5Cofres> {
    autorizar_operacao_cofre(
        ator,
        OperacaoCofre::Criar,
        entrada.escopo,
        entrada.dono_pessoa,
        entrada.lista_acesso,
        prova_titular,
        prova_nivel3,
        hash_acao_esperado,
        agora_s,
    )?;

    validar_nome_cofre(entrada.nome)?;
    validar_limite_cofres_restritos(entrada.escopo, entrada.restritos_existentes)?;
    let _ = escopo_hkdf_para_cofre(entrada.escopo, entrada.cofre_id, entrada.dono_pessoa)?;

    let (credencial_enc, estado, cofres_visiveis, ultimo_teste_em) =
        if entrada.provedor.eh_externo() {
            let cred = entrada.credencial.ok_or_else(|| {
                ErroC5Cofres::entrada_invalida(
                    ERRO_CREDENCIAL_INVALIDA,
                    "Provedor externo exige credencial válida.",
                )
                .com_regra("C5-39.3")
            })?;
            let teste = entrada.teste_conexao.ok_or_else(|| {
                ErroC5Cofres::entrada_invalida(
                    ERRO_TESTE_CONEXAO_OBRIGATORIO,
                    "Provedor externo exige teste de conexão aprovado antes de persistir.",
                )
                .com_regra("C5-40.2")
            })?;
            if teste.provedor != entrada.provedor {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_COFRE_INVALIDO,
                    "Provedor do teste de conexão diverge do provedor do cofre.",
                )
                .com_regra("C5-40.2"));
            }
            let aprovado = validar_teste_conexao_cofre(teste, Some(cred))?;
            let enc = empacotar_credencial_cofre(
                cofre_hkdf,
                entrada.escopo,
                entrada.cofre_id,
                entrada.dono_pessoa,
                cred,
            )?;
            (
                Some(enc),
                EstadoCofre::Ativo,
                aprovado.cofres_visiveis,
                Some(aprovado.testado_em),
            )
        } else {
            if entrada.credencial.is_some() {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_COFRE_INVALIDO,
                    "Cofre local_hkdf não aceita credencial de provedor externo.",
                )
                .com_regra("C5-39.3"));
            }
            if !cofre_hkdf.pronto() {
                return Err(ErroC5Cofres::indisponivel(
                    ERRO_CRIPTOGRAFIA_INDISPONIVEL,
                    "Cofre HKDF-R13 local indisponível.",
                )
                .com_regra("C5-39.1"));
            }
            (None, EstadoCofre::Ativo, Vec::new(), Some(agora_s))
        };

    let lista_acesso = if entrada.escopo == EscopoCofreCadastro::Pessoal {
        Vec::new()
    } else {
        let mut limpa = Vec::with_capacity(entrada.lista_acesso.len());
        for pessoa in entrada.lista_acesso {
            if !identificador_pessoa_valido(pessoa) {
                return Err(ErroC5Cofres::entrada_invalida(
                    ERRO_COFRE_INVALIDO,
                    "Pessoa inválida na lista_acesso do cofre.",
                )
                .com_regra("C5-40.1"));
            }
            limpa.push(pessoa.clone());
        }
        limpa.sort();
        limpa.dedup();
        limpa
    };

    Ok(CofreRegistro {
        id: entrada.cofre_id.to_owned(),
        nome: entrada.nome.to_owned(),
        provedor: entrada.provedor,
        escopo: entrada.escopo,
        dono_pessoa: entrada.dono_pessoa.map(str::to_owned),
        prioridade: entrada.prioridade,
        credencial_enc,
        estado,
        cofres_visiveis,
        ultimo_teste_em,
        erro_resumo_sanitizado: None,
        lista_acesso,
    })
}
