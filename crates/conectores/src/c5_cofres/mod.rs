#![forbid(unsafe_code)]

//! Domínio puro do Caderno 5 §7 (`N4a`/`N4b` · v1.2 — `C5-39..C5-43`):
//! - [`cofres`]: cofres locais HKDF-R13 e externos (`proton_pass`, `onepassword`), parser estrito de
//!   referências (`cofre://`, `pass://`, `op://`), validação de chave mestra de alta entropia,
//!   empacotamento cifrado `v2`, matriz fechada de autorização `C5-40`, projeção pública segura,
//!   proteção `ON DELETE RESTRICT` (`C5-40.4`/`EP10-11`) e validação de teste de conexão sob `R12`;
//! - [`pedidos_e_chaves`]: validação de `pedir_chave` (`C5-41.1`) e `guardar_pedido_chave`
//!   (`C5-41.2`), cálculo exato de `sufixo_mascarado`, notificação ao agente sem segredo, motor
//!   determinístico de resolução `orq-chave` (`C5-42.2`) com recursão limitada a profundidade `2` e
//!   detecção de ciclo, códigos de saída CLI (`0`/`2`/`3`/`4`), auditoria sem valor e redator
//!   automático de segredos em saídas (`C5-42.4`);
//! - [`descoberta`]: classificador e parser seguro de `.env*` e referências `op://`/`pass://`/`orq-chave`
//!   sem jamais ler, armazenar ou devolver valores (`C5-43.2`, `INT-05`, `INT-14`), e agregador de
//!   estado de integrações (`INT-02`, cache `120 s`, rate-limit `6/min` em `?forcar=1`).
//!
//! Todos os contratos serializáveis utilizam `snake_case` estrito, zero `unsafe`, zero
//! `unwrap`/`expect`/`panic!` em produção e limpeza de memória (`Zeroizing`) com `Debug` `[REDACTED]`.

use std::error::Error;
use std::fmt;

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub mod cofres;
pub mod descoberta;
pub mod pedidos_e_chaves;

// ── Códigos canônicos de erro do Caderno 5 §7 (envelope S-44) ───────────────────────────────

pub const ERRO_ACESSO_NEGADO: &str = "cofre.acesso_negado";
pub const ERRO_SO_APPS_PROIBIDO: &str = "cofre.so_apps_proibido";
pub const ERRO_ATOR_SOMENTE_PESSOA: &str = "cofre.ator_somente_pessoa";
pub const ERRO_APARELHO_SOMENTE_LEITURA: &str = "cofre.aparelho_somente_leitura";
pub const ERRO_REAUTENTICACAO_TITULAR_EXIGIDA: &str = "cofre.reautenticacao_titular_exigida";
pub const ERRO_NIVEL3_ADMIN_EXIGIDO: &str = "cofre.nivel3_admin_exigido";
pub const ERRO_TELA_SEGURA_EXIGIDA: &str = "cofre.tela_segura_exigida";
pub const ERRO_LIMITE_RESTRITOS: &str = "cofre.limite_restritos";
pub const ERRO_COFRE_TEM_CHAVES: &str = "cofre.tem_chaves";
pub const ERRO_COFRE_INVALIDO: &str = "cofre.invalido";
pub const ERRO_REFERENCIA_INVALIDA: &str = "cofre.referencia_invalida";
pub const ERRO_CHAVE_MESTRA_INVALIDA: &str = "cofre.chave_mestra_invalida";
pub const ERRO_CREDENCIAL_INVALIDA: &str = "cofre.credencial_invalida";
pub const ERRO_TESTE_CONEXAO_OBRIGATORIO: &str = "cofre.teste_conexao_obrigatorio";
pub const ERRO_TESTE_CONEXAO_FALHOU: &str = "cofre.teste_conexao_falhou";
pub const ERRO_ENDPOINT_SSRF_BLOQUEADO: &str = "cofre.endpoint_ssrf_bloqueado";
pub const ERRO_TIMEOUT_INVALIDO: &str = "cofre.timeout_invalido";
pub const ERRO_CRIPTOGRAFIA_INDISPONIVEL: &str = "cofre.criptografia_indisponivel";

pub const ERRO_CHAVE_COFRE_INCOMPATIVEL: &str = "chave.cofre_incompativel";
pub const ERRO_CHAVE_REFERENCIADA_CONTA_AGENTE: &str = "chave.referenciada_por_conta_agente";
pub const ERRO_CHAVE_NOME_INVALIDO: &str = "chave.nome_invalido";
pub const ERRO_CHAVE_VALOR_INVALIDO: &str = "chave.valor_invalido";
pub const ERRO_CHAVE_NAO_ENCONTRADA: &str = "chave.nao_encontrada";
pub const ERRO_CHAVE_CICLO_REFERENCIA: &str = "chave.ciclo_referencia";
pub const ERRO_CHAVE_PROFUNDIDADE_EXCEDIDA: &str = "chave.profundidade_excedida";
pub const ERRO_PEDIDO_INVALIDO: &str = "chave.pedido_invalido";
pub const ERRO_PEDIDO_EXPIRADO: &str = "chave.pedido_expirado";
pub const ERRO_PEDIDO_JA_RESOLVIDO: &str = "chave.pedido_ja_resolvido";
pub const ERRO_PEDIDO_TITULAR_DIVERGENTE: &str = "chave.pedido_titular_divergente";

pub const ERRO_DESCOBERTA_ENTRADA_INVALIDA: &str = "integracao.descoberta_entrada_invalida";
pub const ERRO_INTEGRACAO_RATE_LIMIT: &str = "integracao.rate_limit_excedido";

/// TTL máximo de desafio de reautenticação do titular ou Nível 3 administrativo (`120 s`, `C5-04.1.5`/`CM-27`).
pub const TTL_DESAFIO_AUTORIZACAO_MAX_S: i64 = 120;

/// Erro tipado de domínio de Cofres & Chaves alinhado ao envelope único `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ErroC5Cofres {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Em caixa: mantém o `Err` pequeno (`clippy::result_large_err`); o JSON sai igual.
    pub detalhes: Option<Box<Value>>,
}

impl ErroC5Cofres {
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
            detalhes: None,
        }
    }

    pub fn entrada_invalida(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(400, codigo, mensagem, false, None)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(403, codigo, mensagem, false, None)
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(404, codigo, mensagem, false, None)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(409, codigo, mensagem, false, None)
    }

    pub fn expirado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(410, codigo, mensagem, false, None)
    }

    pub fn nao_processavel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(422, codigo, mensagem, false, None)
    }

    pub fn muitas_requisicoes(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(429, codigo, mensagem, true, None)
    }

    pub fn erro_provedor(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(502, codigo, mensagem, true, None)
    }

    pub fn indisponivel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(503, codigo, mensagem, true, None)
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn com_detalhes(mut self, detalhes: Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }

    pub fn para_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("{}: {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroC5Cofres {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.codigo, self.mensagem)
    }
}

impl Error for ErroC5Cofres {}

impl From<ErroC5Cofres> for Recusa {
    fn from(erro: ErroC5Cofres) -> Self {
        erro.para_recusa()
    }
}

// ── Primitivas fechadas de identidade e autorização (`C5-04`, `CM-13`, `CM-27`, `CM-43.2`) ──

/// Tipo de ator autenticando uma chamada (`S-8`, `S-24`, `C5-04.1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtor {
    Pessoa,
    Servico,
    Agente,
}

/// Papel da conta (`S-4`, `C5-04.1.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelConta {
    Administrador,
    Usuario,
}

/// Escopo de acesso da conta (`W-98`, `C5-04.1.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcessoConta {
    Completo,
    SoApps,
}

/// Escopo de aparelho imposto no servidor (`CM-13`, `C5-04.1.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

/// Identidade e contexto de autorização do ator em rotas de cofres, chaves e integrações.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AtorCofre {
    pub pessoa: String,
    pub tipo_ator: TipoAtor,
    pub papel: PapelConta,
    pub escopo_acesso: EscopoAcessoConta,
    pub escopo_aparelho: EscopoAparelho,
}

impl AtorCofre {
    pub fn eh_administrador(&self) -> bool {
        self.papel == PapelConta::Administrador
    }
}

/// Prova de reautenticação do próprio titular para cofre/chave `pessoal` e `pedir_chave` sem `app`
/// (`C5-04.1.5`, tela segura `CM-43.2`, TTL `<= 120 s`, permitida em aparelho `>= operacao`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProvaReautenticacaoTitular {
    pub desafio_id: String,
    pub pessoa: String,
    pub hash_acao: String,
    pub tela_segura_cm43: bool,
    pub emitido_em: i64,
    pub expira_em: i64,
    pub consumido: bool,
    pub via_notificacao_ou_offline: bool,
}

/// Prova administrativa de Nível 3 (`CM-27`, `C5-04.1.5`: `administrador` + aparelho `admin` +
/// desafio assinado de uso único `<= 120 s` com hash canônico da ação, nunca via notificação/ditado).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ProvaNivel3Admin {
    pub desafio_id: String,
    pub pessoa: String,
    pub hash_acao: String,
    pub tela_segura_cm43: bool,
    pub emitido_em: i64,
    pub expira_em: i64,
    pub consumido: bool,
    pub via_notificacao_ou_offline: bool,
    pub via_ditado: bool,
}

/// Calcula hash canônico SHA-256 hex para amarrar desafios de reautenticação e Nível 3 (`CM-27`).
pub fn calcular_hash_acao_canonico(operacao: &str, partes: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(operacao.as_bytes());
    for parte in partes {
        hasher.update(b"\x00");
        hasher.update(parte.as_bytes());
    }
    bytes_para_hex(&hasher.finalize())
}

/// Verifica a porta de entrada fechada `C5-04.1` (recusa `so_apps` e `tipo_ator != pessoa` com `403`).
pub fn exigir_ator_pessoa_completo(ator: &AtorCofre, regra: &str) -> Result<(), ErroC5Cofres> {
    if ator.escopo_acesso == EscopoAcessoConta::SoApps {
        return Err(ErroC5Cofres::proibido(
            ERRO_SO_APPS_PROIBIDO,
            "Contas com escopo so_apps não têm acesso a cofres, chaves ou integrações.",
        )
        .com_regra(regra));
    }
    if ator.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC5Cofres::proibido(
            ERRO_ATOR_SOMENTE_PESSOA,
            "Esta operação exige tipo_ator == pessoa.",
        )
        .com_regra(regra));
    }
    if !identificador_pessoa_valido(&ator.pessoa) {
        return Err(ErroC5Cofres::proibido(
            ERRO_ACESSO_NEGADO,
            "Identificador de pessoa inválido no contexto de autenticação.",
        )
        .com_regra(regra));
    }
    Ok(())
}

/// Valida prova de reautenticação do próprio titular (`C5-04.1.5`).
pub fn validar_reautenticacao_titular(
    ator: &AtorCofre,
    prova: Option<&ProvaReautenticacaoTitular>,
    hash_acao_esperado: &str,
    agora_s: i64,
    regra: &str,
) -> Result<(), ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, regra)?;
    if ator.escopo_aparelho < EscopoAparelho::Operacao {
        return Err(ErroC5Cofres::proibido(
            ERRO_APARELHO_SOMENTE_LEITURA,
            "Aparelho com escopo leitura não pode executar mutações em cofre ou chaves.",
        )
        .com_regra(regra));
    }
    let Some(p) = prova else {
        return Err(ErroC5Cofres::proibido(
            ERRO_REAUTENTICACAO_TITULAR_EXIGIDA,
            "Reautenticação do titular obrigatória para esta operação.",
        )
        .com_regra(regra));
    };
    if !p.tela_segura_cm43 {
        return Err(ErroC5Cofres::proibido(
            ERRO_TELA_SEGURA_EXIGIDA,
            "Proteção de tela segura (CM-43.2) obrigatória para esta operação.",
        )
        .com_regra(regra));
    }
    if p.desafio_id.trim().is_empty()
        || p.desafio_id != p.desafio_id.trim()
        || contem_controle_ou_m73(&p.desafio_id)
        || p.consumido
        || p.via_notificacao_ou_offline
        || !pessoa_igual(&p.pessoa, &ator.pessoa)
        || p.hash_acao != hash_acao_esperado
        || p.expira_em <= p.emitido_em
        || p.expira_em.saturating_sub(p.emitido_em) > TTL_DESAFIO_AUTORIZACAO_MAX_S
        || agora_s < p.emitido_em
        || agora_s > p.expira_em
    {
        return Err(ErroC5Cofres::proibido(
            ERRO_REAUTENTICACAO_TITULAR_EXIGIDA,
            "Reautenticação do titular ausente, expirada, já consumida ou divergente.",
        )
        .com_regra(regra));
    }
    Ok(())
}

/// Valida Nível 3 administrativo completo (`administrador` + `tipo_ator == pessoa` + aparelho `admin`
/// + desafio assinado `CM-27` `<= 120 s`, nunca via notificação/offline/ditado).
pub fn validar_nivel3_administrativo(
    ator: &AtorCofre,
    prova: Option<&ProvaNivel3Admin>,
    hash_acao_esperado: &str,
    agora_s: i64,
    regra: &str,
) -> Result<(), ErroC5Cofres> {
    exigir_ator_pessoa_completo(ator, regra)?;
    if ator.escopo_aparelho == EscopoAparelho::Leitura {
        return Err(ErroC5Cofres::proibido(
            ERRO_APARELHO_SOMENTE_LEITURA,
            "Aparelho com escopo leitura não pode executar mutações administrativas.",
        )
        .com_regra(regra));
    }
    if !ator.eh_administrador() || ator.escopo_aparelho != EscopoAparelho::Admin {
        return Err(ErroC5Cofres::proibido(
            ERRO_NIVEL3_ADMIN_EXIGIDO,
            "Esta operação exige papel administrador e aparelho com escopo admin.",
        )
        .com_regra(regra));
    }
    let Some(p) = prova else {
        return Err(ErroC5Cofres::proibido(
            ERRO_NIVEL3_ADMIN_EXIGIDO,
            "Confirmação de Nível 3 (CM-27) obrigatória para esta operação.",
        )
        .com_regra(regra));
    };
    if !p.tela_segura_cm43 {
        return Err(ErroC5Cofres::proibido(
            ERRO_TELA_SEGURA_EXIGIDA,
            "Proteção de tela segura (CM-43.2) obrigatória para esta operação.",
        )
        .com_regra(regra));
    }
    if p.desafio_id.trim().is_empty()
        || p.desafio_id != p.desafio_id.trim()
        || contem_controle_ou_m73(&p.desafio_id)
        || p.consumido
        || p.via_notificacao_ou_offline
        || p.via_ditado
        || !pessoa_igual(&p.pessoa, &ator.pessoa)
        || p.hash_acao != hash_acao_esperado
        || p.expira_em <= p.emitido_em
        || p.expira_em.saturating_sub(p.emitido_em) > TTL_DESAFIO_AUTORIZACAO_MAX_S
        || agora_s < p.emitido_em
        || agora_s > p.expira_em
    {
        return Err(ErroC5Cofres::proibido(
            ERRO_NIVEL3_ADMIN_EXIGIDO,
            "Desafio Nível 3 (CM-27) inválido, expirado, consumido ou divergente.",
        )
        .com_regra(regra));
    }
    Ok(())
}

// ── Utilitários puros compartilhados (`M-73`, identificadores, base64, percent-encoding) ────

/// M-73 + controles C0/DEL/C1: detecta caracteres de controle, direção bidi, largura zero e tags Unicode.
pub fn contem_controle_ou_m73(s: &str) -> bool {
    s.chars().any(eh_char_controle_ou_m73)
}

/// Retorna `true` se o escalar Unicode for controle C0/DEL/C1, bidi, largura zero ou tag Unicode (`M-73`).
pub fn eh_char_controle_ou_m73(c: char) -> bool {
    let u = c as u32;
    u <= 0x1F
        || u == 0x7F
        || (0x80..=0x9F).contains(&u)
        || u == 0x061C
        || (0x200B..=0x200F).contains(&u)
        || (0x202A..=0x202E).contains(&u)
        || u == 0x2060
        || (0x2066..=0x2069).contains(&u)
        || u == 0xFEFF
        || (0xE0000..=0xE007F).contains(&u)
}

/// Comparação canônica de identificador de pessoa (case-insensitive ASCII após validação de bordas).
pub(crate) fn pessoa_igual(a: &str, b: &str) -> bool {
    !a.is_empty() && a == a.trim() && b == b.trim() && a.eq_ignore_ascii_case(b)
}

/// Valida identificador de pessoa (não vazio, sem espaços nas bordas, sem controles/`M-73`, `<= 80` chars).
pub(crate) fn identificador_pessoa_valido(p: &str) -> bool {
    !p.is_empty()
        && p == p.trim()
        && p.chars().count() <= 80
        && !contem_controle_ou_m73(p)
        && !p.chars().any(char::is_whitespace)
}

/// Valida slug de aplicativo (`^[a-z0-9][a-z0-9-]{0,62}$`).
pub fn validar_slug_app(slug: &str) -> bool {
    let b = slug.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    let primeiro_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    primeiro_ok
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Converte bytes em hexadecimal minúsculo.
pub(crate) fn bytes_para_hex(bytes: &[u8]) -> String {
    const TAB: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(TAB[(b >> 4) as usize]));
        out.push(char::from(TAB[(b & 0x0f) as usize]));
    }
    out
}

/// Codifica bytes em Base64 (padrão ou URL-safe, com ou sem `=`), em Rust puro sem crate extra.
pub(crate) fn codificar_base64(dados: &[u8], url_safe: bool, com_padding: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let tab = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(dados.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < dados.len() {
        let b0 = dados[i];
        let b1 = if i + 1 < dados.len() { dados[i + 1] } else { 0 };
        let b2 = if i + 2 < dados.len() { dados[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(char::from(tab[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(tab[((n >> 12) & 0x3f) as usize]));
        if i + 1 < dados.len() {
            out.push(char::from(tab[((n >> 6) & 0x3f) as usize]));
        } else if com_padding {
            out.push('=');
        }
        if i + 2 < dados.len() {
            out.push(char::from(tab[(n & 0x3f) as usize]));
        } else if com_padding {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Gera as fatias Base64 invariantes nos 3 deslocamentos de alinhamento (`offset 0, 1, 2`),
/// em alfabeto padrão e URL-safe, cobrindo tanto `base64(seg)` quanto `Basic base64("<user>:<seg>")`
/// em qualquer comprimento de prefixo (`len % 3 ∈ {0, 1, 2}`), todas protegidas em `Zeroizing<String>`.
pub(crate) fn base64_variantes_3_offsets(dados: &[u8], min_chars: usize) -> Vec<Zeroizing<String>> {
    let mut saida: Vec<Zeroizing<String>> = Vec::new();
    let mut inserir = |s: String| {
        if s.len() >= min_chars && !saida.iter().any(|x| x.as_str() == s) {
            saida.push(Zeroizing::new(s));
        }
    };

    for url_safe in [false, true] {
        // Offset 0: segredo começando em fronteira múltipla de 3 bytes (ex.: `admin:<seg>` ou cru)
        let b0_pad = Zeroizing::new(codificar_base64(dados, url_safe, true));
        let b0_nopad = Zeroizing::new(codificar_base64(dados, url_safe, false));
        let full_trip0 = (dados.len() / 3) * 4;
        inserir(b0_pad.as_str().to_owned());
        inserir(b0_nopad.as_str().to_owned());
        if full_trip0 >= min_chars && full_trip0 <= b0_nopad.len() {
            inserir(b0_nopad[..full_trip0].to_owned());
        }

        // Offset 1: 1 byte de prefixo antes do segredo (ex.: `abc:<seg>`, len 4 % 3 == 1).
        // Os 2 primeiros chars dependem do prefixo; a partir do índice 2 são 100% invariantes.
        let mut buf1 = Zeroizing::new(Vec::with_capacity(dados.len() + 1));
        buf1.push(0u8);
        buf1.extend_from_slice(dados);
        let b1_pad = Zeroizing::new(codificar_base64(&buf1, url_safe, true));
        let b1 = Zeroizing::new(codificar_base64(&buf1, url_safe, false));
        if b1_pad.len() > 2 {
            inserir(b1_pad[2..].to_owned());
        }
        if b1.len() > 2 {
            let inv1 = &b1[2..];
            inserir(inv1.to_owned());
            let trip1_end = ((1 + dados.len()) / 3) * 4;
            if trip1_end > 2 && trip1_end <= b1.len() {
                inserir(b1[2..trip1_end].to_owned());
            }
        }

        // Offset 2: 2 bytes de prefixo antes do segredo (ex.: `user:<seg>`, len 5 % 3 == 2).
        // Os 3 primeiros chars dependem do prefixo; a partir do índice 3 são 100% invariantes.
        let mut buf2 = Zeroizing::new(Vec::with_capacity(dados.len() + 2));
        buf2.extend_from_slice(&[0u8, 0u8]);
        buf2.extend_from_slice(dados);
        let b2_pad = Zeroizing::new(codificar_base64(&buf2, url_safe, true));
        let b2 = Zeroizing::new(codificar_base64(&buf2, url_safe, false));
        if b2_pad.len() > 3 {
            inserir(b2_pad[3..].to_owned());
        }
        if b2.len() > 3 {
            let inv2 = &b2[3..];
            inserir(inv2.to_owned());
            let trip2_end = dados.len().div_ceil(3) * 4;
            if trip2_end > 3 && trip2_end <= b2.len() {
                inserir(b2[3..trip2_end].to_owned());
            }
        }
    }

    saida
}

/// Codificação percent-encoding RFC 3986 (maiúsculas ou minúsculas, e espaço como `%20` ou `+`).
pub(crate) fn codificar_url_percent(texto: &str, hex_maiusculo: bool, espaco_mais: bool) -> String {
    const UP: &[u8; 16] = b"0123456789ABCDEF";
    const LO: &[u8; 16] = b"0123456789abcdef";
    let tab = if hex_maiusculo { UP } else { LO };
    let mut out = String::with_capacity(texto.len() * 3);
    for &b in texto.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if b == b' ' && espaco_mais {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(tab[(b >> 4) as usize]));
            out.push(char::from(tab[(b & 0x0f) as usize]));
        }
    }
    out
}
