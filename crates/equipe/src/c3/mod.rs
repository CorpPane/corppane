#![forbid(unsafe_code)]
//! Domínio puro do Caderno 3 (`C3-04`, `C3-05`, `C3-12`, `C3-17..C3-21`, `C3-24..C3-26`,
//! `C3-28..C3-32`):
//! - [`middleware_e_ip`]: resolução canônica `ip_do_cliente()`, normalização IPv4/IPv6, limitador
//!   de força bruta em camadas (`CM-7`/`ADR-004`), cadeia fechada de autorização de 9 passos
//!   (`C3-05`), guarda `so_apps` default-deny (`C3-18.1/.2` + `C4-12.4`) e separação estrita
//!   `admin_nivel3` vs `titular_reauth` (`C3-12`);
//! - [`pessoas_e_areas`]: papéis `S-4`, último administrador e bloqueio de auto-alteração
//!   (`C3-17`), convites e edição de e-mail (`C3-19`), máquina pura de rebaixamento
//!   `completo -> so_apps` com compensação (`C3-18.3`), isolamento de nó `A7` (`C3-20`), os 4
//!   namespaces de `derrubar` (`C3-21`) e múltiplas áreas + `ARQ-34` (`C3-24..C3-26`);
//! - [`ajudante`]: envelope estrito `deny_unknown_fields` (`<= 64 KiB`), exatamente `15`
//!   operações fechadas (`24` verbos canônicos), matriz completa `6 × 15` de dupla validação
//!   (`C3-31.1`), validadores rigorosos, hierarquia OOM e diretivas systemd confinadas com
//!   `IPAccounting=yes` (`C3-28..C3-32`).

pub mod ajudante;
pub mod ajudante_fio;
pub mod autenticacao_2fa;
pub mod backup_r2;
pub mod middleware_e_ip;
pub mod pessoas_e_areas;
pub mod repositorio;

use std::error::Error;
use std::fmt;

use nucleo_fundacao::recusa::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Erro tipado do domínio Caderno 3 alinhado ao envelope único `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroC3 {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detalhes: Option<Box<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u64>,
}

impl ErroC3 {
    pub fn novo(
        status: u16,
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        pode_repetir: bool,
    ) -> Self {
        Self {
            status,
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            pode_repetir,
            regra: None,
            detalhes: None,
            retry_after_s: None,
        }
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn com_detalhes(mut self, detalhes: serde_json::Value) -> Self {
        self.detalhes = Some(Box::new(detalhes));
        self
    }

    pub fn com_retry_after(mut self, retry_after_s: u64) -> Self {
        self.retry_after_s = Some(retry_after_s);
        self
    }

    pub fn invalido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(400, codigo, mensagem, false)
    }

    pub fn nao_autenticado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(401, codigo, mensagem, false)
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(403, codigo, mensagem, false)
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(404, codigo, mensagem, false)
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(409, codigo, mensagem, false)
    }

    pub fn grande_demais(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(413, codigo, mensagem, false)
    }

    pub fn improprio(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(422, codigo, mensagem, false)
    }

    pub fn muitas_requisicoes(
        codigo: impl Into<String>,
        mensagem: impl Into<String>,
        retry_after_s: u64,
    ) -> Self {
        Self::novo(429, codigo, mensagem, true).com_retry_after(retry_after_s)
    }

    pub fn indisponivel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::novo(503, codigo, mensagem, true)
    }

    /// Serializa o erro no envelope HTTP/JSON único `S-44`.
    pub fn como_envelope_s44(&self) -> serde_json::Value {
        let mut erro = serde_json::Map::new();
        erro.insert("codigo".to_owned(), json!(self.codigo));
        erro.insert("mensagem".to_owned(), json!(self.mensagem));
        erro.insert("pode_repetir".to_owned(), json!(self.pode_repetir));
        if let Some(ref regra) = self.regra {
            erro.insert("regra".to_owned(), json!(regra));
        }
        if let Some(ref detalhes) = self.detalhes {
            erro.insert("detalhes".to_owned(), (**detalhes).clone());
        }
        json!({
            "ok": false,
            "erro": erro,
        })
    }

    /// Converte para o tipo `Recusa` da fundação mantendo status e mensagem.
    pub fn como_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("[{}] {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroC3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.codigo, self.status, self.mensagem)
    }
}

impl Error for ErroC3 {}

/// Erro do protocolo do `ajudante` (`nucleo_ajudante_fio`): mesmos campos, cópia direta.
impl From<nucleo_ajudante_fio::ErroProtocolo> for ErroC3 {
    fn from(e: nucleo_ajudante_fio::ErroProtocolo) -> Self {
        Self {
            status: e.status,
            codigo: e.codigo,
            mensagem: e.mensagem,
            pode_repetir: e.pode_repetir,
            regra: e.regra,
            detalhes: e.detalhes,
            retry_after_s: e.retry_after_s,
        }
    }
}

impl From<ErroC3> for Recusa {
    fn from(erro: ErroC3) -> Self {
        erro.como_recusa()
    }
}

/// Papel da conta no modelo `S-4` (`C3-17.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelContaS4 {
    Administrador,
    Usuario,
}

/// Escopo de acesso da conta (`W-98` / `C3-17.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcesso {
    Completo,
    SoApps,
}

/// Estado do ciclo de vida da conta em `auth_contas`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoConta {
    ConvitePendente,
    Ativa,
    Suspensa,
}

/// Tipo de ator autenticado (`S-8` / `S-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtor {
    Pessoa,
    Servico,
}

/// Escopo de aparelho pareado (`CM-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAparelho {
    Leitura,
    Operacao,
    Admin,
}

/// Tipo criptograficamente isolado de desafio de confirmação (`C3-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoDesafioConfirmacao {
    AdminNivel3,
    TitularReauth,
}

/// Nomes reservados, grupos privilegiados e os validadores de nome/caminho moram em
/// `nucleo_ajudante_fio::validadores` desde a C0b (o binário root usa os mesmos); aqui ficam as
/// constantes reexportadas e as funções devolvendo [`ErroC3`], como antes.
pub use nucleo_ajudante_fio::validadores::{
    GRUPOS_SO_PRIVILEGIADOS, USUARIOS_SO_RESERVADOS, eh_hex_64,
};

/// Valida nome de usuário Linux gerenciado (`^[a-z][a-z0-9_-]{1,30}$`) e recusa reservados.
pub fn validar_usuario_so(usuario: &str) -> Result<(), ErroC3> {
    nucleo_ajudante_fio::validadores::validar_usuario_so(usuario).map_err(ErroC3::from)
}

/// Valida identificador de área (`^[a-z0-9][a-z0-9-]{0,30}$`, `1..=31` chars, `C3-23.1`).
pub fn validar_area_id(area_id: &str) -> Result<(), ErroC3> {
    nucleo_ajudante_fio::validadores::validar_area_id(area_id).map_err(ErroC3::from)
}

/// Valida `raiz_rel` de uma área: segmento relativo único, sem `/`, `..`, `\` nem controles (`C3-29.3.3`).
pub fn validar_raiz_rel(raiz_rel: &str) -> Result<(), ErroC3> {
    nucleo_ajudante_fio::validadores::validar_raiz_rel(raiz_rel).map_err(ErroC3::from)
}

/// Valida caminho relativo multi-segmento seguro (sem `/` inicial, sem `..`, sem `\`, sem controles).
pub fn validar_caminho_relativo_seguro(caminho: &str, codigo_erro: &str) -> Result<(), ErroC3> {
    nucleo_ajudante_fio::validadores::validar_caminho_relativo_seguro(caminho, codigo_erro)
        .map_err(ErroC3::from)
}
