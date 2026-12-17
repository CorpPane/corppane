//! Erros estruturados de domínio do provedor Colab mapeados para o contrato único S-44 (`Recusa`).

use std::fmt;

use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Códigos fechados de erro do domínio Colab (formato S-44 `colab.<motivo>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CodigoErroColab {
    EntradaInvalida,
    PerfilInvalido,
    ContaExplicitaObrigatoria,
    ContaNaoEncontrada,
    ContaDuplicada,
    ContaPausada,
    ContaEstritamentePessoal,
    AceleradorInvalido,
    TetoInvalido,
    LoginVencido,
    LoginExpirado,
    LoginTentativasEsgotadas,
    CodigoOAuthInvalido,
    OAuthRedirectBloqueado,
    OAuthHostProibido,
    OAuthFalhaRede,
    SegredoBloqueado,
    ConversaContaminada,
    ArquivoNaoEncontrado,
    ForaDaArea,
    LimiteSessoes,
    SemCota,
    AceleradorIndisponivel,
    TimeoutTotal,
    TimeoutOcioso,
    Cancelada,
    CliIndisponivel,
    ExecucaoFalhou,
    IntegridadeUploadFalhou,
    ConflitoEtag,
    Interno,
}

impl CodigoErroColab {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntradaInvalida => "colab.entrada_invalida",
            Self::PerfilInvalido => "colab.perfil_invalido",
            Self::ContaExplicitaObrigatoria => "colab.conta_explicita_obrigatoria",
            Self::ContaNaoEncontrada => "colab.conta_nao_encontrada",
            Self::ContaDuplicada => "colab.conta_duplicada",
            Self::ContaPausada => "colab.conta_pausada",
            Self::ContaEstritamentePessoal => "colab.conta_estritamente_pessoal",
            Self::AceleradorInvalido => "colab.acelerador_invalido",
            Self::TetoInvalido => "colab.teto_invalido",
            Self::LoginVencido => "colab.login_vencido",
            Self::LoginExpirado => "colab.login_expirado",
            Self::LoginTentativasEsgotadas => "colab.login_tentativas_esgotadas",
            Self::CodigoOAuthInvalido => "colab.codigo_oauth_invalido",
            Self::OAuthRedirectBloqueado => "colab.oauth_redirect_bloqueado",
            Self::OAuthHostProibido => "colab.oauth_host_proibido",
            Self::OAuthFalhaRede => "colab.oauth_falha_rede",
            Self::SegredoBloqueado => "colab.segredo_bloqueado",
            Self::ConversaContaminada => "colab.conversa_contaminada",
            Self::ArquivoNaoEncontrado => "colab.arquivo_nao_encontrado",
            Self::ForaDaArea => "colab.fora_da_area",
            Self::LimiteSessoes => "colab.limite_sessoes",
            Self::SemCota => "colab.sem_cota",
            Self::AceleradorIndisponivel => "colab.acelerador_indisponivel",
            Self::TimeoutTotal => "colab.timeout_total",
            Self::TimeoutOcioso => "colab.timeout_ocioso",
            Self::Cancelada => "colab.cancelada",
            Self::CliIndisponivel => "colab.cli_indisponivel",
            Self::ExecucaoFalhou => "colab.execucao_falhou",
            Self::IntegridadeUploadFalhou => "colab.integridade_upload_falhou",
            Self::ConflitoEtag => "colab.conflito_etag",
            Self::Interno => "colab.interno",
        }
    }

    pub const fn status_http(self) -> u16 {
        match self {
            Self::EntradaInvalida
            | Self::PerfilInvalido
            | Self::ContaExplicitaObrigatoria
            | Self::AceleradorInvalido
            | Self::TetoInvalido
            | Self::CodigoOAuthInvalido
            | Self::OAuthHostProibido => 400,
            Self::LoginVencido => 401,
            Self::ContaEstritamentePessoal
            | Self::SegredoBloqueado
            | Self::ConversaContaminada
            | Self::ForaDaArea => 403,
            Self::ContaNaoEncontrada | Self::ArquivoNaoEncontrado => 404,
            Self::ContaDuplicada | Self::ContaPausada | Self::ConflitoEtag => 409,
            Self::LoginExpirado => 410,
            Self::LoginTentativasEsgotadas | Self::LimiteSessoes | Self::SemCota => 429,
            Self::OAuthRedirectBloqueado
            | Self::OAuthFalhaRede
            | Self::ExecucaoFalhou
            | Self::IntegridadeUploadFalhou => 502,
            Self::AceleradorIndisponivel | Self::CliIndisponivel => 503,
            Self::TimeoutTotal | Self::TimeoutOcioso => 504,
            Self::Cancelada => 499,
            Self::Interno => 500,
        }
    }

    pub const fn pode_repetir(self) -> bool {
        matches!(
            self,
            Self::OAuthFalhaRede
                | Self::AceleradorIndisponivel
                | Self::TimeoutTotal
                | Self::TimeoutOcioso
                | Self::LimiteSessoes
        )
    }
}

/// Erro canônico do crate `nucleo-colab` com código fechado, status HTTP S-44 e detalhes seguros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroColab {
    pub codigo: CodigoErroColab,
    pub mensagem: String,
    pub detalhes: Option<Value>,
}

impl ErroColab {
    pub fn novo(codigo: CodigoErroColab, mensagem: impl Into<String>) -> Self {
        Self {
            codigo,
            mensagem: mensagem.into(),
            detalhes: None,
        }
    }

    pub fn com_detalhes(mut self, detalhes: Value) -> Self {
        self.detalhes = Some(detalhes);
        self
    }

    pub const fn status_http(&self) -> u16 {
        self.codigo.status_http()
    }

    /// Converte para o formato S-44 (`Recusa`) usado pelas rotas `/api/v1` e ferramentas MCP.
    pub fn em_recusa(&self) -> Recusa {
        Recusa::nova(
            self.codigo.status_http(),
            format!("{}: {}", self.codigo.as_str(), self.mensagem),
        )
    }

    /// Serialização JSON no envelope S-44 (sempre sem segredos).
    pub fn em_json_s44(&self) -> Value {
        let mut obj = json!({
            "ok": false,
            "erro": {
                "codigo": self.codigo.as_str(),
                "mensagem": self.mensagem,
                "pode_repetir": self.codigo.pode_repetir(),
            }
        });
        if let Some(det) = &self.detalhes
            && let Some(mapa) = obj.get_mut("erro").and_then(Value::as_object_mut)
        {
            mapa.insert("detalhes".to_owned(), det.clone());
        }
        obj
    }
}

impl fmt::Display for ErroColab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.codigo.as_str(), self.mensagem)
    }
}

impl std::error::Error for ErroColab {}

impl From<ErroColab> for Recusa {
    fn from(erro: ErroColab) -> Self {
        erro.em_recusa()
    }
}
