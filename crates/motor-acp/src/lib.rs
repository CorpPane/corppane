//! Camada do protocolo dos agentes (ACP versão 1).
//!
//! Requisito M-60: tudo o que é do protocolo fica aqui. O resto do motor não
//! depende da crate `agent-client-protocol` e só enxerga os tipos deste
//! módulo, para que uma troca de versão do protocolo (ou da biblioteca) mexa
//! só nesta crate.
//!
//! Nesta primeira entrega a camada tem só o mínimo que o contrato precisa:
//! o pedido de inicialização, a leitura crua de uma linha do transporte stdio
//! (base do resumo do M-26) e a tradução dos conjuntos fechados do protocolo
//! (tipos de opção de permissão, tipos de ferramenta, motivos de parada).
//!
//! Fontes: ver `PROVENANCE.md`, módulo `motor-acp`.

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema as acp;
use serde::Deserialize;
use serde_json::value::RawValue;

/// Versão do ACP que o motor fala (M-60). O motor recusa agente que
/// responda outra versão no `initialize`.
pub const VERSAO_ACP: u16 = 1;

pub mod cliente;

/// Nome do método JSON-RPC do pedido de permissão (ACP v1, "Tool Calls").
pub const METODO_PEDIDO_PERMISSAO: &str = "session/request_permission";

/// Erros desta camada.
#[derive(Debug, PartialEq, Eq)]
pub enum ErroAcp {
    /// A linha não é JSON válido ou não é um objeto JSON-RPC.
    LinhaInvalida(String),
    /// A linha contém quebra de linha embutida (proibido pelo transporte stdio).
    QuebraDeLinhaEmbutida,
}

impl std::fmt::Display for ErroAcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErroAcp::LinhaInvalida(m) => write!(f, "linha ACP inválida: {m}"),
            ErroAcp::QuebraDeLinhaEmbutida => write!(f, "linha ACP com quebra de linha embutida"),
        }
    }
}

impl std::error::Error for ErroAcp {}

/// Monta o `initialize` que o motor manda a todo agente.
///
/// O motor não anuncia `fs` nem `terminal` nesta versão: o agente faz as
/// próprias operações de arquivo e de comando, e o motor acompanha pelos
/// `session/update` e pelos pedidos de permissão. Também não anuncia
/// `auth.terminal` (M-42: o motor não oferece tela de login).
pub fn pedido_inicializacao(nome_cliente: &str, versao_cliente: &str) -> serde_json::Value {
    let pedido = acp::InitializeRequest::new(ProtocolVersion::V1)
        .client_capabilities(acp::ClientCapabilities::new())
        .client_info(acp::Implementation::new(nome_cliente, versao_cliente));
    serde_json::to_value(pedido).expect("InitializeRequest sempre serializa")
}

/// Confere a versão que o agente respondeu no `initialize`.
pub fn versao_compativel(versao_respondida: u16) -> bool {
    versao_respondida == VERSAO_ACP
}

/// Uma linha lida da saída padrão do agente, sem interpretação do conteúdo.
#[derive(Debug)]
pub struct LinhaCrua<'a> {
    /// Método JSON-RPC, quando é pedido ou notificação.
    pub metodo: Option<String>,
    /// Identificador JSON-RPC, quando há (texto JSON cru).
    pub id: Option<&'a str>,
    /// Os bytes exatos do valor de `params`, como chegaram (M-26).
    pub params_crus: Option<&'a str>,
}

#[derive(Deserialize)]
struct EnvelopeCru<'a> {
    #[serde(default)]
    method: Option<String>,
    #[serde(default, borrow)]
    id: Option<&'a RawValue>,
    #[serde(default, borrow)]
    params: Option<&'a RawValue>,
}

/// Lê uma linha do transporte stdio do ACP guardando os bytes crus de
/// `params`. É a base do resumo do conteúdo de um pedido de permissão
/// (M-26): o resumo é calculado sobre `params_crus`, exatamente como veio.
///
/// A linha deve vir sem o `\n` final.
pub fn ler_linha(linha: &str) -> Result<LinhaCrua<'_>, ErroAcp> {
    if linha.contains('\n') {
        return Err(ErroAcp::QuebraDeLinhaEmbutida);
    }
    let env: EnvelopeCru<'_> =
        serde_json::from_str(linha).map_err(|e| ErroAcp::LinhaInvalida(e.to_string()))?;
    Ok(LinhaCrua {
        metodo: env.method,
        id: env.id.map(RawValue::get),
        params_crus: env.params.map(RawValue::get),
    })
}

/// Os quatro tipos de opção de permissão do protocolo (M-79). Conjunto fechado:
/// tipo desconhecido não é repassado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipoOpcao {
    PermitirUmaVez,
    PermitirSempre,
    NegarUmaVez,
    NegarSempre,
}

impl TipoOpcao {
    /// Traduz o `kind` de uma opção do protocolo. `None` para tipo
    /// desconhecido (M-79: não repassar).
    pub fn do_protocolo(kind: &str) -> Option<Self> {
        let v = serde_json::Value::String(kind.to_owned());
        match serde_json::from_value::<acp::PermissionOptionKind>(v).ok()? {
            acp::PermissionOptionKind::AllowOnce => Some(Self::PermitirUmaVez),
            acp::PermissionOptionKind::AllowAlways => Some(Self::PermitirSempre),
            acp::PermissionOptionKind::RejectOnce => Some(Self::NegarUmaVez),
            acp::PermissionOptionKind::RejectAlways => Some(Self::NegarSempre),
            // A enumeração da biblioteca é `non_exhaustive`: variante nova
            // conta como desconhecida até esta camada ser revista.
            _ => None,
        }
    }

    /// Nome no contrato com o servidor.
    pub fn no_contrato(self) -> &'static str {
        match self {
            Self::PermitirUmaVez => "permitir_uma_vez",
            Self::PermitirSempre => "permitir_sempre",
            Self::NegarUmaVez => "negar_uma_vez",
            Self::NegarSempre => "negar_sempre",
        }
    }
}

/// Motivo de fim de turno, traduzido do `stopReason` do ACP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotivoFim {
    Fim,
    Cancelado,
    LimiteDeTokens,
    LimiteDePassos,
    Recusa,
}

impl MotivoFim {
    /// Traduz o `stopReason` do protocolo. `None` para valor desconhecido.
    pub fn do_protocolo(stop_reason: &str) -> Option<Self> {
        let v = serde_json::Value::String(stop_reason.to_owned());
        match serde_json::from_value::<acp::StopReason>(v).ok()? {
            acp::StopReason::EndTurn => Some(Self::Fim),
            acp::StopReason::Cancelled => Some(Self::Cancelado),
            acp::StopReason::MaxTokens => Some(Self::LimiteDeTokens),
            acp::StopReason::MaxTurnRequests => Some(Self::LimiteDePassos),
            acp::StopReason::Refusal => Some(Self::Recusa),
            _ => None,
        }
    }

    /// Nome no contrato com o servidor.
    pub fn no_contrato(self) -> &'static str {
        match self {
            Self::Fim => "fim",
            Self::Cancelado => "cancelado",
            Self::LimiteDeTokens => "limite_de_tokens",
            Self::LimiteDePassos => "limite_de_passos",
            Self::Recusa => "recusa",
        }
    }
}

/// Tipo de uma chamada de ferramenta (ACP v1, `ToolKind`), com o nome no
/// contrato. Tipo desconhecido vira `outro`, como o próprio protocolo faz.
pub fn tipo_ferramenta_no_contrato(kind: &str) -> &'static str {
    let v = serde_json::Value::String(kind.to_owned());
    match serde_json::from_value::<acp::ToolKind>(v) {
        Ok(acp::ToolKind::Read) => "ler",
        Ok(acp::ToolKind::Edit) => "editar",
        Ok(acp::ToolKind::Delete) => "apagar",
        Ok(acp::ToolKind::Move) => "mover",
        Ok(acp::ToolKind::Search) => "buscar",
        Ok(acp::ToolKind::Execute) => "executar",
        Ok(acp::ToolKind::Think) => "pensar",
        Ok(acp::ToolKind::Fetch) => "baixar",
        Ok(acp::ToolKind::SwitchMode) => "trocar_modo",
        _ => "outro",
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn inicializacao_pede_acp_1_sem_fs_nem_terminal() {
        let v = pedido_inicializacao("motor", "0.1.0");
        assert_eq!(v["protocolVersion"], 1);
        assert_eq!(v["clientInfo"]["name"], "motor");
        let caps = &v["clientCapabilities"];
        assert_ne!(caps["terminal"], serde_json::Value::Bool(true));
        assert_ne!(caps["fs"]["writeTextFile"], serde_json::Value::Bool(true));
        assert_ne!(caps["auth"]["terminal"], serde_json::Value::Bool(true));
        assert!(versao_compativel(1));
        assert!(!versao_compativel(2));
    }

    #[test]
    fn linha_crua_guarda_os_bytes_exatos_de_params() {
        // Espaços, ordem das chaves e escapes têm de sobreviver intactos.
        let params =
            r#"{ "toolCall":{"toolCallId":"c1","title":"Edita é"} ,"sessionId":"s","options":[]}"#;
        let linha = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"session/request_permission","params":{params}}}"#
        );
        let l = ler_linha(&linha).unwrap();
        assert_eq!(l.metodo.as_deref(), Some(METODO_PEDIDO_PERMISSAO));
        assert_eq!(l.id, Some("7"));
        assert_eq!(l.params_crus, Some(params));
    }

    #[test]
    fn linha_invalida_e_recusada() {
        assert!(ler_linha("nao é json").is_err());
        assert_eq!(
            ler_linha("{}\n{}").unwrap_err(),
            ErroAcp::QuebraDeLinhaEmbutida
        );
    }

    #[test]
    fn opcoes_sao_conjunto_fechado() {
        assert_eq!(
            TipoOpcao::do_protocolo("allow_once"),
            Some(TipoOpcao::PermitirUmaVez)
        );
        assert_eq!(
            TipoOpcao::do_protocolo("allow_always"),
            Some(TipoOpcao::PermitirSempre)
        );
        assert_eq!(
            TipoOpcao::do_protocolo("reject_once"),
            Some(TipoOpcao::NegarUmaVez)
        );
        assert_eq!(
            TipoOpcao::do_protocolo("reject_always"),
            Some(TipoOpcao::NegarSempre)
        );
        assert_eq!(TipoOpcao::do_protocolo("allow_forever"), None);
        assert_eq!(TipoOpcao::do_protocolo(""), None);
    }

    #[test]
    fn motivos_de_fim() {
        assert_eq!(MotivoFim::do_protocolo("end_turn"), Some(MotivoFim::Fim));
        assert_eq!(
            MotivoFim::do_protocolo("cancelled"),
            Some(MotivoFim::Cancelado)
        );
        assert_eq!(
            MotivoFim::do_protocolo("max_tokens"),
            Some(MotivoFim::LimiteDeTokens)
        );
        assert_eq!(
            MotivoFim::do_protocolo("max_turn_requests"),
            Some(MotivoFim::LimiteDePassos)
        );
        assert_eq!(MotivoFim::do_protocolo("refusal"), Some(MotivoFim::Recusa));
        assert_eq!(MotivoFim::do_protocolo("outra_coisa"), None);
    }

    #[test]
    fn tipos_de_ferramenta() {
        assert_eq!(tipo_ferramenta_no_contrato("edit"), "editar");
        assert_eq!(tipo_ferramenta_no_contrato("switch_mode"), "trocar_modo");
        assert_eq!(tipo_ferramenta_no_contrato("algo_novo"), "outro");
    }
}
