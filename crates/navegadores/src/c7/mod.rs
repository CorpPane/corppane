#![forbid(unsafe_code)]

//! Domínio puro do Caderno 7 (`N4d` · v1.5 §2–§4):
//! - [`politica_cdp`]: perfis isolados (`C7-06`), lançamento `--remote-debugging-pipe` e UDS tipado
//!   (`C7-07`), screencast adaptativo e entrada interativa (`C7-08`) e guarda anti-SSRF `R12` de
//!   navegador com exceção explícita de desenvolvimento local (`C7-10.2`);
//! - [`obscura_warp`]: limites e cerca em ponto fixo do `Obscura` (`C7-12`), validação de bind e
//!   operações do `ajudante` para o proxy local WARP (`C7-13`), vigia de saúde com detecção de
//!   vazamento de IP e roteamento de saída (`C7-14`);
//! - [`consentimento_pc`]: normalização `eTLD+1`, consentimento granular `PC-08` para `proxy_pc` e
//!   `chrome_pc` (`C7-16`), trava inegociável de rotinas autônomas (`C7-17`) e validação de decisão
//!   humana (`S-8`).
//!
//! Todos os contratos de serialização deste módulo utilizam estritamente `snake_case` e zero
//! código `unsafe`, `unwrap`, `expect` ou `panic!` em produção.

use std::error::Error;
use std::fmt;

use nucleo_fundacao::Recusa;
use serde::{Deserialize, Serialize};

pub mod consentimento_pc;
pub mod obscura_warp;
pub mod politica_cdp;
pub mod repositorio;

// ── Códigos canônicos de erro do Caderno 7 (envelope S-44) ──────────────────────────────────

pub const ERRO_PERFIL_INVALIDO: &str = "navegador.perfil_invalido";
pub const ERRO_LIMITE_ABAS: &str = "navegador.limite_abas";
pub const ERRO_EFEMERO_SEM_COOKIES: &str = "navegador.efemero_sem_cookies";
pub const ERRO_FLAG_CHROME_PROIBIDA: &str = "navegador.flag_chrome_proibida";
pub const ERRO_FLAG_CHROME_OBRIGATORIA_AUSENTE: &str = "navegador.flag_chrome_obrigatoria_ausente";
pub const ERRO_CDP_CRU_PROIBIDO: &str = "navegador.cdp_cru_proibido";
pub const ERRO_COMANDO_UDS_INVALIDO: &str = "navegador.comando_uds_invalido";
pub const ERRO_SCREENCAST_INVALIDO: &str = "navegador.screencast_invalido";
pub const ERRO_ENTRADA_INVALIDA: &str = "navegador.entrada_invalida";
pub const ERRO_PAYLOAD_EXCEDIDO: &str = "navegador.payload_excedido";
pub const ERRO_SOMENTE_OBSERVACAO: &str = "navegador.somente_observacao";
pub const ERRO_SSRF_ESQUEMA_PROIBIDO: &str = "navegador.ssrf_esquema_proibido";
pub const ERRO_SSRF_DESTINO_BLOQUEADO: &str = "navegador.ssrf_destino_bloqueado";
pub const ERRO_EXCECAO_DEV_INVALIDA: &str = "navegador.excecao_dev_invalida";

pub const ERRO_OBSCURA_CONFIG_INVALIDA: &str = "navegador.obscura_config_invalida";
pub const ERRO_OBSCURA_REDE_PRIVADA_PROIBIDA: &str = "navegador.obscura_rede_privada_proibida";

pub const ERRO_PROXY_BIND_NAO_LOOPBACK: &str = "proxy.bind_nao_loopback";
pub const ERRO_PROXY_CONFIG_INVALIDA: &str = "proxy.config_invalida";
pub const ERRO_PROXY_AJUDANTE_NAO_AUTORIZADO: &str = "proxy.ajudante_nao_autorizado";
pub const ERRO_PROXY_COOLDOWN_REINICIO: &str = "proxy.cooldown_reinicio";
pub const ERRO_PROXY_COOLDOWN_RECADASTRO: &str = "proxy.cooldown_recadastro";
pub const ERRO_PROXY_SAIDA_INDISPONIVEL: &str = "proxy.saida_indisponivel";
pub const ERRO_PROXY_DOMINIO_INVALIDO: &str = "proxy.dominio_invalido";
pub const ERRO_PROXY_DOMINIO_NEGADO: &str = "proxy.dominio_negado";
pub const ERRO_PROXY_DESABILITADO_NO_PC: &str = "proxy.desabilitado_no_pc";
pub const ERRO_PROXY_ROTINA_NAO_APROVADO: &str = "proxy.rotina_dominio_nao_aprovado";
pub const ERRO_PROXY_DECISAO_SOMENTE_PESSOA: &str = "proxy.decisao_somente_pessoa";
pub const ERRO_PROXY_DECISAO_INVALIDA: &str = "proxy.decisao_invalida";

pub const ERRO_NAO_AUTENTICADO: &str = "auth.nao_autenticado";
pub const ERRO_SOMENTE_APPS: &str = "acesso.somente_apps";
pub const ERRO_CONTA_INATIVA: &str = "conta.inativa";
pub const ERRO_REQUER_ADMIN_N3: &str = "auth.requer_admin_nivel3";
pub const ERRO_APARELHO_SOMENTE_LEITURA: &str = "auth.aparelho_somente_leitura";
pub const ERRO_SOMENTE_PESSOA: &str = "auth.somente_pessoa";
pub const ERRO_DOIS_PASSOS_OBRIGATORIO: &str = "auth.dois_passos_obrigatorio";
pub const ERRO_NAVEGADOR_SOMENTE_DONO: &str = "navegador.somente_dono";
pub const ERRO_NO_ISOLAMENTO_A7: &str = "no.isolamento_usuario_so";
pub const ERRO_AJUDA_JA_ENCERRADA: &str = "navegador.ajuda_ja_encerrada";
pub const ERRO_SESSAO_CDP_ENCERRADA: &str = "navegador.sessao_encerrada";
pub const ERRO_WARP_VAZAMENTO_IP: &str = "proxy.warp_vazamento_ip";
pub const ERRO_WARP_COOLDOWN_RECADASTRO_SQL: &str = "proxy.warp_cooldown_recadastro";
pub const ERRO_WARP_CONFIG_PROTEGIDA: &str = "proxy.warp_config_protegida";
pub const ERRO_CONSENTIMENTO_REVOGADO: &str = "proxy.consentimento_revogado";
pub const ERRO_PEDIDO_JA_DECIDIDO: &str = "proxy.pedido_ja_decidido";
pub const ERRO_EXTENSAO_OUTRO_TITULAR: &str = "extensao.sessao_outro_titular";
pub const ERRO_EXTENSAO_SESSAO_REVOGADA: &str = "extensao.sessao_revogada";
pub const ERRO_EXTENSAO_REVOGADA_IRREVERSIVEL: &str = "extensao.sessao_revogada_irreversivel";
pub const ERRO_CONTA_RECURSOS_NAVEGADOR_ATIVOS: &str = "conta.so_apps_recursos_navegador_ativos";
pub const ERRO_AUDITORIA_SEGREDO_CHROME: &str = "auditoria.segredo_chrome_proibido";
pub const ERRO_NAO_ENCONTRADO: &str = "navegador.nao_encontrado";
pub const ERRO_CONFLITO_ETAG: &str = "navegador.conflito_versao";
pub const ERRO_CONFLITO: &str = "navegador.conflito";
pub const ERRO_INTERNO_C7: &str = "navegador.erro_interno";

/// Erro tipado de domínio do Caderno 7 alinhado ao envelope único `S-44`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ErroC7 {
    pub status: u16,
    pub codigo: String,
    pub mensagem: String,
    pub pode_repetir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regra: Option<String>,
}

impl ErroC7 {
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

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(409, codigo, mensagem, false, None)
    }

    pub fn payload_grande(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(413, codigo, mensagem, false, None)
    }

    pub fn muitas_requisicoes(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(429, codigo, mensagem, true, None)
    }

    pub fn indisponivel(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self::nova(503, codigo, mensagem, true, None)
    }

    pub fn com_regra(mut self, regra: impl Into<String>) -> Self {
        self.regra = Some(regra.into());
        self
    }

    pub fn para_recusa(&self) -> Recusa {
        Recusa::nova(self.status, format!("{}: {}", self.codigo, self.mensagem))
    }
}

impl fmt::Display for ErroC7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} {}] {}", self.status, self.codigo, self.mensagem)
    }
}

impl Error for ErroC7 {}

impl From<ErroC7> for Recusa {
    fn from(erro: ErroC7) -> Self {
        erro.para_recusa()
    }
}

/// Verifica se `s` contém exatamente `len` caracteres hexadecimais ASCII.
pub(crate) fn eh_hex_exato(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}
