//! Tipos canônicos, enums fechados e validadores estruturais do domínio `CADERNO-13` v1.1.
//!
//! Todos os contratos serializam em `snake_case` estrito e aplicam as observações
//! `R2-1` (`motivos`, enum `TipoBind`) e `R2-2` (staging para `sftp_escrever` grande).

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use super::util::bytes_para_hex;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::host_interno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::sftp_e_tuneis::parsear_regra_destino_tunel;
use super::ssrf_e_transporte::hostname_metadados_absoluto;

/// Teto máximo de servidores SSH por instalação (`C13-02` / `055`).
pub const MAX_SERVIDORES_INSTALACAO: i64 = 256;
/// Janela máxima (em segundos) de validade de um pedido `S-24` (10 anos = sem limite de 10 min).
pub const MAX_TTL_PEDIDO_S24_S: i64 = 10 * 365 * 86_400;
/// Teto máximo de pedidos `S-24` pendentes simultâneos por `(rotina_id, servidor_id)`.
pub const MAX_PEDIDOS_S24_POR_ROTINA: i64 = 5;
/// Limite de bytes inline em `sftp_escrever` antes de exigir staging `0700` (`R2-2`).
pub const LIMITE_INLINE_SFTP_ESCREVER_BYTES: usize = 512 * 1024;
/// Limite máximo aceito em `sftp_escrever` (`C13-20.3`: `2 MiB`).
pub const MAX_SFTP_ESCREVER_BYTES: usize = 2 * 1024 * 1024;
/// Limite máximo aceito em `sftp_enviar` (`C13-20.3`: `50 MiB`).
pub const MAX_SFTP_ENVIAR_BYTES: usize = 50 * 1024 * 1024;
/// Limite de payload de `carga_canonica_json` em `servidores_ssh_pedidos_s24` (`055`).
pub const MAX_CARGA_CANONICA_S24_BYTES: usize = 2_200_000;
/// Piso de TTL (segundos) para túneis locais (`C13-22.3`).
pub const MIN_TTL_TUNEL_S: i64 = 60;
/// Teto de TTL (segundos) para túneis locais (`C13-22.3`).
pub const MAX_TTL_TUNEL_S: i64 = 3_600;
/// Piso opt-in da sonda periódica em segundos (`0` significa desligada por padrão — §14.1 #5).
pub const MIN_INTERVALO_SONDA_OPTIN_S: i64 = 120;
/// Tag reservada que concede `operar` padrão a funcionários de conta administradora sem regra
/// explícita em `servidores_ssh_permissoes` (só alterada pela pessoa em Nível 3).
pub const TAG_ACESSO_LIVRE_AGENTES: &str = "acesso-livre-agentes";

pub fn eh_tag_acesso_livre(tag: &str) -> bool {
    tag.trim().eq_ignore_ascii_case(TAG_ACESSO_LIVRE_AGENTES)
}

pub fn contem_tag_acesso_livre(tags: &[String]) -> bool {
    tags.iter().any(|t| eh_tag_acesso_livre(t))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ambiente {
    Producao,
    Homologacao,
    Desenvolvimento,
    Banco,
    Outro,
}

impl Ambiente {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Producao => "producao",
            Self::Homologacao => "homologacao",
            Self::Desenvolvimento => "desenvolvimento",
            Self::Banco => "banco",
            Self::Outro => "outro",
        }
    }

    pub const fn eh_critico(self) -> bool {
        matches!(self, Self::Producao | Self::Banco)
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "producao" => Ok(Self::Producao),
            "homologacao" => Ok(Self::Homologacao),
            "desenvolvimento" => Ok(Self::Desenvolvimento),
            "banco" => Ok(Self::Banco),
            "outro" => Ok(Self::Outro),
            _ => Err(Recusa::entrada_invalida(format!(
                "ambiente inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfilAcesso {
    Nenhum,
    SomenteLeitura,
    OperarComAprovacao,
    Operar,
}

impl PerfilAcesso {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nenhum => "nenhum",
            Self::SomenteLeitura => "somente_leitura",
            Self::OperarComAprovacao => "operar_com_aprovacao",
            Self::Operar => "operar",
        }
    }

    const fn ordem(self) -> u8 {
        match self {
            Self::Nenhum => 0,
            Self::SomenteLeitura => 1,
            Self::OperarComAprovacao => 2,
            Self::Operar => 3,
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "nenhum" => Ok(Self::Nenhum),
            "somente_leitura" => Ok(Self::SomenteLeitura),
            "operar_com_aprovacao" => Ok(Self::OperarComAprovacao),
            "operar" => Ok(Self::Operar),
            _ => Err(Recusa::entrada_invalida(format!(
                "nivel_permissao inválido: {valor}"
            ))),
        }
    }

    /// Regra da interseção mínima (`C13-24.2`): nenhum agente pode superar o dono humano.
    pub fn intersecao_minima(nivel_pessoa: Self, nivel_funcionario: Self) -> Self {
        if nivel_pessoa.ordem() <= nivel_funcionario.ordem() {
            nivel_pessoa
        } else {
            nivel_funcionario
        }
    }
}

impl Ord for PerfilAcesso {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ordem().cmp(&other.ordem())
    }
}

impl PartialOrd for PerfilAcesso {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoTransporte {
    Direto,
    CloudflaredAccess,
    ProxyJump,
    NoPonte,
}

impl ModoTransporte {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direto => "direto",
            Self::CloudflaredAccess => "cloudflared_access",
            Self::ProxyJump => "proxy_jump",
            Self::NoPonte => "no_ponte",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "direto" => Ok(Self::Direto),
            "cloudflared_access" => Ok(Self::CloudflaredAccess),
            "proxy_jump" => Ok(Self::ProxyJump),
            "no_ponte" => Ok(Self::NoPonte),
            _ => Err(Recusa::entrada_invalida(format!(
                "transporte inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoServidor {
    Online,
    Degradado,
    Offline,
    AguardandoHostKey,
    ChaveAlterada,
    Pausado,
}

impl EstadoServidor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degradado => "degradado",
            Self::Offline => "offline",
            Self::AguardandoHostKey => "aguardando_host_key",
            Self::ChaveAlterada => "chave_alterada",
            Self::Pausado => "pausado",
        }
    }

    pub const fn bloqueado_para_operacao(self) -> bool {
        matches!(
            self,
            Self::AguardandoHostKey | Self::ChaveAlterada | Self::Pausado
        )
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "online" => Ok(Self::Online),
            "degradado" => Ok(Self::Degradado),
            "offline" => Ok(Self::Offline),
            "aguardando_host_key" => Ok(Self::AguardandoHostKey),
            "chave_alterada" => Ok(Self::ChaveAlterada),
            "pausado" => Ok(Self::Pausado),
            _ => Err(Recusa::entrada_invalida(format!(
                "estado_conexao inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemChave {
    GeradaCofre,
    CofreExistente,
    ImportadaCofre,
}

impl OrigemChave {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GeradaCofre => "gerada_cofre",
            Self::CofreExistente => "cofre_existente",
            Self::ImportadaCofre => "importada_cofre",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "gerada_cofre" => Ok(Self::GeradaCofre),
            "cofre_existente" => Ok(Self::CofreExistente),
            "importada_cofre" => Ok(Self::ImportadaCofre),
            _ => Err(Recusa::entrada_invalida(format!(
                "origem_chave inválida: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilidadePessoas {
    SomenteAdmin,
    Autorizados,
}

impl VisibilidadePessoas {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SomenteAdmin => "somente_admin",
            Self::Autorizados => "autorizados",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "somente_admin" => Ok(Self::SomenteAdmin),
            "autorizados" => Ok(Self::Autorizados),
            _ => Err(Recusa::entrada_invalida(format!(
                "visibilidade_pessoas inválida: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoTerminal {
    Ativo,
    Encerrado,
}

impl EstadoTerminal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ativo => "ativo",
            Self::Encerrado => "encerrado",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "ativo" => Ok(Self::Ativo),
            "encerrado" => Ok(Self::Encerrado),
            _ => Err(Recusa::entrada_invalida(format!(
                "estado de terminal inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoTarefa {
    Rodando,
    Concluida,
    Erro,
    Parada,
    Desconhecida,
}

impl EstadoTarefa {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rodando => "rodando",
            Self::Concluida => "concluida",
            Self::Erro => "erro",
            Self::Parada => "parada",
            Self::Desconhecida => "desconhecida",
        }
    }

    pub const fn eh_terminal(self) -> bool {
        matches!(self, Self::Concluida | Self::Erro | Self::Parada)
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "rodando" => Ok(Self::Rodando),
            "concluida" => Ok(Self::Concluida),
            "erro" => Ok(Self::Erro),
            "parada" => Ok(Self::Parada),
            "desconhecida" => Ok(Self::Desconhecida),
            _ => Err(Recusa::entrada_invalida(format!(
                "estado de tarefa inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoTunel {
    Ativo,
    Reconectando,
    Erro,
    Encerrado,
    Expirado,
}

impl EstadoTunel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ativo => "ativo",
            Self::Reconectando => "reconectando",
            Self::Erro => "erro",
            Self::Encerrado => "encerrado",
            Self::Expirado => "expirado",
        }
    }

    pub const fn eh_ativo(self) -> bool {
        matches!(self, Self::Ativo | Self::Reconectando)
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "ativo" => Ok(Self::Ativo),
            "reconectando" => Ok(Self::Reconectando),
            "erro" => Ok(Self::Erro),
            "encerrado" => Ok(Self::Encerrado),
            "expirado" => Ok(Self::Expirado),
            _ => Err(Recusa::entrada_invalida(format!(
                "estado de túnel inválido: {valor}"
            ))),
        }
    }
}

/// Sexto enum canônico fechado (`R2-1` / §14.1 #3): vínculo local do túnel SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoBind {
    Uds,
    TcpLoopback,
}

impl TipoBind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uds => "uds",
            Self::TcpLoopback => "tcp_loopback",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "uds" => Ok(Self::Uds),
            "tcp_loopback" => Ok(Self::TcpLoopback),
            _ => Err(Recusa::entrada_invalida(format!(
                "tipo_bind inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoInstalacao {
    Base,
    Sozinho,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NivelAcao {
    Nivel2 = 2,
    Nivel3 = 3,
}

impl NivelAcao {
    pub const fn como_i64(self) -> i64 {
        match self {
            Self::Nivel2 => 2,
            Self::Nivel3 => 3,
        }
    }

    pub fn de_i64(valor: i64) -> Result<Self, Recusa> {
        match valor {
            2 => Ok(Self::Nivel2),
            3 => Ok(Self::Nivel3),
            _ => Err(Recusa::entrada_invalida(format!(
                "nivel_acao inválido: {valor}"
            ))),
        }
    }
}

impl Serialize for NivelAcao {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_i64(self.como_i64())
    }
}

impl<'de> Deserialize<'de> for NivelAcao {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let n = i64::deserialize(deserializer)?;
        Self::de_i64(n).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPedidoS24 {
    Pendente,
    Aprovado,
    Negado,
    Expirado,
    Executado,
    Erro,
}

impl EstadoPedidoS24 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pendente => "pendente",
            Self::Aprovado => "aprovado",
            Self::Negado => "negado",
            Self::Expirado => "expirado",
            Self::Executado => "executado",
            Self::Erro => "erro",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "pendente" => Ok(Self::Pendente),
            "aprovado" => Ok(Self::Aprovado),
            "negado" => Ok(Self::Negado),
            "expirado" => Ok(Self::Expirado),
            "executado" => Ok(Self::Executado),
            "erro" => Ok(Self::Erro),
            _ => Err(Recusa::entrada_invalida(format!(
                "estado de pedido S-24 inválido: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperacaoS24 {
    Executar,
    TarefaIniciar,
    TarefaParar,
    SftpEscrever,
    SftpEnviar,
    TunelAbrir,
    TunelFechar,
}

impl OperacaoS24 {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Executar => "executar",
            Self::TarefaIniciar => "tarefa_iniciar",
            Self::TarefaParar => "tarefa_parar",
            Self::SftpEscrever => "sftp_escrever",
            Self::SftpEnviar => "sftp_enviar",
            Self::TunelAbrir => "tunel_abrir",
            Self::TunelFechar => "tunel_fechar",
        }
    }

    pub fn parsear(valor: &str) -> Result<Self, Recusa> {
        match valor {
            "executar" => Ok(Self::Executar),
            "tarefa_iniciar" => Ok(Self::TarefaIniciar),
            "tarefa_parar" => Ok(Self::TarefaParar),
            "sftp_escrever" => Ok(Self::SftpEscrever),
            "sftp_enviar" => Ok(Self::SftpEnviar),
            "tunel_abrir" => Ok(Self::TunelAbrir),
            "tunel_fechar" => Ok(Self::TunelFechar),
            _ => Err(Recusa::entrada_invalida(format!(
                "operacao S-24 inválida: {valor}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtor {
    Pessoa,
    Servico,
}

impl TipoAtor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pessoa => "pessoa",
            Self::Servico => "servico",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelConta {
    Administrador,
    Usuario,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoAcesso {
    Completo,
    SoApps,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultadoAuditoria {
    Ok,
    Negado,
    Erro,
    BloqueadoSeguranca,
}

impl ResultadoAuditoria {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Negado => "negado",
            Self::Erro => "erro",
            Self::BloqueadoSeguranca => "bloqueado_seguranca",
        }
    }
}

/// Bloco de capacidades devolvido em `GET /api/v1/servidores/painel` (`C13-16` / `W-143`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CapacidadesServidores {
    pub servidor_no_ponte: bool,
    pub tunel_tcp_loopback: bool,
}

impl CapacidadesServidores {
    pub const fn para_instalacao(modo: ModoInstalacao, ep13_02_habilitada: bool) -> Self {
        Self {
            servidor_no_ponte: ep13_02_habilitada,
            tunel_tcp_loopback: matches!(modo, ModoInstalacao::Sozinho),
        }
    }
}

/// Entrada de criação de servidor (`POST /api/v1/servidores`).
///
/// Rejeita pin inline (`impressao_digital_sha256` / `host_key_algoritmo`): todo servidor
/// nasce obrigatoriamente em `aguardando_host_key` e é confirmado em 2 passos (`C13-12.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CadastroServidorInput {
    pub id: String,
    pub slug: String,
    pub nome: String,
    #[serde(default)]
    pub descricao: String,
    pub ambiente: Ambiente,
    pub transporte: ModoTransporte,
    pub host: String,
    #[serde(default = "porta_ssh_padrao")]
    pub porta: u16,
    pub usuario_remoto: String,
    #[serde(default)]
    pub usuario_restrito_ro: bool,
    pub bastion_id: Option<String>,
    pub no_ponte_id: Option<String>,
    pub hostname_access: Option<String>,
    #[serde(default)]
    pub cf_access_token_cofre_id: Option<String>,
    #[serde(default)]
    pub permitir_destino_privado: bool,
    #[serde(default)]
    pub permitir_loopback: bool,
    pub origem_chave: OrigemChave,
    pub chave_cofre_id: String,
    pub chave_publica_openssh: String,
    #[serde(default = "pasta_padrao_raiz")]
    pub pasta_padrao: String,
    #[serde(default)]
    pub pastas_permitidas: Vec<String>,
    #[serde(default)]
    pub tuneis_destinos_permitidos: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "visibilidade_padrao")]
    pub visibilidade_pessoas: VisibilidadePessoas,
    #[serde(default)]
    pub intervalo_sonda_s: i64,
    /// Proibido no cadastro (`C13-12.2`): presença gera `400 servidor.pin_inline_proibido`.
    #[serde(default)]
    pub impressao_digital_sha256: Option<String>,
    /// Proibido no cadastro (`C13-12.2`): presença gera `400 servidor.pin_inline_proibido`.
    #[serde(default)]
    pub host_key_algoritmo: Option<String>,
}

const fn porta_ssh_padrao() -> u16 {
    22
}

fn pasta_padrao_raiz() -> String {
    "/".to_owned()
}

const fn visibilidade_padrao() -> VisibilidadePessoas {
    VisibilidadePessoas::SomenteAdmin
}

/// Entrada parcial para `PATCH /api/v1/servidores/{id}` com controle otimista `etag`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AtualizacaoServidorInput {
    pub etag: String,
    pub nome: Option<String>,
    pub descricao: Option<String>,
    pub ambiente: Option<Ambiente>,
    pub transporte: Option<ModoTransporte>,
    pub host: Option<String>,
    pub porta: Option<u16>,
    pub usuario_remoto: Option<String>,
    pub usuario_restrito_ro: Option<bool>,
    pub bastion_id: Option<Option<String>>,
    pub no_ponte_id: Option<Option<String>>,
    pub hostname_access: Option<Option<String>>,
    pub cf_access_token_cofre_id: Option<Option<String>>,
    pub permitir_destino_privado: Option<bool>,
    pub permitir_loopback: Option<bool>,
    pub chave_cofre_id: Option<String>,
    pub chave_publica_openssh: Option<String>,
    pub pasta_padrao: Option<String>,
    pub pastas_permitidas: Option<Vec<String>>,
    pub tuneis_destinos_permitidos: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub visibilidade_pessoas: Option<VisibilidadePessoas>,
    pub pausado: Option<bool>,
    pub intervalo_sonda_s: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ServidorSsh {
    pub id: String,
    pub slug: String,
    pub nome: String,
    pub descricao: String,
    pub ambiente: Ambiente,
    pub estado_conexao: EstadoServidor,
    pub transporte: ModoTransporte,
    pub host: String,
    pub porta: u16,
    pub usuario_remoto: String,
    pub usuario_restrito_ro: bool,
    pub bastion_id: Option<String>,
    pub no_ponte_id: Option<String>,
    pub hostname_access: Option<String>,
    pub cf_access_token_cofre_id: Option<String>,
    pub permitir_destino_privado: bool,
    pub permitir_loopback: bool,
    pub origem_chave: OrigemChave,
    pub chave_cofre_id: String,
    pub chave_publica_openssh: String,
    pub host_key_algoritmo: Option<String>,
    pub host_key_sha256: Option<String>,
    pub host_key_publica_openssh: Option<String>,
    pub host_key_confirmada_por: Option<String>,
    pub host_key_confirmada_em: Option<i64>,
    pub host_key_divergente_algoritmo: Option<String>,
    pub host_key_divergente_sha256: Option<String>,
    pub host_key_divergente_em: Option<i64>,
    pub pasta_padrao: String,
    pub pastas_permitidas: Vec<String>,
    pub tuneis_destinos_permitidos: Vec<String>,
    pub tags: Vec<String>,
    pub visibilidade_pessoas: VisibilidadePessoas,
    pub pausado: bool,
    pub intervalo_sonda_s: i64,
    pub terminais_ativos_qtd: i64,
    pub tarefas_ativas_qtd: i64,
    pub tuneis_ativos_qtd: i64,
    pub ultimo_rtt_ms: Option<i64>,
    pub ultima_sonda_em: Option<i64>,
    pub ultima_telemetria_json: Option<String>,
    pub ultimo_erro_sanitizado: Option<String>,
    pub criado_por: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
    pub etag: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContadoresServidores {
    pub total: i64,
    pub online: i64,
    pub degradados: i64,
    pub offline: i64,
    pub aguardando_host_key: i64,
    pub chave_alterada: i64,
    pub pausados: i64,
    pub terminais_ativos: i64,
    pub tarefas_ativas: i64,
    pub tuneis_ativos: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PermissaoFuncionario {
    pub funcionario_id: i64,
    pub nivel_permissao: PerfilAcesso,
    #[serde(default)]
    pub pastas_permitidas: Vec<String>,
    #[serde(default)]
    pub comandos_negados_extra: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PermissaoPessoa {
    pub pessoa: String,
    pub nivel_permissao: PerfilAcesso,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TerminalSsh {
    pub terminal_id: String,
    pub servidor_id: String,
    pub dono_pessoa: String,
    pub cols: u16,
    pub rows: u16,
    pub pasta_inicial: String,
    pub estado: EstadoTerminal,
    pub codigo_saida: Option<i32>,
    pub motivo_encerramento: Option<String>,
    pub criado_em: i64,
    pub ultima_atividade_em: i64,
    pub encerrado_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TarefaSsh {
    pub tarefa_id: String,
    pub servidor_id: String,
    pub dono_pessoa: String,
    pub funcionario_id: Option<i64>,
    pub conversa_id: Option<i64>,
    pub sessao_id: String,
    pub comando: String,
    pub comando_sha256: String,
    pub remote_dir: String,
    pub remote_pgid: Option<i64>,
    pub remote_starttime: String,
    pub estado: EstadoTarefa,
    pub codigo_saida: Option<i32>,
    pub exigiu_aprovacao: bool,
    pub iniciado_em: i64,
    pub atualizado_em: i64,
    pub encerrado_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TunelSsh {
    pub tunel_id: String,
    pub servidor_id: String,
    pub dono_pessoa: String,
    pub funcionario_id: Option<i64>,
    pub sessao_id: String,
    pub tipo_bind: TipoBind,
    pub bind_local: Option<String>,
    pub porta_local: Option<u16>,
    pub caminho_soquete_local: Option<String>,
    pub host_remoto: String,
    pub porta_remota: u16,
    pub descricao: String,
    pub estado: EstadoTunel,
    pub ttl_s: i64,
    pub criado_em: i64,
    pub expira_em: i64,
    pub encerrado_em: Option<i64>,
}

/// Pedido persistido na fila `S-24` (`servidores_ssh_pedidos_s24`), usando `motivos` (`R2-1`)
/// e suporte a staging `0700` via `snapshot_local_rel` + `conteudo_sha256` (`R2-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PedidoS24Ssh {
    pub pedido_id: String,
    pub servidor_id: String,
    pub dono_sessao: String,
    pub sessao_id: String,
    pub turno_id: String,
    pub funcionario_id: Option<i64>,
    pub rotina_id: String,
    pub operacao: OperacaoS24,
    pub carga_canonica_json: String,
    pub conteudo_cru: String,
    pub caminhos: Vec<String>,
    pub conteudo_sha256: String,
    pub snapshot_local_rel: String,
    pub motivos: Vec<String>,
    pub nivel_acao: NivelAcao,
    pub contaminado_a4: bool,
    pub resumo_hmac: String,
    pub sinais_texto_json: String,
    pub mascarado: bool,
    pub estado: EstadoPedidoS24,
    pub resultado_resumo_json: Option<String>,
    pub criado_em: i64,
    pub vence_em: i64,
    pub decidido_por: Option<String>,
    pub decidido_em: Option<i64>,
    pub executado_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroAuditoriaSsh {
    pub servidor_id: String,
    pub pessoa: String,
    pub funcionario_id: Option<i64>,
    pub sessao_id: String,
    pub tipo_ator: TipoAtor,
    pub operacao: String,
    pub alvo_resumo: String,
    pub comando_ou_caminho_sha256: String,
    pub exigiu_s24: bool,
    pub exigiu_nivel3: bool,
    pub contaminado_a4: bool,
    pub resultado: ResultadoAuditoria,
    pub duracao_ms: i64,
    pub bytes_transferidos: i64,
    pub detalhe_sanitizado: String,
    pub em: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroSondaSsh {
    pub servidor_id: String,
    pub estado_conexao: EstadoServidor,
    pub rtt_ms: Option<i64>,
    pub so_kernel: String,
    pub uptime_s: Option<i64>,
    pub load1: Option<f64>,
    pub load5: Option<f64>,
    pub load15: Option<f64>,
    pub cpu_pct: Option<f64>,
    pub ram_usada_mib: Option<i64>,
    pub ram_total_mib: Option<i64>,
    pub disco_raiz_pct: Option<f64>,
    pub servicos_resumo_json: String,
    pub erro_sanitizado: Option<String>,
    pub medido_em: i64,
}

/// Calcula SHA-256 em hexadecimal minúsculo (`64` caracteres).
pub fn sha256_hex(dados: &[u8]) -> String {
    let digest = Sha256::digest(dados);
    bytes_para_hex(&digest)
}

/// Comparação de fatias em tempo constante (sem curto-circuito por conteúdo).
///
/// Usa `std::hint::black_box` no domínio puro `S1-DOM`; na promoção para `crates/servidores/`
/// (portão `G0`), migrar para `subtle::ConstantTimeEq` (`C13-12.3`).
pub fn comparar_tempo_constante(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut dif: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dif |= x ^ y;
    }
    std::hint::black_box(dif) == 0
}

/// Verifica se a string tem exatamente 64 caracteres hexadecimais ASCII (SHA-256 / HMAC-SHA256).
pub fn eh_hex_64(valor: &str) -> bool {
    valor.len() == 64 && valor.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Valida `snapshot_local_rel` de `S-24`: vazio ou estritamente relativo (sem `/` inicial, `\`, `..` ou controles).
pub fn validar_snapshot_local_rel(rel: &str) -> Result<(), Recusa> {
    if rel.is_empty() {
        return Ok(());
    }
    if rel.len() > 512
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains("..")
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Recusa::entrada_invalida(
            "snapshot_local_rel inválido: deve ser relativo, sem '/', '\\', '..' ou controles",
        ));
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Recusa::entrada_invalida(
                "snapshot_local_rel inválido: segmento vazio ou traversal proibido",
            ));
        }
    }
    Ok(())
}

pub fn contem_controle_ou_espaco(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

pub fn validar_id_prefixado(id: &str, prefixo: &str, min_len: usize) -> Result<(), Recusa> {
    if !id.starts_with(prefixo)
        || id.len() < min_len
        || id.len() > 64
        || contem_controle_ou_espaco(id)
    {
        return Err(Recusa::entrada_invalida(format!(
            "identificador inválido (esperado prefixo {prefixo}, {min_len}..=64 bytes)"
        )));
    }
    Ok(())
}

pub fn validar_slug(slug: &str) -> Result<(), Recusa> {
    if !(2..=63).contains(&slug.len())
        || slug.starts_with('-')
        || slug.ends_with('-')
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Recusa::entrada_invalida(
            "slug inválido: use 2..=63 caracteres [a-z0-9-] sem hífen nas extremidades",
        ));
    }
    Ok(())
}

pub fn validar_nome(nome: &str) -> Result<(), Recusa> {
    let limpo = nome.trim();
    if limpo.is_empty() || limpo.len() > 80 || limpo.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Recusa::entrada_invalida(
            "nome do servidor inválido (1..=80 bytes sem caracteres de controle)",
        ));
    }
    Ok(())
}

/// Valida sintaxe de `host` (IP literal ou DNS): bloqueia `-` inicial, espaços, controles,
/// zone ID (`%`), colchetes em não-IPv6, IP literal com ponto final e formatos obscuros de IPv4.
pub fn validar_host_sintaxe(host: &str) -> Result<(), Recusa> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('-')
        || contem_controle_ou_espaco(host)
        || host.contains('%')
    {
        return Err(Recusa::entrada_invalida(
            "host inválido: não pode começar com '-', conter espaços, controles ou zone ID",
        ));
    }
    if host.starts_with('[') || host.ends_with(']') {
        let Some(interior) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(Recusa::entrada_invalida(
                "host inválido: colchetes desbalanceados",
            ));
        };
        if Ipv6Addr::from_str(interior).is_ok() {
            return Ok(());
        }
        return Err(Recusa::entrada_invalida(
            "host inválido: colchetes só são permitidos para endereço IPv6 literal",
        ));
    }
    if host.contains('[') || host.contains(']') {
        return Err(Recusa::entrada_invalida(
            "host inválido: colchetes em posição inválida",
        ));
    }
    let tinha_ponto_final = host.ends_with('.');
    let sem_ponto_final = host.strip_suffix('.').unwrap_or(host);
    if sem_ponto_final.is_empty() {
        return Err(Recusa::entrada_invalida("host vazio"));
    }
    if IpAddr::from_str(sem_ponto_final).is_ok() {
        if tinha_ponto_final {
            return Err(Recusa::entrada_invalida(
                "host inválido: endereço IP literal não pode terminar com ponto",
            ));
        }
        return Ok(());
    }
    if parece_ipv4_obscuro(sem_ponto_final) {
        return Err(Recusa::entrada_invalida(
            "host inválido: formato IPv4 octal, hexadecimal ou inteiro é proibido",
        ));
    }
    for rotulo in sem_ponto_final.split('.') {
        if rotulo.is_empty()
            || rotulo.len() > 63
            || rotulo.starts_with('-')
            || rotulo.ends_with('-')
            || !rotulo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Recusa::entrada_invalida(format!(
                "rótulo DNS inválido em host: {rotulo}"
            )));
        }
    }
    Ok(())
}

/// Detecta representações obscuras de IPv4 usadas em bypass SSRF (`0177.0.0.1`, `0x7f000001`,
/// `2130706433`, `127.1`).
pub fn parece_ipv4_obscuro(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() {
        return false;
    }
    // Inteiro puro decimal ou hex (ex.: 2130706433, 0x7f000001)
    if h.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = h.strip_prefix("0x").or_else(|| h.strip_prefix("0X"))
        && !hex.is_empty()
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    let partes: Vec<&str> = h.split('.').collect();
    if (2..=4).contains(&partes.len()) {
        let todas_numericas = partes.iter().all(|p| {
            if p.is_empty() {
                return false;
            }
            if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                p.bytes().all(|b| b.is_ascii_digit())
            }
        });
        if todas_numericas {
            // Qualquer forma com menos de 4 octetos, prefixo hex ou zero à esquerda (octal)
            let tem_octal_ou_hex = partes.iter().any(|p| {
                p.starts_with("0x") || p.starts_with("0X") || (p.len() > 1 && p.starts_with('0'))
            });
            if partes.len() < 4 || tem_octal_ou_hex {
                return true;
            }
        }
    }
    false
}

/// Valida `hostname_access` para `cloudflared_access`: FQDN estrito, sem `-` inicial,
/// sem IP literal (`IpAddr::from_str().is_err()`), TLD contendo ao menos uma letra ASCII
/// (RFC 3696 / `C13-07.2(c)`), sem hosts internos (`.local`/`.internal`/`.localhost`/`.home.arpa`)
/// nem hosts de metadados de nuvem (`C13-07.2(d)`).
pub fn validar_hostname_access(hostname: &str) -> Result<(), Recusa> {
    if !(3..=253).contains(&hostname.len())
        || hostname.starts_with('-')
        || contem_controle_ou_espaco(hostname)
        || hostname.contains('%')
        || !hostname.contains('.')
    {
        return Err(Recusa::entrada_invalida(
            "hostname_access inválido: exige FQDN válido sem '-' inicial ou controles",
        ));
    }
    let limpo = hostname.strip_suffix('.').unwrap_or(hostname);
    if IpAddr::from_str(limpo).is_ok() || parece_ipv4_obscuro(limpo) {
        return Err(Recusa::entrada_invalida(
            "hostname_access não aceita endereço IP literal",
        ));
    }
    let rotulos: Vec<&str> = limpo.split('.').collect();
    if rotulos.len() < 2 {
        return Err(Recusa::entrada_invalida(
            "hostname_access exige ao menos dois rótulos DNS",
        ));
    }
    for rotulo in &rotulos {
        if rotulo.is_empty()
            || rotulo.len() > 63
            || rotulo.starts_with('-')
            || rotulo.ends_with('-')
            || !rotulo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Recusa::entrada_invalida(format!(
                "rótulo inválido em hostname_access: {rotulo}"
            )));
        }
    }
    if let Some(tld) = rotulos.last()
        && !tld.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return Err(Recusa::entrada_invalida(
            "hostname_access exige TLD com ao menos uma letra ASCII",
        ));
    }
    if host_interno(limpo) || hostname_metadados_absoluto(limpo) {
        return Err(Recusa::proibido("servidor.destino_bloqueado_ssrf"));
    }
    Ok(())
}

pub fn validar_porta(porta: u16) -> Result<(), Recusa> {
    if porta == 0 {
        return Err(Recusa::entrada_invalida("porta deve estar em 1..=65535"));
    }
    Ok(())
}

pub fn validar_usuario_remoto(usuario: &str) -> Result<(), Recusa> {
    if usuario.is_empty()
        || usuario.len() > 64
        || usuario.starts_with('-')
        || contem_controle_ou_espaco(usuario)
    {
        return Err(Recusa::entrada_invalida(
            "usuario_remoto inválido: 1..=64 bytes sem '-' inicial, espaços ou controles",
        ));
    }
    Ok(())
}

/// Valida impressão digital SSH em formato OpenSSH (`"SHA256:"` + 43 caracteres base64 = 50 chars).
pub fn validar_host_key_sha256(fp: &str) -> Result<(), Recusa> {
    let Some(resto) = fp.strip_prefix("SHA256:") else {
        return Err(Recusa::entrada_invalida(
            "impressao_digital_sha256 deve começar com 'SHA256:'",
        ));
    };
    if fp.len() != 50
        || resto.len() != 43
        || !resto
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err(Recusa::entrada_invalida(
            "impressao_digital_sha256 inválida: esperado exatamente 50 caracteres OpenSSH SHA256:<43-b64>",
        ));
    }
    Ok(())
}

pub fn validar_algoritmo_host_key(alg: &str, permitir_rsa_sha2: bool) -> Result<(), Recusa> {
    let permitido = match alg {
        "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => true,
        "rsa-sha2-256" | "rsa-sha2-512" => permitir_rsa_sha2,
        _ => false,
    };
    if !permitido {
        return Err(Recusa::nova(422, "servidor.algoritmo_inseguro"));
    }
    Ok(())
}

pub fn validar_pasta_absoluta(pasta: &str) -> Result<(), Recusa> {
    if !pasta.starts_with('/')
        || pasta.len() > 4096
        || pasta.contains("..")
        || pasta.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Recusa::entrada_invalida(
            "caminho absoluto inválido: deve iniciar com '/', sem '..' e sem controles",
        ));
    }
    Ok(())
}

pub fn validar_intervalo_sonda(intervalo_s: i64) -> Result<(), Recusa> {
    if intervalo_s != 0 && intervalo_s < MIN_INTERVALO_SONDA_OPTIN_S {
        return Err(Recusa::entrada_invalida(
            "intervalo_sonda_s deve ser 0 (desligado) ou >= 120 segundos",
        ));
    }
    Ok(())
}

pub fn validar_dimensoes_terminal(cols: u16, rows: u16) -> Result<(), Recusa> {
    if !(20..=500).contains(&cols) || !(5..=200).contains(&rows) {
        return Err(Recusa::entrada_invalida(
            "dimensões do terminal fora da faixa (cols 20..=500, rows 5..=200)",
        ));
    }
    Ok(())
}

pub fn validar_ttl_tunel(ttl_s: i64) -> Result<(), Recusa> {
    if !(MIN_TTL_TUNEL_S..=MAX_TTL_TUNEL_S).contains(&ttl_s) {
        return Err(Recusa::entrada_invalida(
            "ttl_s deve estar entre 60 e 3600 segundos",
        ));
    }
    Ok(())
}

/// Valida elegibilidade de uma chave pré-existente do Cofre (`C13-14.2` / Achado #11).
pub fn validar_cofre_existente(tipo_valor: &str, escopo: &str) -> Result<(), Recusa> {
    if tipo_valor != "secreto_local" || !matches!(escopo, "time" | "restrito") {
        return Err(Recusa::nova(422, "servidor.chave_cofre_incompativel"));
    }
    Ok(())
}

/// Valida chave pública OpenSSH (tamanho `20..=4096` e bloqueio case-insensitive de material privado).
pub fn validar_chave_publica_openssh(chave_publica: &str) -> Result<(), Recusa> {
    if !(20..=4096).contains(&chave_publica.len())
        || chave_publica.to_ascii_uppercase().contains("PRIVATE KEY")
    {
        return Err(Recusa::entrada_invalida(
            "chave_publica_openssh inválida ou contendo material privado",
        ));
    }
    Ok(())
}

/// Valida `cf_access_token_cofre_id` (referência opaca a um item de `chaves_cofre`).
pub fn validar_cf_access_token_cofre_id(id: &str) -> Result<(), Recusa> {
    if id.is_empty() || id.len() > 128 || contem_controle_ou_espaco(id) {
        return Err(Recusa::entrada_invalida(
            "cf_access_token_cofre_id inválido: 1..=128 bytes sem espaços ou controles",
        ));
    }
    Ok(())
}

/// Valida coerência de transporte (`direto` / `cloudflared_access` / `proxy_jump` / `no_ponte`),
/// compartilhada entre `POST /servidores` e `PATCH /servidores/{id}` (`C13-07`, Achado #7).
pub fn validar_coerencia_transporte(
    servidor_id: &str,
    transporte: ModoTransporte,
    bastion_id: Option<&str>,
    no_ponte_id: Option<&str>,
    hostname_access: Option<&str>,
    cf_access_token_cofre_id: Option<&str>,
    permitir_no_ponte: bool,
) -> Result<(), Recusa> {
    if transporte != ModoTransporte::CloudflaredAccess && cf_access_token_cofre_id.is_some() {
        return Err(Recusa::entrada_invalida(
            "servidor.cf_access_token_so_cloudflared",
        ));
    }
    match transporte {
        ModoTransporte::Direto => {
            if bastion_id.is_some() || no_ponte_id.is_some() || hostname_access.is_some() {
                return Err(Recusa::entrada_invalida(
                    "transporte direto não aceita bastion_id, no_ponte_id ou hostname_access",
                ));
            }
        }
        ModoTransporte::CloudflaredAccess => {
            if bastion_id.is_some() || no_ponte_id.is_some() {
                return Err(Recusa::entrada_invalida(
                    "cloudflared_access não aceita bastion_id ou no_ponte_id",
                ));
            }
            let Some(hostname) = hostname_access else {
                return Err(Recusa::entrada_invalida(
                    "cloudflared_access exige hostname_access",
                ));
            };
            validar_hostname_access(hostname)?;
            if let Some(cf_id) = cf_access_token_cofre_id {
                validar_cf_access_token_cofre_id(cf_id)?;
            }
        }
        ModoTransporte::ProxyJump => {
            if no_ponte_id.is_some() || hostname_access.is_some() {
                return Err(Recusa::entrada_invalida(
                    "proxy_jump não aceita no_ponte_id ou hostname_access",
                ));
            }
            let Some(bastion) = bastion_id else {
                return Err(Recusa::entrada_invalida("proxy_jump exige bastion_id"));
            };
            if bastion == servidor_id {
                return Err(Recusa::conflito("servidor.salto_invalido"));
            }
            validar_id_prefixado(bastion, "srv_", 8)?;
        }
        ModoTransporte::NoPonte => {
            if !permitir_no_ponte {
                return Err(Recusa::nova(
                    501,
                    "servidor.transporte_indisponivel_no_contrato",
                ));
            }
            if bastion_id.is_some() || hostname_access.is_some() {
                return Err(Recusa::entrada_invalida(
                    "no_ponte não aceita bastion_id ou hostname_access",
                ));
            }
            if no_ponte_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err(Recusa::entrada_invalida("no_ponte exige no_ponte_id"));
            }
        }
    }
    Ok(())
}

/// Valida integralmente a entrada de `POST /api/v1/servidores` (`C13-12.2`, `C13-07`, §14.1).
pub fn validar_cadastro_servidor(
    input: &CadastroServidorInput,
    permitir_no_ponte: bool,
) -> Result<(), Recusa> {
    // Fluxo limpo em 2 passos: pin inline é proibido no POST /servidores
    if input.impressao_digital_sha256.is_some() || input.host_key_algoritmo.is_some() {
        return Err(Recusa::entrada_invalida("servidor.pin_inline_proibido"));
    }
    validar_id_prefixado(&input.id, "srv_", 8)?;
    validar_slug(&input.slug)?;
    validar_nome(&input.nome)?;
    if input.descricao.len() > 300 {
        return Err(Recusa::entrada_invalida("descricao excede 300 bytes"));
    }
    validar_host_sintaxe(&input.host)?;
    validar_porta(input.porta)?;
    validar_usuario_remoto(&input.usuario_remoto)?;
    validar_pasta_absoluta(&input.pasta_padrao)?;
    validar_intervalo_sonda(input.intervalo_sonda_s)?;

    if input.permitir_loopback && !input.permitir_destino_privado {
        return Err(Recusa::entrada_invalida(
            "permitir_loopback exige permitir_destino_privado = true",
        ));
    }
    validar_chave_publica_openssh(&input.chave_publica_openssh)?;
    if input.chave_cofre_id.trim().is_empty() {
        return Err(Recusa::entrada_invalida("chave_cofre_id obrigatório"));
    }

    validar_coerencia_transporte(
        &input.id,
        input.transporte,
        input.bastion_id.as_deref(),
        input.no_ponte_id.as_deref(),
        input.hostname_access.as_deref(),
        input.cf_access_token_cofre_id.as_deref(),
        permitir_no_ponte,
    )?;
    if input
        .cf_access_token_cofre_id
        .as_deref()
        .is_some_and(|cf_id| cf_id == input.chave_cofre_id)
    {
        return Err(Recusa::nova(422, "servidor.cf_access_token_invalido"));
    }

    for p in &input.pastas_permitidas {
        validar_pasta_absoluta(p)?;
    }
    for regra in &input.tuneis_destinos_permitidos {
        let _ = parsear_regra_destino_tunel(regra)?;
    }
    Ok(())
}
