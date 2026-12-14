//! Fio do `ajudante` (fatia C0): o que volta pelo UDS e a consulta de estado.
//!
//! O pedido é o envelope de `protocolo.rs` (`C3-29.1`), sem mudança. Este módulo acrescenta só o
//! que o caderno deixa em aberto e os dois lados (o binário `nucleo-ajudante` e o cliente do
//! `servico`) precisam ler do mesmo jeito:
//!
//! - **Quadro:** um JSON UTF-8 compacto terminado por `\n`, **um quadro por conexão** (pedido, uma
//!   resposta, fecha). O `serde_json` compacto nunca põe `\n` cru dentro do texto, então o `\n`
//!   delimita sem ambiguidade. Pedido `<= 64 KiB` sem o `\n` (`C3-29.1`); resposta `<= 1 MiB`
//!   (`conexoes` vai até `2.000` linhas, `C11-36.3`).
//! - **Consulta de estado** (`{"v":1,"consulta":"estado"}`): fora das `15` operações, não toca o
//!   sistema; devolve a versão do binário e a lista de operações ligadas, para a rota
//!   `GET /api/v1/config/ajudante/estado` (`C3-33`). Não grava trilha.
//! - **Resposta tipada:** `estado`, `concluida`, `recusada`, `falhou` ou `nao_implementada`. Erro
//!   só por `codigo` (`[a-z][a-z0-9_]*.[a-z0-9_.]+`), nunca a mensagem do validador nem a saída de
//!   um comando: a mensagem do `serde` repete pedaços do pedido, e a saída do `nft` não é dado
//!   que o `servico` deva repassar.
//! - **Dados das leituras:** estruturas fechadas (`deny_unknown_fields`), com nomes vindos do
//!   kernel filtrados por [`nome_rede_seguro`] dos dois lados.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::erro::ErroProtocolo;
use crate::protocolo::{
    MAX_QUADRO_AJUDANTE_BYTES, RequisicaoAjudante, VERSAO_PROTOCOLO_AJUDANTE,
    parsear_quadro_ajudante,
};
use crate::unidade_plugin_n3::{
    TETO_CPU_N3_PCT, TETO_MEMORIA_N3_MB, TETO_TAREFAS_N3, eh_unidade_n3,
};
use crate::validadores::GRUPOS_SO_PRIVILEGIADOS;

/// Fim de quadro no UDS do `ajudante`.
pub const FIM_DE_QUADRO: u8 = b'\n';
/// Teto da resposta do `ajudante`, sem o `\n`.
pub const MAX_RESPOSTA_AJUDANTE_BYTES: usize = 1024 * 1024;
/// Teto de linhas em `rede_ler` `conexoes` (`C11-36.3`).
pub const MAX_CONEXOES_REDE: usize = 2_000;
/// Teto de portas em `rede_ler` `exposicao`.
pub const MAX_PORTAS_EXPOSTAS: usize = 2_000;
/// Teto de contadores em `rede_ler` `contadores`.
pub const MAX_CONTADORES_REDE: usize = 512;
/// Teto de cadeias e de conjuntos em `rede_ler` `estado`.
pub const MAX_CADEIAS_OU_CONJUNTOS: usize = 256;
/// Teto de `codigo` de erro no fio.
pub const MAX_CODIGO_BYTES: usize = 96;
/// Teto de nome vindo do kernel (cadeia, conjunto, contador, interface).
pub const MAX_NOME_REDE_BYTES: usize = 64;

// =========================================================================
// Consulta de estado
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoConsultaAjudante {
    Estado,
}

/// Consulta fora das `15` operações: sem efeito, sem trilha.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsultaAjudante {
    pub v: u8,
    pub consulta: TipoConsultaAjudante,
}

impl ConsultaAjudante {
    pub const fn estado() -> Self {
        Self {
            v: VERSAO_PROTOCOLO_AJUDANTE,
            consulta: TipoConsultaAjudante::Estado,
        }
    }
}

/// O que chegou num quadro: consulta de estado ou uma das `15` operações (já com o parse estrito
/// de [`parsear_quadro_ajudante`]). As duas formas são disjuntas: os dois lados recusam campo
/// desconhecido e a consulta não tem nenhum dos campos obrigatórios do envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuadroAjudante {
    Consulta(ConsultaAjudante),
    Requisicao(Box<RequisicaoAjudante>),
}

/// Classifica um quadro sem o `\n` final.
pub fn classificar_quadro_ajudante(quadro: &[u8]) -> Result<QuadroAjudante, ErroProtocolo> {
    // Consulta tem menos de 64 bytes; quadro maior nem tenta (e o teto de 64 KiB vem do parse
    // estrito logo abaixo).
    if quadro.len() <= 64
        && let Ok(c) = serde_json::from_slice::<ConsultaAjudante>(quadro)
    {
        if c.v != VERSAO_PROTOCOLO_AJUDANTE {
            return Err(ErroProtocolo::invalido(
                "ajudante.versao_protocolo_invalida",
                "Versão do protocolo do ajudante deve ser 1.",
            )
            .com_regra("C3-29.1"));
        }
        return Ok(QuadroAjudante::Consulta(c));
    }
    parsear_quadro_ajudante(quadro).map(|r| QuadroAjudante::Requisicao(Box::new(r)))
}

// =========================================================================
// Código de erro
// =========================================================================

/// Código de erro no fio: `familia.detalhe`, ASCII minúsculo, `<= 96` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CodigoAjudante(String);

/// Código usado quando o código de origem não passa na forma (nunca deveria acontecer: os
/// códigos do protocolo são literais).
pub const CODIGO_RECUSA_GENERICA: &str = "ajudante.requisicao_recusada";

impl CodigoAjudante {
    pub fn novo(codigo: &str) -> Option<Self> {
        codigo_valido(codigo).then(|| Self(codigo.to_owned()))
    }

    /// Código da recusa, ou [`CODIGO_RECUSA_GENERICA`] se o original não tiver a forma.
    pub fn de_recusa(codigo: &str) -> Self {
        Self::novo(codigo).unwrap_or_else(|| Self(CODIGO_RECUSA_GENERICA.to_owned()))
    }

    pub fn como_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CodigoAjudante {
    type Error = &'static str;
    fn try_from(v: String) -> Result<Self, Self::Error> {
        if codigo_valido(&v) {
            Ok(Self(v))
        } else {
            Err("codigo fora da forma familia.detalhe")
        }
    }
}

impl From<CodigoAjudante> for String {
    fn from(c: CodigoAjudante) -> Self {
        c.0
    }
}

fn codigo_valido(c: &str) -> bool {
    let b = c.as_bytes();
    let Some(ponto) = c.find('.') else {
        return false;
    };
    !b.is_empty()
        && b.len() <= MAX_CODIGO_BYTES
        && b[0].is_ascii_lowercase()
        && ponto + 1 < b.len()
        && b.iter()
            .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'_' || *x == b'.')
}

// =========================================================================
// Resposta
// =========================================================================

/// Operação ligada no binário, com os modos (ou escopos) aceitos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperacaoDisponivel {
    pub verbo: String,
    pub modos: Vec<String>,
}

/// Resposta do `ajudante`: exatamente uma por conexão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case", deny_unknown_fields)]
pub enum RespostaAjudante {
    /// Resposta à [`ConsultaAjudante`].
    Estado {
        v: u8,
        versao: String,
        operacoes: Vec<OperacaoDisponivel>,
    },
    Concluida {
        v: u8,
        id_operacao: String,
        duracao_ms: u64,
        dados: DadosOperacao,
    },
    /// Recusa antes de executar (quadro, esquema, matriz de origens, parâmetros). Sem
    /// `id_operacao` quando o quadro nem chegou a ser lido.
    Recusada {
        v: u8,
        id_operacao: Option<String>,
        codigo: CodigoAjudante,
    },
    /// Falha ao executar uma operação ligada (comando ausente, prazo, saída fora da forma).
    Falhou {
        v: u8,
        id_operacao: String,
        duracao_ms: u64,
        codigo: CodigoAjudante,
    },
    /// Operação das `15` que passou na validação mas não está ligada neste binário.
    NaoImplementada {
        v: u8,
        id_operacao: String,
        verbo: String,
    },
}

/// Dados de uma operação de leitura concluída.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "tipo",
    content = "valor",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum DadosOperacao {
    RedeEstado(EstadoRede),
    RedeContadores(ContadoresRede),
    RedeConexoes(ConexoesRede),
    RedeExposicao(ExposicaoRede),
    Isolamento(IsolamentoVerificado),
    /// `app_unidade_gerir` de unidade de plugin de nível 3 (`pl…`, F4).
    AppN3(AppN3Gerido),
}

/// O que o ajudante fez com uma unidade de plugin de nível 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppN3Gerido {
    pub unidade: String,
    /// `publicar`, `reiniciar`, `parar` ou `remover`.
    pub modo: String,
    /// Resumo do pacote conferido e copiado (só ao publicar/reiniciar).
    pub resumo_sha256: Option<String>,
    /// Recursos efetivos depois da poda pelos tetos do ajudante.
    pub memoria_mb: Option<u32>,
    pub cpu_pct: Option<u16>,
    pub tarefas: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstadoRede {
    /// `inet orq_rede` existe (`C11-37.1`: a única tabela que o `ajudante` toca).
    pub tabela_orq_presente: bool,
    pub cadeias: Vec<CadeiaRede>,
    pub conjuntos: Vec<ConjuntoRede>,
    pub regras_total: u32,
    /// Interface da rota padrão IPv4 (`/proc/net/route`), quando houver.
    pub rota_padrao_v4: Option<String>,
    /// Alguma cadeia ou conjunto passou de [`MAX_CADEIAS_OU_CONJUNTOS`], ou `/proc/net/route`
    /// passou do teto de leitura: a lista veio cortada.
    pub truncado: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CadeiaRede {
    pub nome: String,
    pub gancho: Option<String>,
    pub politica: Option<String>,
    pub regras: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConjuntoRede {
    pub nome: String,
    pub elementos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContadoresRede {
    pub tabela_orq_presente: bool,
    pub itens: Vec<ContadorRede>,
    pub truncado: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContadorRede {
    /// Comentário `orq:` da regra, nome do contador nomeado ou `<cadeia>#<handle>`.
    pub nome: String,
    pub pacotes: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocoloRede {
    Tcp,
    Udp,
}

/// Estado da conexão como o kernel o numera em `/proc/net/tcp` (`include/net/tcp_states.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoConexaoRede {
    Estabelecida,
    SynEnviado,
    SynRecebido,
    FinWait1,
    FinWait2,
    TimeWait,
    Fechada,
    CloseWait,
    LastAck,
    Escuta,
    Fechando,
    Outro,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConexoesRede {
    pub itens: Vec<ConexaoRede>,
    pub truncado: bool,
}

/// Uma conexão: sem PID, sem linha de comando, sem ambiente, sem `uid` (`C11-36.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConexaoRede {
    pub proto: ProtocoloRede,
    pub local_porta: u16,
    pub remoto: IpAddr,
    pub remoto_porta: u16,
    pub estado: EstadoConexaoRede,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlcanceEscuta {
    /// `0.0.0.0` ou `::`: todas as interfaces.
    Todas,
    /// Um endereço que não é de laço.
    Endereco,
    /// `127.0.0.0/8` ou `::1`.
    Laco,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposicaoRede {
    pub itens: Vec<PortaEscutando>,
    pub truncado: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortaEscutando {
    pub proto: ProtocoloRede,
    pub endereco: IpAddr,
    pub porta: u16,
    pub alcance: AlcanceEscuta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoHidepid {
    /// `hidepid=2` ou `hidepid=invisible` (`C3-30.2`).
    Ativo,
    /// `hidepid=1` ou `noaccess`: esconde o conteúdo, não a existência.
    Parcial,
    Inativo,
    /// `/proc` não achado na tabela de montagens.
    Desconhecido,
}

/// Resultado de `isolamento_conferir { modo: "verificar" }` (`C3-29.3.8`, `C3-30.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolamentoVerificado {
    pub hidepid: EstadoHidepid,
    /// `gid=` na montagem do `/proc` (grupo que ainda vê tudo).
    pub hidepid_com_gid: bool,
    /// A conta do `uid_servico_autorizado` existe em `/etc/passwd`.
    pub servico_conta_encontrada: bool,
    /// Grupos de [`GRUPOS_SO_PRIVILEGIADOS`] em que a conta do `servico` está (deve ser vazio).
    pub servico_grupos_privilegiados: Vec<String>,
    /// Arquivo de configuração do `ajudante`: regular, do dono do processo, sem bit de grupo nem
    /// de outros (`C3-28.3`).
    pub config_conforme: bool,
    /// Soquete `0600` ou `0660` do dono do processo, grupo do `servico` (`C3-28.2`).
    pub soquete_conforme: bool,
    /// Diretório do soquete `0710` do dono do processo, grupo do `servico` (`C3-28.2`).
    pub diretorio_soquete_conforme: bool,
}

// =========================================================================
// Conferência dos textos que vêm de fora
// =========================================================================

/// Nome vindo do kernel que pode seguir no fio: `[A-Za-z0-9_.:@#-]`, `1..=64` bytes.
pub fn nome_rede_seguro(nome: &str) -> bool {
    !nome.is_empty()
        && nome.len() <= MAX_NOME_REDE_BYTES
        && nome.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'@' | b'#' | b'-')
        })
}

fn verbo_ou_modo_seguro(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

fn versao_segura(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

fn id_operacao_seguro(id: &str) -> bool {
    (16..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Erro de leitura do fio, pequeno e sem texto de fora.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroFioAjudante {
    GrandeDemais,
    Utf8,
    Esquema,
    /// Esquema certo, conteúdo fora da forma (nome, versão, teto de itens).
    Conteudo,
}

impl RespostaAjudante {
    /// Confere versão, tetos e cada texto. Os dois lados chamam: o `ajudante` antes de mandar
    /// (não manda o que o `servico` recusaria) e o `servico` depois de ler.
    pub fn conferir(&self) -> Result<(), ErroFioAjudante> {
        let ok = match self {
            Self::Estado {
                v,
                versao,
                operacoes,
            } => {
                *v == VERSAO_PROTOCOLO_AJUDANTE
                    && versao_segura(versao)
                    && operacoes.len() <= 32
                    && operacoes.iter().all(|o| {
                        verbo_ou_modo_seguro(&o.verbo)
                            && o.modos.len() <= 8
                            && o.modos.iter().all(|m| verbo_ou_modo_seguro(m))
                    })
            }
            Self::Concluida {
                v,
                id_operacao,
                dados,
                ..
            } => {
                *v == VERSAO_PROTOCOLO_AJUDANTE
                    && id_operacao_seguro(id_operacao)
                    && dados.conferir()
            }
            Self::Recusada { v, id_operacao, .. } => {
                *v == VERSAO_PROTOCOLO_AJUDANTE
                    && id_operacao.as_deref().is_none_or(id_operacao_seguro)
            }
            Self::Falhou { v, id_operacao, .. } => {
                *v == VERSAO_PROTOCOLO_AJUDANTE && id_operacao_seguro(id_operacao)
            }
            Self::NaoImplementada {
                v,
                id_operacao,
                verbo,
            } => {
                *v == VERSAO_PROTOCOLO_AJUDANTE
                    && id_operacao_seguro(id_operacao)
                    && verbo_ou_modo_seguro(verbo)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(ErroFioAjudante::Conteudo)
        }
    }

    /// `id_operacao` da resposta, quando houver.
    pub fn id_operacao(&self) -> Option<&str> {
        match self {
            Self::Estado { .. } => None,
            Self::Concluida { id_operacao, .. }
            | Self::Falhou { id_operacao, .. }
            | Self::NaoImplementada { id_operacao, .. } => Some(id_operacao),
            Self::Recusada { id_operacao, .. } => id_operacao.as_deref(),
        }
    }
}

impl DadosOperacao {
    fn conferir(&self) -> bool {
        match self {
            Self::RedeEstado(e) => {
                e.cadeias.len() <= MAX_CADEIAS_OU_CONJUNTOS
                    && e.conjuntos.len() <= MAX_CADEIAS_OU_CONJUNTOS
                    && e.cadeias.iter().all(|c| {
                        nome_rede_seguro(&c.nome)
                            && c.gancho.as_deref().is_none_or(nome_rede_seguro)
                            && c.politica.as_deref().is_none_or(nome_rede_seguro)
                    })
                    && e.conjuntos.iter().all(|c| nome_rede_seguro(&c.nome))
                    && e.rota_padrao_v4.as_deref().is_none_or(nome_rede_seguro)
            }
            Self::RedeContadores(c) => {
                c.itens.len() <= MAX_CONTADORES_REDE
                    && c.itens.iter().all(|i| nome_rede_seguro(&i.nome))
            }
            Self::RedeConexoes(c) => c.itens.len() <= MAX_CONEXOES_REDE,
            Self::RedeExposicao(e) => e.itens.len() <= MAX_PORTAS_EXPOSTAS,
            Self::Isolamento(i) => {
                i.servico_grupos_privilegiados.len() <= GRUPOS_SO_PRIVILEGIADOS.len()
                    && i.servico_grupos_privilegiados
                        .iter()
                        .all(|g| GRUPOS_SO_PRIVILEGIADOS.contains(&g.as_str()))
            }
            // F4: unidade `pl` + 30 hex; `publicar`/`reiniciar` trazem o resumo (64 hex
            // minúsculos) e os três recursos já podados, de 1 até o teto fixo; `parar`/`remover`
            // não trazem nada disso. Qualquer outro modo é recusado.
            Self::AppN3(a) => {
                let recursos = (a.memoria_mb, a.cpu_pct, a.tarefas);
                eh_unidade_n3(&a.unidade)
                    && match a.modo.as_str() {
                        "publicar" | "reiniciar" => {
                            a.resumo_sha256.as_deref().is_some_and(|r| {
                                r.len() == 64
                                    && r.bytes()
                                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                            }) && matches!(
                                recursos,
                                (Some(m), Some(c), Some(t))
                                    if (1..=TETO_MEMORIA_N3_MB).contains(&m)
                                        && (1..=TETO_CPU_N3_PCT).contains(&c)
                                        && (1..=TETO_TAREFAS_N3).contains(&t)
                            )
                        }
                        "parar" | "remover" => {
                            a.resumo_sha256.is_none() && recursos == (None, None, None)
                        }
                        _ => false,
                    }
            }
        }
    }
}

// =========================================================================
// Serialização dos quadros
// =========================================================================

fn com_fim(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes.push(FIM_DE_QUADRO);
    bytes
}

/// Quadro de pedido pronto para o UDS (`<= 64 KiB` + `\n`).
pub fn quadro_de_requisicao(req: &RequisicaoAjudante) -> Result<Vec<u8>, ErroFioAjudante> {
    let bytes = serde_json::to_vec(req).map_err(|_| ErroFioAjudante::Esquema)?;
    if bytes.len() > MAX_QUADRO_AJUDANTE_BYTES {
        return Err(ErroFioAjudante::GrandeDemais);
    }
    Ok(com_fim(bytes))
}

/// Quadro da consulta de estado.
pub fn quadro_de_consulta_estado() -> Result<Vec<u8>, ErroFioAjudante> {
    serde_json::to_vec(&ConsultaAjudante::estado())
        .map(com_fim)
        .map_err(|_| ErroFioAjudante::Esquema)
}

/// Quadro de resposta (`<= 1 MiB` + `\n`), conferido antes de sair.
pub fn quadro_de_resposta(r: &RespostaAjudante) -> Result<Vec<u8>, ErroFioAjudante> {
    r.conferir()?;
    let bytes = serde_json::to_vec(r).map_err(|_| ErroFioAjudante::Esquema)?;
    if bytes.len() > MAX_RESPOSTA_AJUDANTE_BYTES {
        return Err(ErroFioAjudante::GrandeDemais);
    }
    Ok(com_fim(bytes))
}

/// Lê uma resposta sem o `\n` final: teto, UTF-8, esquema estrito e [`RespostaAjudante::conferir`].
pub fn ler_resposta_ajudante(quadro: &[u8]) -> Result<RespostaAjudante, ErroFioAjudante> {
    if quadro.len() > MAX_RESPOSTA_AJUDANTE_BYTES {
        return Err(ErroFioAjudante::GrandeDemais);
    }
    let texto = std::str::from_utf8(quadro).map_err(|_| ErroFioAjudante::Utf8)?;
    let r: RespostaAjudante = serde_json::from_str(texto).map_err(|_| ErroFioAjudante::Esquema)?;
    r.conferir()?;
    Ok(r)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn codigo_so_na_forma() {
        assert!(CodigoAjudante::novo("ajudante.esquema_invalido").is_some());
        assert!(CodigoAjudante::novo("rede.nft_indisponivel").is_some());
        assert!(CodigoAjudante::novo("semponto").is_none());
        assert!(CodigoAjudante::novo("ajudante.").is_none());
        assert!(CodigoAjudante::novo("Ajudante.x").is_none());
        assert!(CodigoAjudante::novo("ajudante.x y").is_none());
        assert!(CodigoAjudante::novo(&format!("a.{}", "b".repeat(200))).is_none());
        assert_eq!(
            CodigoAjudante::de_recusa("lixo com espaço").como_str(),
            CODIGO_RECUSA_GENERICA
        );
    }

    #[test]
    fn consulta_e_requisicao_sao_disjuntas() {
        let q = br#"{"v":1,"consulta":"estado"}"#;
        assert!(matches!(
            classificar_quadro_ajudante(q),
            Ok(QuadroAjudante::Consulta(_))
        ));
        let extra = br#"{"v":1,"consulta":"estado","x":1}"#;
        assert!(classificar_quadro_ajudante(extra).is_err());
        let v2 = br#"{"v":2,"consulta":"estado"}"#;
        assert!(classificar_quadro_ajudante(v2).is_err());
        let req = br#"{"v":1,"id_operacao":"op_0123456789abcdef","origem_autorizacao":"admin_sessao","solicitante_pessoa":"adm","acao":{"tipo":"rede_ler","escopo":"estado"}}"#;
        assert!(matches!(
            classificar_quadro_ajudante(req),
            Ok(QuadroAjudante::Requisicao(_))
        ));
    }

    #[test]
    fn resposta_ida_e_volta_e_conteudo_conferido() {
        let r = RespostaAjudante::Concluida {
            v: 1,
            id_operacao: "op_0123456789abcdef".to_owned(),
            duracao_ms: 3,
            dados: DadosOperacao::RedeEstado(EstadoRede {
                tabela_orq_presente: true,
                cadeias: vec![CadeiaRede {
                    nome: "entrada".to_owned(),
                    gancho: Some("input".to_owned()),
                    politica: Some("accept".to_owned()),
                    regras: 2,
                }],
                conjuntos: vec![],
                regras_total: 2,
                rota_padrao_v4: Some("eth0".to_owned()),
                truncado: false,
            }),
        };
        let q = quadro_de_resposta(&r).unwrap_or_default();
        assert_eq!(q.last(), Some(&FIM_DE_QUADRO));
        let lida = ler_resposta_ajudante(&q[..q.len() - 1]);
        assert_eq!(lida, Ok(r));

        let ruim = RespostaAjudante::Concluida {
            v: 1,
            id_operacao: "op_0123456789abcdef".to_owned(),
            duracao_ms: 0,
            dados: DadosOperacao::RedeContadores(ContadoresRede {
                tabela_orq_presente: true,
                itens: vec![ContadorRede {
                    nome: "orq: com espaço\n".to_owned(),
                    pacotes: 0,
                    bytes: 0,
                }],
                truncado: false,
            }),
        };
        assert_eq!(quadro_de_resposta(&ruim), Err(ErroFioAjudante::Conteudo));
    }

    #[test]
    fn app_n3_conferido_por_modo_nome_resumo_e_tetos() {
        let unidade = format!("pl{}", "0a".repeat(15));
        let publicado = AppN3Gerido {
            unidade: unidade.clone(),
            modo: "publicar".to_owned(),
            resumo_sha256: Some("ab".repeat(32)),
            memoria_mb: Some(TETO_MEMORIA_N3_MB),
            cpu_pct: Some(50),
            tarefas: Some(1),
        };
        let resposta = |a: &AppN3Gerido| RespostaAjudante::Concluida {
            v: 1,
            id_operacao: "op_0123456789abcdef".to_owned(),
            duracao_ms: 1,
            dados: DadosOperacao::AppN3(a.clone()),
        };
        let q = quadro_de_resposta(&resposta(&publicado)).unwrap_or_default();
        assert_eq!(
            ler_resposta_ajudante(&q[..q.len() - 1]),
            Ok(resposta(&publicado))
        );
        let parado = AppN3Gerido {
            unidade: unidade.clone(),
            modo: "parar".to_owned(),
            resumo_sha256: None,
            memoria_mb: None,
            cpu_pct: None,
            tarefas: None,
        };
        assert!(quadro_de_resposta(&resposta(&parado)).is_ok());
        let remover = AppN3Gerido {
            modo: "remover".to_owned(),
            ..parado.clone()
        };
        assert!(quadro_de_resposta(&resposta(&remover)).is_ok());

        let ruins = [
            AppN3Gerido {
                unidade: "orq-app".to_owned(),
                ..publicado.clone()
            },
            AppN3Gerido {
                unidade: format!("pl{}", "0A".repeat(15)),
                ..publicado.clone()
            },
            AppN3Gerido {
                modo: "instalar".to_owned(),
                ..publicado.clone()
            },
            AppN3Gerido {
                resumo_sha256: None,
                ..publicado.clone()
            },
            AppN3Gerido {
                resumo_sha256: Some("AB".repeat(32)),
                ..publicado.clone()
            },
            AppN3Gerido {
                memoria_mb: Some(TETO_MEMORIA_N3_MB + 1),
                ..publicado.clone()
            },
            AppN3Gerido {
                cpu_pct: Some(0),
                ..publicado.clone()
            },
            AppN3Gerido {
                tarefas: Some(TETO_TAREFAS_N3 + 1),
                ..publicado.clone()
            },
            AppN3Gerido {
                tarefas: None,
                ..publicado.clone()
            },
            AppN3Gerido {
                resumo_sha256: Some("ab".repeat(32)),
                ..parado.clone()
            },
            AppN3Gerido {
                memoria_mb: Some(1),
                ..parado.clone()
            },
        ];
        for a in &ruins {
            assert_eq!(
                quadro_de_resposta(&resposta(a)),
                Err(ErroFioAjudante::Conteudo),
                "{a:?}"
            );
        }
    }

    #[test]
    fn resposta_com_campo_a_mais_ou_codigo_fora_da_forma_recusada() {
        let extra = br#"{"resultado":"recusada","v":1,"id_operacao":null,"codigo":"ajudante.x","mensagem":"oi"}"#;
        assert_eq!(ler_resposta_ajudante(extra), Err(ErroFioAjudante::Esquema));
        let codigo = br#"{"resultado":"recusada","v":1,"id_operacao":null,"codigo":"texto livre"}"#;
        assert_eq!(ler_resposta_ajudante(codigo), Err(ErroFioAjudante::Esquema));
        let grupo = br#"{"resultado":"concluida","v":1,"id_operacao":"op_0123456789abcdef","duracao_ms":1,"dados":{"tipo":"isolamento","valor":{"hidepid":"ativo","hidepid_com_gid":false,"servico_conta_encontrada":true,"servico_grupos_privilegiados":["inventado"],"config_conforme":true,"soquete_conforme":true,"diretorio_soquete_conforme":true}}}"#;
        assert_eq!(ler_resposta_ajudante(grupo), Err(ErroFioAjudante::Conteudo));
    }
}
