//! Sessões (seção 5 da especificação): cada sessão é um ator que tem o
//! processo do agente, a fila e os pedidos de permissão.
//!
//! Requisitos: M-12, M-14, M-18..M-29, M-33, M-35..M-39, M-43, M-44, M-49,
//! M-52, M-55..M-58, M-74, M-75, M-77..M-79.
//!
//! Regras de ordem: o fim do turno é gravado antes de o próximo pedido ir
//! ao agente (M-21); todo estado novo é gravado junto com os eventos que o
//! contam, numa transação só.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use motor_acp::cliente::{
    self as acp, Atualizacao, Conexao, Conteudo, Entrada as EntradaAcp, IdRpc,
};
use motor_acp::{MotivoFim, TipoOpcao};
use motor_provedor_interno::classificador::{self, ClassificacaoTurno, EntradaClassificacao};
use motor_provedor_interno::log_sessao::{self, EstadoTetoLog, GerenciadorLogSessao};
use motor_provedor_interno::transporte::{self as transp_int, ConexaoInterna, EntradaInterna};
use motor_provedor_interno::turno::{
    AcaoParada, EfeitoEvento, EfeitoFimRpc, EstadoPersistidoTurno, EventoTemporizador,
    MaquinaTurnoReal,
};
use motor_provedor_interno::uso;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::agentes::{ClasseModo, Entrada as EntradaTabela, TransporteAgente as TransporteTabela};

/// Contrato interno comum de provedor de sessão (`C12-02.3`, `ADR-003`).
///
/// Mantém o restante do motor desacoplado de detalhes de transporte específico:
/// o despacho entre `acp_v1` (`crates/motor-acp/`) e `adaptador_interno`
/// (`crates/motor-provedor-interno/`) é feito exclusivamente por dado da tabela.
pub trait CondutorAgente: Send {
    fn transporte(&self) -> TransporteTabela;
    fn tem_atividade_em_curso(&self) -> bool;
    fn em_turno_real(&self) -> bool;
    fn ferramentas_abertas_qtd(&self) -> usize;
    fn ferramentas_em_segundo_plano_qtd(&self) -> usize;
}
use crate::anfitriao;
use crate::armazenamento::{
    EventoNovo, RegistroComando, Res, RespostaGuardada, Transacao, agora_ms, hora_agora, hora_de,
};
use crate::caminhos;
use crate::contrato::{self, CodigoErro, Erro};
use crate::mudanca;
use crate::nucleo::{self, CredFerramentas, Motor, Resultado, texto};
use crate::padroes;
use crate::processo::{self, AmbienteAgente};
use crate::resumo;
use crate::segredos::tipo_nome;

/// Retrato de uma sessão para entrada em manutenção exclusiva de perfil (C10-08.2).
pub struct InfoManutencaoSessao {
    pub perfil: String,
    pub fechada: bool,
    pub em_turno: bool,
    pub acordada: bool,
    pub suporta_retomada: bool,
}

/// Motivo pelo qual uma sessão não pode ser hibernada durante manutenção de perfil.
pub enum ErroManutencaoSessao {
    EmTurno,
    SemRetomada,
}

/// Mensagens para o ator da sessão.
pub enum Msg {
    Enviar {
        dados: Value,
        chave: Option<String>,
        r: oneshot::Sender<Resultado>,
    },
    Parar {
        r: oneshot::Sender<Resultado>,
    },
    Definir {
        dados: Value,
        r: oneshot::Sender<Resultado>,
    },
    TrocarPerfil {
        dados: Value,
        r: oneshot::Sender<Resultado>,
    },
    SegundoPlano {
        dados: Value,
        r: oneshot::Sender<Resultado>,
    },
    Presenca {
        dados: Value,
        r: oneshot::Sender<Resultado>,
    },
    Fechar {
        r: oneshot::Sender<Resultado>,
    },
    FilaEditar {
        dados: Value,
        chave: Option<String>,
        r: oneshot::Sender<Resultado>,
    },
    FilaTirar {
        dados: Value,
        chave: Option<String>,
        r: oneshot::Sender<Resultado>,
    },
    FilaSoltar {
        /// P-2: `true` quando quem solta é o serviço por conta própria (troca de
        /// conta, fim da espera do limite), e não a pessoa pela tela.
        automatico: bool,
        r: oneshot::Sender<Resultado>,
    },
    FilaPromover {
        dados: Value,
        chave: Option<String>,
        r: oneshot::Sender<Resultado>,
    },
    Responder {
        pedido: String,
        opcao: String,
        quem: Value,
        r: oneshot::Sender<Resultado>,
    },
    ResponderPergunta {
        dados: Value,
        r: oneshot::Sender<Resultado>,
    },
    /// Abriu vaga: tente acordar (M-25).
    Acordar,
    /// Algo mudou fora (degrau do M-72, conexão): tente andar a fila.
    Andar,
    /// M-72: o armazenamento ficou sem espaço. Cancela o turno.
    DiscoCheio,
    /// M-72: o armazenamento voltou a gravar. Grava o que ficou retido.
    DiscoVoltou,
    /// C10-08.2: consulta estado da sessão para entrada em manutenção exclusiva do perfil.
    InspecionarManutencao {
        r: oneshot::Sender<InfoManutencaoSessao>,
    },
    /// C10-08.2: hiberna sessão ociosa elegível pelo caminho do ADR-002 antes de manutenção.
    HibernarParaManutencao {
        r: oneshot::Sender<Result<bool, ErroManutencaoSessao>>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Modo {
    pub classe: ClasseModo,
    pub id: String,
}

impl Serialize for ClasseModo {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.nome())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServidorFerramentas {
    pub nome: String,
    pub url: String,
    pub ferramentas: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemFila {
    pub item: String,
    pub texto: String,
    #[serde(default)]
    pub anexos: Value,
    pub origem: String,
    pub criado_em: String,
    #[serde(default)]
    pub modo: Option<Value>,
    /// CONV-16, 17: prioridade do item na fila (`normal`, `furar_fila`, `entrar_ja`).
    #[serde(default)]
    pub prioridade: contrato::PrioridadeEnvio,
}

/// Prompt já confirmado em `redb` para eventual envio único caso o motor
/// caia entre gravar `turno.inicio` e o anfitrião receber `session/prompt` (ADR-001).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptConfirmado {
    pub turno: String,
    pub blocos: Vec<acp::BlocoPedido>,
    pub meta: Value,
}

/// O que fica gravado de uma sessão.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DadosSessao {
    pub sessao: String,
    pub agente: String,
    pub perfil: String,
    pub tipo_perfil: String,
    pub pasta: String,
    pub modo: Modo,
    pub modelo: Option<String>,
    pub esforco: Option<String>,
    pub estado: String,
    #[serde(default)]
    pub interrompida: bool,
    pub sessao_acp: Option<String>,
    pub fila: Vec<ItemFila>,
    pub fila_parada: bool,
    /// P-2: por que a fila está parada (um dos motivos de [`parada`]). Só a
    /// parada por queda se desfaz sozinha, com o `sessao.enviar` seguinte; as
    /// outras esperam `fila.soltar` ou `fila.promover`. Sessão gravada antes
    /// deste campo não o tem: fila parada sem motivo vale como parada de
    /// propósito e não se solta sozinha.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fila_parada_por: Option<String>,
    pub motivo_espera: Option<String>,
    pub turno: Option<String>,
    pub servidores_ferramentas: Vec<ServidorFerramentas>,
    pub carregar_config_pessoal: bool,
    pub carregar_config_do_projeto: bool,
    pub instrucoes: Option<String>,
    pub ultima_atividade: String,
    pub contexto: Option<Value>,
    pub pid: Option<i32>,
    /// P-22: modo que valia antes de um "permitir sempre" ligar o modo que
    /// aceita edições. Na retomada ou na recarga a sessão volta a ele.
    #[serde(default)]
    pub modo_antes_do_sempre: Option<Modo>,
    /// CONV-16, 17: contador de itens prioritários servidos consecutivamente (anti-starvation).
    #[serde(default)]
    pub furos_consecutivos: u32,
    /// CONV-88: lease de trabalho em 2º plano externo (comando `sessao.segundo_plano`, até 6 h).
    #[serde(default)]
    pub segundo_plano: Option<contrato::EstadoSegundoPlano>,
    /// EP12-07 / C12-08.2: lease de 2º plano interno (comandos promovidos após `prazo_comando_turno_s`),
    /// mantido separado do slot externo para não revogar lease explícito do servidor.
    #[serde(default)]
    pub segundo_plano_interno: Option<contrato::EstadoSegundoPlano>,
    /// EP12-06(b) / C12-04.1: estado mínimo da máquina de turno real persistido no `redb`.
    #[serde(default)]
    pub turno_real: EstadoPersistidoTurno,
    /// C12-11.1: marca persistida garantindo que `aviso` `mensagem_enfileirada_sem_injecao`
    /// saia exatamente uma vez por vida da sessão.
    #[serde(default)]
    pub aviso_fila_emitido: bool,
    /// ADR-001: namespace aleatório do anfitrião persistente vivo desta sessão.
    #[serde(default)]
    pub host_ns: Option<String>,
    /// ADR-001: PID do processo destacado `motor anfitriao` desta sessão.
    #[serde(default)]
    pub pid_anfitriao: Option<i32>,
    /// ADR-001: último `ev_id` do diário do anfitrião já gravado no `redb`.
    #[serde(default)]
    pub ultimo_ev_host: u64,
    /// ADR-001: prompt já confirmado do turno em curso (só para envio único na reconexão).
    #[serde(default)]
    pub turno_prompt: Option<PromptConfirmado>,
    /// M-74: o turno em curso foi cancelado e o agente ainda não parou. A adoção
    /// (ADR-001) repete o cancelamento e o prazo; vale até o próximo turno.
    #[serde(default)]
    pub turno_cancelado: bool,
    /// ADR-002: carimbo de quando a sessão hibernou por ociosidade (limpo ao acordar).
    #[serde(default)]
    pub hibernada_em: Option<String>,
}

/// P-2: motivos da fila parada (`DadosSessao::fila_parada_por`, e
/// `fila.parada_por` no contrato).
pub mod parada {
    /// `sessao.parar` (M-23): a pessoa parou. Só ela solta.
    pub const PESSOA: &str = "pessoa";
    /// Teto de turnos espontâneos seguidos (C12-09.4): freio contra laço.
    pub const LACO: &str = "laco";
    /// O agente caiu, não abriu, ou o motor voltou com um turno aberto
    /// (M-57, M-58): o `sessao.enviar` seguinte retoma a fila.
    pub const QUEDA: &str = "queda";
    /// Anfitrião vivo que este motor não adota (ADR-001, falha fechada).
    pub const ANFITRIAO_VIVO: &str = "anfitriao_vivo";

    /// Quem manda quando a fila já está parada: o motivo mais forte fica. Sem
    /// motivo (sessão antiga) e motivo desconhecido valem como de propósito.
    pub(super) fn forca(motivo: Option<&str>) -> u8 {
        match motivo {
            Some(QUEDA) => 1,
            Some(ANFITRIAO_VIVO) => 2,
            Some(PESSOA) => 4,
            _ => 3,
        }
    }
}

impl DadosSessao {
    /// Para a fila por `motivo`. Com a fila já parada, o motivo mais fraco não
    /// troca o mais forte: o agente que morre depois de um Parar (M-74) não
    /// transforma a parada da pessoa em queda.
    pub fn parar_fila(&mut self, motivo: &str) {
        if self.fila_parada
            && parada::forca(Some(motivo)) < parada::forca(self.fila_parada_por.as_deref())
        {
            return;
        }
        self.fila_parada = true;
        self.fila_parada_por = Some(motivo.to_owned());
    }

    /// Solta a fila (`fila.soltar`, `fila.promover`, ou a retomada da queda).
    pub fn soltar_fila(&mut self) {
        self.fila_parada = false;
        self.fila_parada_por = None;
    }

    /// A fila está parada por queda, e só por ela (P-2).
    pub fn fila_parada_por_queda(&self) -> bool {
        self.fila_parada && self.fila_parada_por.as_deref() == Some(parada::QUEDA)
    }
}

/// P-2: a queda que para a fila deixa uma linha no registro do motor, com a
/// sessão, o código do erro e onde foi. A frase do erro fica de fora: pode
/// trazer texto do agente. Sem linha se a fila já estava parada de propósito.
fn anotar_queda(d: &DadosSessao, codigo: &str, onde: &str) {
    if d.fila_parada_por_queda() {
        eprintln!(
            "motor: fila da sessão {} parada por queda: {codigo} ({onde})",
            d.sessao
        );
    }
}

pub fn fila_para_contrato(s: &Value) -> Value {
    let itens: Vec<Value> = s["fila"]
        .as_array()
        .map(|a| {
            a.iter()
                .enumerate()
                .map(|(i, x)| {
                    let mut v = json!({"item": x["item"], "posicao": i + 1, "texto": x["texto"], "origem": x["origem"], "criado_em": x["criado_em"]});
                    if x["anexos"].as_array().is_some_and(|a| !a.is_empty()) {
                        v["anexos"] = x["anexos"].clone();
                    }
                    if let Some(pr) = x.get("prioridade").and_then(Value::as_str)
                        && pr != "normal"
                    {
                        v["prioridade"] = json!(pr);
                    }
                    v
                })
                .collect()
        })
        .unwrap_or_default();
    let mut f = json!({"parada": s["fila_parada"], "itens": itens});
    // P-2: o motivo só acompanha a fila parada (sessão antiga não o tem).
    if s["fila_parada"] == true && !s["fila_parada_por"].is_null() {
        f["parada_por"] = s["fila_parada_por"].clone();
    }
    if !s["motivo_espera"].is_null() {
        f["motivo_espera"] = s["motivo_espera"].clone();
    }
    f
}

enum TransporteAgente {
    Direto {
        con: Conexao,
        rx: mpsc::UnboundedReceiver<EntradaAcp>,
        filho: tokio::process::Child,
    },
    DiretoInterno {
        con: ConexaoInterna,
        rx: mpsc::UnboundedReceiver<EntradaInterna>,
        filho: tokio::process::Child,
    },
    Anfitriao {
        cliente: anfitriao::ClienteAnfitriao,
        rx: mpsc::UnboundedReceiver<anfitriao::MensagemAnfitriao>,
        pid_anfitriao: i32,
        host_ns: String,
    },
}

#[derive(Clone)]
enum ControleModo {
    Direto(Conexao),
    DiretoInterno(ConexaoInterna),
    Anfitriao(anfitriao::ClienteAnfitriao),
}

fn erro_interno_para_rpc(e: transp_int::ErroRpcInterno) -> acp::ErroRpc {
    acp::ErroRpc {
        codigo: e.codigo,
        mensagem: e.mensagem,
    }
}

fn blocos_para_interno(blocos: &[acp::BlocoPedido]) -> Vec<transp_int::BlocoPedidoInterno> {
    blocos
        .iter()
        .map(|b| match b {
            acp::BlocoPedido::Texto(t) => transp_int::BlocoPedidoInterno::Texto(t.clone()),
            acp::BlocoPedido::Imagem { mime, dados_b64 } => {
                transp_int::BlocoPedidoInterno::Imagem {
                    mime: mime.clone(),
                    dados_b64: dados_b64.clone(),
                }
            }
            acp::BlocoPedido::Arquivo { caminho } => transp_int::BlocoPedidoInterno::Arquivo {
                caminho: caminho.clone(),
            },
        })
        .collect()
}

fn mcp_para_interno(mcp: &[acp::ServidorMcp]) -> Vec<transp_int::ServidorMcpInterno> {
    mcp.iter()
        .map(|s| transp_int::ServidorMcpInterno {
            nome: s.nome.clone(),
            comando: s.comando.clone(),
            args: s.args.clone(),
        })
        .collect()
}

fn anuncio_interno_para_acp(a: transp_int::AnuncioInterno) -> acp::Anuncio {
    acp::Anuncio {
        protocolo: a.protocolo,
        agente: a.agente,
        capacidades: a.capacidades,
        metodos_autenticacao: a.metodos_autenticacao,
        carrega_sessao: a.carrega_sessao,
        retoma_sessao: a.retoma_sessao,
        instrucoes: a.instrucoes,
        resultado: a.resultado,
    }
}

fn sessao_interna_para_acp(s: transp_int::SessaoInterna) -> acp::SessaoAgente {
    acp::SessaoAgente {
        id: s.id,
        modos: s
            .modos
            .into_iter()
            .map(|m| acp::Modo {
                id: m.id,
                nome: m.nome,
                descricao: m.descricao,
            })
            .collect(),
        modo_atual: s.modo_atual,
        opcoes_config: s.opcoes_config,
        modo_por_opcao: s.modo_por_opcao,
    }
}

fn ferramenta_interna_para_acp(f: transp_int::FerramentaInterna) -> acp::Ferramenta {
    acp::Ferramenta {
        chamada: f.chamada,
        nova: f.nova,
        titulo: f.titulo,
        tipo: f.tipo,
        estado: f.estado,
        locais: f
            .locais
            .into_iter()
            .map(|l| acp::Local {
                caminho: l.caminho,
                linha: l.linha,
            })
            .collect(),
        conteudo: f.conteudo.map(|lista| {
            lista
                .into_iter()
                .map(|c| match c {
                    transp_int::ConteudoInterno::Texto(t) => Conteudo::Texto(t),
                    transp_int::ConteudoInterno::Diff {
                        caminho,
                        antigo,
                        novo,
                    } => Conteudo::Diff {
                        caminho,
                        antigo,
                        novo,
                    },
                    transp_int::ConteudoInterno::Terminal(t) => Conteudo::Terminal(t),
                    transp_int::ConteudoInterno::Imagem { mime, tamanho } => {
                        Conteudo::Imagem { mime, tamanho }
                    }
                    transp_int::ConteudoInterno::Outro(v) => Conteudo::Outro(v),
                })
                .collect()
        }),
    }
}

fn atualizacao_interna_para_acp(u: transp_int::AtualizacaoInterna) -> Atualizacao {
    match u {
        transp_int::AtualizacaoInterna::Pedaco {
            de,
            texto,
            mensagem,
        } => Atualizacao::Pedaco {
            de,
            texto,
            mensagem,
        },
        transp_int::AtualizacaoInterna::Ferramenta(f) => {
            Atualizacao::Ferramenta(ferramenta_interna_para_acp(f))
        }
        transp_int::AtualizacaoInterna::Plano(ps) => Atualizacao::Plano(
            ps.into_iter()
                .map(|p| acp::PassoPlano {
                    conteudo: p.conteudo,
                    prioridade: p.prioridade,
                    estado: p.estado,
                })
                .collect(),
        ),
        transp_int::AtualizacaoInterna::ModoAtual(m) => Atualizacao::ModoAtual(m),
        transp_int::AtualizacaoInterna::Comandos(c) => Atualizacao::Comandos(c),
        transp_int::AtualizacaoInterna::Info { titulo } => Atualizacao::Info { titulo },
        transp_int::AtualizacaoInterna::Uso {
            usado,
            janela,
            custo,
            meta,
        } => Atualizacao::Uso {
            usado,
            janela,
            custo,
            meta,
        },
        transp_int::AtualizacaoInterna::OpcoesConfig(v) => Atualizacao::OpcoesConfig(v),
        transp_int::AtualizacaoInterna::Outra(s) => Atualizacao::Outra(s),
    }
}

fn permissao_interna_para_acp(p: transp_int::PedidoPermissaoInterno) -> acp::PedidoPermissao {
    acp::PedidoPermissao {
        sessao_acp: p.sessao_id,
        params_crus: p.params_crus,
        ferramenta: ferramenta_interna_para_acp(p.ferramenta),
        opcoes: p
            .opcoes
            .into_iter()
            .map(|o| acp::Opcao {
                id: o.id,
                nome: o.nome,
                tipo: o.tipo.map(|t| match t {
                    transp_int::TipoOpcaoInterna::PermitirUmaVez => TipoOpcao::PermitirUmaVez,
                    transp_int::TipoOpcaoInterna::PermitirSempre => TipoOpcao::PermitirSempre,
                    transp_int::TipoOpcaoInterna::NegarUmaVez => TipoOpcao::NegarUmaVez,
                    transp_int::TipoOpcaoInterna::NegarSempre => TipoOpcao::NegarSempre,
                }),
            })
            .collect(),
    }
}

impl ControleModo {
    async fn definir_modo(&self, sessao_acp: &str, modo: &str) -> Result<(), acp::ErroRpc> {
        match self {
            Self::Direto(c) => c.definir_modo(sessao_acp, modo).await,
            Self::DiretoInterno(c) => c
                .definir_modo(sessao_acp, modo)
                .await
                .map_err(erro_interno_para_rpc),
            Self::Anfitriao(c) => c.definir_modo(sessao_acp, modo).await,
        }
    }

    /// Modo por opção de configuração (M-78 do Lote 2): a volta é
    /// `session/set_config_option` nela, pelo mesmo transporte.
    async fn definir_opcao(
        &self,
        sessao_acp: &str,
        opcao: &str,
        valor: &str,
    ) -> Result<Value, acp::ErroRpc> {
        match self {
            Self::Direto(c) => c.definir_opcao(sessao_acp, opcao, valor).await,
            Self::DiretoInterno(c) => c
                .definir_opcao(sessao_acp, opcao, valor)
                .await
                .map_err(erro_interno_para_rpc),
            Self::Anfitriao(c) => c.definir_opcao(sessao_acp, opcao, valor).await,
        }
    }
}

/// Como este agente aceita injeção imediata no turno em andamento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModoInjecaoTurno {
    /// Agente anunciou `_meta.steering.supported = true` no `initialize` e suporta
    /// o método ACP `_session/steering` (resposta imediata, sem bloquear até o fim do turno).
    Steering,
    /// Agente declarou explicitamente `capacidades.injecao_no_turno = true` na tabela.
    PromptInjetado,
}

/// Desfecho de uma tentativa de injeção no turno ativo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultadoInjecao {
    /// O agente aceitou e absorveu a mensagem no turno em andamento.
    Injetado,
    /// O agente não consumiu a mensagem (ex.: turno terminou antes do steering chegar com
    /// `outcome: "promptRequired"`, ou método não suportado `-32601`); o chamador deve
    /// cair no fallback limpo `furar_fila`, sem erro nem duplicação.
    RecairParaFila,
}

struct AgenteVivo {
    transporte: TransporteAgente,
    pid: i32,
    anuncio: acp::Anuncio,
    entrada: EntradaTabela,
    modos: Vec<acp::Modo>,
    /// Opções de configuração de sessão do ACP, como o agente anunciou por
    /// último (modelo, esforço...).
    opcoes: Value,
    /// Modo em que o agente criou ou reabriu a sessão, antes de o motor
    /// fixar o da sessão (M-18; diagnóstico em `sessao.aberta`).
    modo_inicial: Option<String>,
    /// O modo vem de uma opção de configuração (categoria `mode`): o id dela.
    modo_por_opcao: Option<String>,
    /// Verdadeiro quando o processo vivo foi subido com `flag_sem_permissao` da tabela
    /// (ex.: `--dangerously-skip-permissions` no provedor); sair de `SemPermissao`
    /// exige reiniciar o processo sem essa flag.
    com_flag_sem_permissao: bool,
    /// Log privado `<dados>/logs-sessao/<sessao>/acp.log` quando `flag_log_sessao`
    /// está habilitada e a CLI suporta `O_APPEND` (`C12-05.2`).
    log_sessao: Option<GerenciadorLogSessao>,
    /// Ouvinte HTTP/1.1 local (`127.0.0.1:0`) quando o perfil é de repasse (`F8`, §2.9).
    /// Desliga ao encerrar ou dormir o agente.
    _repasse: Option<crate::repasse::OuvinteRepasse>,
}

impl AgenteVivo {
    fn host_info(&self) -> (Option<String>, Option<i32>) {
        match &self.transporte {
            TransporteAgente::Direto { .. } | TransporteAgente::DiretoInterno { .. } => {
                (None, None)
            }
            TransporteAgente::Anfitriao {
                pid_anfitriao,
                host_ns,
                ..
            } => (Some(host_ns.clone()), Some(*pid_anfitriao)),
        }
    }

    fn cliente_anfitriao(&self) -> Option<anfitriao::ClienteAnfitriao> {
        match &self.transporte {
            TransporteAgente::Anfitriao { cliente, .. } => Some(cliente.clone()),
            TransporteAgente::Direto { .. } | TransporteAgente::DiretoInterno { .. } => None,
        }
    }

    fn controle_modo(&self) -> ControleModo {
        match &self.transporte {
            TransporteAgente::Direto { con, .. } => ControleModo::Direto(con.clone()),
            TransporteAgente::DiretoInterno { con, .. } => ControleModo::DiretoInterno(con.clone()),
            TransporteAgente::Anfitriao { cliente, .. } => ControleModo::Anfitriao(cliente.clone()),
        }
    }

    async fn definir_modo(&self, sessao_acp: &str, modo: &str) -> Result<(), acp::ErroRpc> {
        match &self.transporte {
            TransporteAgente::Direto { con, .. } => con.definir_modo(sessao_acp, modo).await,
            TransporteAgente::DiretoInterno { con, .. } => con
                .definir_modo(sessao_acp, modo)
                .await
                .map_err(erro_interno_para_rpc),
            TransporteAgente::Anfitriao { cliente, .. } => {
                cliente.definir_modo(sessao_acp, modo).await
            }
        }
    }

    async fn definir_opcao(
        &self,
        sessao_acp: &str,
        opcao: &str,
        valor: &str,
    ) -> Result<Value, acp::ErroRpc> {
        // O motor vê os valores das opções na forma canônica (`acp::canonizar_valor_opcao`: o
        // `["rota","modelo"]` do `dsh` vira `rota:modelo`); ao agente vai o que ele anunciou.
        let cru = acp::valor_cru_da_opcao(&self.opcoes, opcao, valor);
        let valor = cru.as_deref().unwrap_or(valor);
        match &self.transporte {
            TransporteAgente::Direto { con, .. } => {
                con.definir_opcao(sessao_acp, opcao, valor).await
            }
            TransporteAgente::DiretoInterno { con, .. } => con
                .definir_opcao(sessao_acp, opcao, valor)
                .await
                .map_err(erro_interno_para_rpc),
            TransporteAgente::Anfitriao { cliente, .. } => {
                cliente.definir_opcao(sessao_acp, opcao, valor).await
            }
        }
    }

    fn cancelar(&self, sessao_acp: &str) {
        match &self.transporte {
            TransporteAgente::Direto { con, .. } => con.cancelar(sessao_acp),
            TransporteAgente::DiretoInterno { con, .. } => con.cancelar(sessao_acp),
            TransporteAgente::Anfitriao { cliente, .. } => cliente.cancelar(sessao_acp),
        }
    }

    async fn responder_permissao(
        &self,
        id: &IdPermissao,
        opcao: &str,
        metadados: Option<Value>,
    ) -> Result<Option<&'static str>, Erro> {
        match (&self.transporte, id) {
            (TransporteAgente::Direto { con, .. }, IdPermissao::Direto(rpc)) => {
                con.responder_permissao(rpc, opcao);
                Ok(None)
            }
            (TransporteAgente::DiretoInterno { con, .. }, IdPermissao::DiretoInterno(rpc)) => {
                con.responder_permissao(rpc, opcao);
                Ok(None)
            }
            (TransporteAgente::Anfitriao { cliente, .. }, IdPermissao::Anfitriao(iid)) => {
                let rx = cliente.responder_permissao(
                    iid,
                    json!({"outcome": {"outcome": "selected", "optionId": opcao}}),
                    metadados,
                );
                match tokio::time::timeout(Duration::from_secs(5), rx).await {
                    Ok(Ok(Ok(v))) => match v["situacao"].as_str() {
                        Some("enviada") | None => Ok(None),
                        Some("ja_respondida") => Ok(Some("ja_respondida")),
                        Some(_) => Ok(Some("sessao_reiniciou")),
                    },
                    Ok(Ok(Err(e))) => Err(erro_ag(contrato::AGENTE_MORREU, e.mensagem)),
                    Ok(Err(_)) | Err(_) => Err(erro_ag(
                        contrato::INTERNO,
                        "O anfitrião não confirmou o envio da resposta de permissão.",
                    )),
                }
            }
            _ => Ok(Some("sessao_reiniciou")),
        }
    }

    fn permissao_cancelada(&self, id: &IdPermissao, metadados: Option<Value>) {
        match (&self.transporte, id) {
            (TransporteAgente::Direto { con, .. }, IdPermissao::Direto(rpc)) => {
                con.permissao_cancelada(rpc);
            }
            (TransporteAgente::DiretoInterno { con, .. }, IdPermissao::DiretoInterno(rpc)) => {
                con.permissao_cancelada(rpc);
            }
            (TransporteAgente::Anfitriao { cliente, .. }, IdPermissao::Anfitriao(iid)) => {
                let rx = cliente.responder_permissao(
                    iid,
                    json!({"outcome": {"outcome": "cancelled"}}),
                    metadados,
                );
                tokio::spawn(async move {
                    let _ = rx.await;
                });
            }
            _ => {}
        }
    }

    async fn enviar_injetado(
        &self,
        turno_id: &str,
        sessao_acp: &str,
        blocos: &[acp::BlocoPedido],
        meta: &Value,
    ) -> Result<ResultadoInjecao, Erro> {
        const PRAZO_INJECAO: Duration = Duration::from_secs(10);
        let modo = self.modo_injecao_no_turno().ok_or_else(|| {
            erro_ag(
                contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                "Este agente não suporta injeção no turno em andamento.",
            )
        })?;
        match modo {
            ModoInjecaoTurno::Steering => {
                let rx = match &self.transporte {
                    TransporteAgente::Direto { con, .. } => con.pedir(
                        acp::METODO_STEERING,
                        acp::params_steering(sessao_acp, blocos, meta),
                    ),
                    TransporteAgente::Anfitriao { cliente, .. } => {
                        cliente.enviar_steering(sessao_acp, blocos, meta)
                    }
                    TransporteAgente::DiretoInterno { .. } => {
                        return Ok(ResultadoInjecao::RecairParaFila);
                    }
                };
                match tokio::time::timeout(PRAZO_INJECAO, rx).await {
                    Ok(Ok(Ok(v))) => match v.get("outcome").and_then(Value::as_str) {
                        Some("promptRequired") => Ok(ResultadoInjecao::RecairParaFila),
                        _ => Ok(ResultadoInjecao::Injetado),
                    },
                    Ok(Ok(Err(e))) if e.codigo == -32601 => Ok(ResultadoInjecao::RecairParaFila),
                    Ok(Ok(Err(e))) => Err(erro_ag(
                        contrato::AGENTE_MORREU,
                        format!("O agente recusou a injeção no turno: {}", e.mensagem),
                    )),
                    Ok(Err(_)) => Err(erro_ag(
                        contrato::AGENTE_MORREU,
                        "A conexão com o agente fechou antes de confirmar a injeção.",
                    )),
                    Err(_) => Err(erro_ag(
                        contrato::INTERNO,
                        "Tempo esgotado aguardando confirmação da injeção no turno.",
                    )),
                }
            }
            ModoInjecaoTurno::PromptInjetado => match &self.transporte {
                TransporteAgente::Direto { con, .. } => {
                    let rx = con.pedido(sessao_acp, blocos, meta);
                    match tokio::time::timeout(PRAZO_INJECAO, rx).await {
                        Ok(Ok(Ok(_))) => Ok(ResultadoInjecao::Injetado),
                        Ok(Ok(Err(e))) => Err(erro_ag(
                            contrato::AGENTE_MORREU,
                            format!("O agente recusou a injeção no turno: {}", e.mensagem),
                        )),
                        Ok(Err(_)) => Err(erro_ag(
                            contrato::AGENTE_MORREU,
                            "A conexão com o agente fechou antes de confirmar a injeção.",
                        )),
                        Err(_) => Err(erro_ag(
                            contrato::INTERNO,
                            "Tempo esgotado aguardando confirmação da injeção no turno.",
                        )),
                    }
                }
                TransporteAgente::DiretoInterno { con, .. } => {
                    let b = blocos_para_interno(blocos);
                    let rx = con.pedido(sessao_acp, &b, meta);
                    match tokio::time::timeout(PRAZO_INJECAO, rx).await {
                        Ok(Ok(Ok(_))) => Ok(ResultadoInjecao::Injetado),
                        Ok(Ok(Err(e))) => Err(erro_ag(
                            contrato::AGENTE_MORREU,
                            format!("O agente recusou a injeção no turno: {}", e.mensagem),
                        )),
                        Ok(Err(_)) => Err(erro_ag(
                            contrato::AGENTE_MORREU,
                            "A conexão com o agente fechou antes de confirmar a injeção.",
                        )),
                        Err(_) => Err(erro_ag(
                            contrato::INTERNO,
                            "Tempo esgotado aguardando confirmação da injeção no turno.",
                        )),
                    }
                }
                TransporteAgente::Anfitriao { cliente, .. } => {
                    let rx = cliente.enviar_prompt(turno_id, sessao_acp, blocos, meta, true);
                    match tokio::time::timeout(PRAZO_INJECAO, rx).await {
                        Ok(Ok(Ok(_))) => Ok(ResultadoInjecao::Injetado),
                        Ok(Ok(Err(e))) => Err(erro_ag(
                            contrato::AGENTE_MORREU,
                            format!(
                                "O anfitrião/agente recusou a injeção no turno: {}",
                                e.mensagem
                            ),
                        )),
                        Ok(Err(_)) => Err(erro_ag(
                            contrato::AGENTE_MORREU,
                            "O anfitrião fechou antes de confirmar a injeção.",
                        )),
                        Err(_) => Err(erro_ag(
                            contrato::INTERNO,
                            "Tempo esgotado aguardando confirmação da injeção no turno.",
                        )),
                    }
                }
            },
        }
    }

    /// Determina se (e como) este agente suporta injeção imediata no turno ativo.
    ///
    /// Importante: `fatos_medidos.aceita_pedido_com_turno_rodando` (`M-21: fila própria
    /// em memória`) NÃO indica injeção no turno — em ACP v1 um segundo `session/prompt`
    /// entra na fila interna do adaptador e só responde ao fim do turno (minutos depois),
    /// o que travava a sessão por 10 s, estourava `no.interno` (HTTP 502) e duplicava o envio.
    fn modo_injecao_no_turno(&self) -> Option<ModoInjecaoTurno> {
        if !self.entrada.usa_adaptador_interno() && self.anuncio.suporta_steering() {
            Some(ModoInjecaoTurno::Steering)
        } else if self.entrada.capacidades.injecao_no_turno {
            Some(ModoInjecaoTurno::PromptInjetado)
        } else {
            None
        }
    }

    async fn encerrar_definitivo(self, pastas: &caminhos::Pastas, sessao: &str) {
        self.encerrar_processos(pastas, sessao).await;
        processo::limpar_pastas_da_sessao(&pastas.pastas_da_sessao(sessao));
    }

    async fn encerrar_processos(self, pastas: &caminhos::Pastas, sessao: &str) {
        match self.transporte {
            TransporteAgente::Direto { mut filho, .. }
            | TransporteAgente::DiretoInterno { mut filho, .. } => {
                processo::matar_arvore(self.pid);
                let _ = tokio::time::timeout(Duration::from_secs(2), filho.wait()).await;
            }
            TransporteAgente::Anfitriao {
                cliente,
                pid_anfitriao,
                ..
            } => {
                let _ = cliente.encerrar().await;
                if processo::e_da_sessao(self.pid, sessao) {
                    processo::matar_arvore(self.pid);
                }
                if anfitriao::e_anfitriao_da_sessao(pid_anfitriao, sessao) {
                    processo::matar_arvore(pid_anfitriao);
                }
                anfitriao::remover_artefatos(pastas, sessao);
            }
        }
    }
}

fn identidade_dono(d: &DadosSessao) -> anfitriao::IdentidadeDono {
    anfitriao::IdentidadeDono {
        sessao: d.sessao.clone(),
        agente: d.agente.clone(),
        pasta: d.pasta.clone(),
        perfil: d.perfil.clone(),
    }
}

fn tipo_ferramenta_estatico(s: &str) -> &'static str {
    match s {
        "ler" => "ler",
        "editar" => "editar",
        "executar" => "executar",
        "buscar" => "buscar",
        "buscar_na_web" => "buscar_na_web",
        "trocar_modo" => "trocar_modo",
        "pensar" => "pensar",
        "mover" => "mover",
        "apagar" => "apagar",
        _ => "outro",
    }
}

#[derive(Debug, Clone)]
struct ErroTurnoRpc {
    codigo: i64,
    mensagem: String,
    dados: Option<Value>,
}

impl From<acp::ErroRpc> for ErroTurnoRpc {
    fn from(e: acp::ErroRpc) -> Self {
        Self {
            codigo: e.codigo,
            mensagem: e.mensagem,
            dados: None,
        }
    }
}

impl From<transp_int::ErroRpcInterno> for ErroTurnoRpc {
    fn from(e: transp_int::ErroRpcInterno) -> Self {
        Self {
            codigo: e.codigo,
            mensagem: e.mensagem,
            dados: e.dados,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassificacaoErroRpcAcp {
    FaltaLogin,
    LimitePlano {
        tipo: &'static str,
        motivo_parada: &'static str,
        volta_em: Option<String>,
    },
}

/// Reconhece erro JSON-RPC de sessão externa ACP inexistente ou ilegível (ex.: Antigravity
/// `-32603: Failed to read session <uuid>; retry, or load it with session/load` após troca de
/// perfil com HOME isolado).
fn erro_sessao_acp_perdida(e: &ErroTurnoRpc) -> bool {
    if e.codigo == acp::ErroRpc::CONEXAO_ENCERRADA || e.codigo == acp::ErroRpc::LOGIN_EXIGIDO {
        return false;
    }
    let m = e.mensagem.to_ascii_lowercase();
    m.contains("failed to read session")
        || m.contains("session not found")
        || m.contains("unknown session")
        || m.contains("no conversation found")
}

/// Classificação fechada de erro JSON-RPC em agentes `acp_v1` (ex.: OpenCode V2
/// com piloto Google AI Ultra: reauth de 7 dias `invalid_grant`, `invalid_dpop_proof`
/// e esgotamento da franquia mensal devolvido em HTTP 402).
fn classificar_erro_rpc_acp(e: &ErroTurnoRpc) -> Option<ClassificacaoErroRpcAcp> {
    classificar_erro_rpc_acp_em(e, time::OffsetDateTime::now_utc())
}

fn classificar_erro_rpc_acp_em(
    e: &ErroTurnoRpc,
    agora: time::OffsetDateTime,
) -> Option<ClassificacaoErroRpcAcp> {
    if e.codigo == acp::ErroRpc::CONEXAO_ENCERRADA {
        return None;
    }
    if e.codigo == acp::ErroRpc::LOGIN_EXIGIDO {
        return Some(ClassificacaoErroRpcAcp::FaltaLogin);
    }
    let msg_low = e.mensagem.to_ascii_lowercase();
    let dados_txt = e
        .dados
        .as_ref()
        .map(|v| v.to_string().to_ascii_lowercase())
        .unwrap_or_default();
    let texto = if dados_txt.is_empty() {
        msg_low
    } else {
        format!("{msg_low} {dados_txt}")
    };

    if texto.contains("invalid_grant")
        || texto.contains("invalid_dpop_proof")
        || texto.contains("google-ai-plan-reconsent")
        || texto.contains("auth_required")
        || texto.contains("authentication required")
        || texto.contains("sign in again")
        || texto.contains("re-authenticate")
        || texto.contains("reconnect")
        || texto.contains("token expired")
        || texto.contains("session expired")
    {
        return Some(ClassificacaoErroRpcAcp::FaltaLogin);
    }

    // Limite curto de rajada (1 min, HTTP 429) não esgota o pool mensal do plano.
    if texto.contains("limiting requests right now") || texto.contains("retrying shortly") {
        return None;
    }

    let status_402 = e
        .dados
        .as_ref()
        .and_then(|d| {
            d.get("status")
                .or_else(|| d.get("statusCode"))
                .or_else(|| d.get("status_code"))
        })
        .and_then(Value::as_u64)
        == Some(402)
        || texto.contains("http 402")
        || texto.contains("status 402")
        || texto.contains("status: 402")
        || texto.contains("402 payment required");
    let limite_modelo_especifico = texto.contains("switch to another model")
        || ((texto.contains("you've hit your")
            || (texto.contains("hit your ") && texto.contains(" limit")))
            && (texto.contains("fable")
                || texto.contains("opus")
                || texto.contains("sonnet")
                || texto.contains("haiku")
                || texto.contains("gemini")
                || texto.contains("gpt")
                || texto.contains("model")));
    if limite_modelo_especifico {
        return Some(ClassificacaoErroRpcAcp::LimitePlano {
            tipo: "limitado_modelo",
            motivo_parada: "limite_modelo",
            volta_em: parsear_volta_reset_texto(&texto, agora),
        });
    }
    if status_402
        || texto.contains("monthly allowance")
        || texto.contains("allowance exhausted")
        || texto.contains("usage limit reached")
        || texto.contains("quota exceeded")
        || texto.contains("resource_exhausted")
        || texto.contains("you've hit your")
        || (texto.contains("hit your ") && texto.contains(" limit"))
        || texto.contains("out of extra usage")
        || texto.contains("credit balance is too low")
        || texto.contains("rate limit exceeded")
    {
        let tipo = if texto.contains("weekly limit") || texto.contains("7-day limit") {
            "limitado_semanal"
        } else if texto.contains("5-hour limit") || texto.contains("5 hour limit") {
            "limitado_5h"
        } else {
            "limitado"
        };
        return Some(ClassificacaoErroRpcAcp::LimitePlano {
            tipo,
            motivo_parada: "limite_grupo",
            volta_em: parsear_volta_reset_texto(&texto, agora),
        });
    }

    None
}

/// Reconhece avisos/erros curtos e isolados emitidos pelo agente em stream de texto
/// (ex.: "Internal error: You've hit your Fable limit ... Switch to another model")
/// quando não vieram embrulhados em `ErroTurnoRpc`, evitando falso positivo em prosa.
fn mensagem_aviso_erro_turno_isolada(texto: &str) -> bool {
    let limpo = texto.trim();
    if limpo.is_empty() || limpo.len() > 480 || limpo.contains("\n\n") {
        return false;
    }
    let low = limpo.to_ascii_lowercase();
    let prefixo_erro = low.starts_with("internal error:")
        || low.starts_with("api error:")
        || low.starts_with('⚠')
        || low.starts_with("you've hit your")
        || low.starts_with("switch to another model");
    let marca_limite = low.contains("switch to another model")
        || (low.contains("you've hit your")
            && (low.contains(" limit")
                || low.contains("resets ")
                || low.contains("claude.ai/settings/usage")));
    prefixo_erro && marca_limite
}

/// Extrai a data/hora UTC de reset anunciada pelo provedor em mensagens de limite
/// (ex.: `"resets Dec 26, 11pm (UTC)"`, `"resets Jan 2, 3:30pm (UTC)"`, `"resets 5pm (UTC)"`),
/// devolvendo RFC 3339 quando o instante fica no futuro próximo (até 31 dias).
fn parsear_volta_reset_texto(texto: &str, agora: time::OffsetDateTime) -> Option<String> {
    let low = texto.to_ascii_lowercase();
    let pos = low.find("resets ")?;
    let cauda = low[pos + "resets ".len()..].trim_start();
    // Só converte quando o fuso está explicitamente em UTC (evita chutar fuso local desconhecido).
    let fim_utc = cauda.find("(utc)").or_else(|| cauda.find(" utc"))?;
    let trecho = cauda[..fim_utc]
        .trim()
        .trim_end_matches(['.', ',', ';', '·', '-'])
        .trim();
    if trecho.is_empty() || trecho.len() > 48 {
        return None;
    }

    let parsear_hora_ampm = |tok: &str| -> Option<(u8, u8)> {
        let limpo = tok.trim_end_matches(['.', ',', ';']);
        let (num, eh_pm) = if let Some(n) = limpo.strip_suffix("am") {
            (n, false)
        } else {
            (limpo.strip_suffix("pm")?, true)
        };
        let (h_str, m_str) = match num.split_once(':') {
            Some((h, m)) => (h, m),
            None => (num, "0"),
        };
        let h12: u8 = h_str.parse().ok()?;
        let min: u8 = m_str.parse().ok()?;
        if !(1..=12).contains(&h12) || min >= 60 {
            return None;
        }
        let h24 = match (h12, eh_pm) {
            (12, false) => 0,
            (12, true) => 12,
            (h, false) => h,
            (h, true) => h + 12,
        };
        Some((h24, min))
    };

    let parsear_mes = |m: &str| -> Option<time::Month> {
        match m.trim_end_matches('.') {
            "jan" | "january" => Some(time::Month::January),
            "feb" | "february" => Some(time::Month::February),
            "mar" | "march" => Some(time::Month::March),
            "apr" | "april" => Some(time::Month::April),
            "may" => Some(time::Month::May),
            "jun" | "june" => Some(time::Month::June),
            "jul" | "july" => Some(time::Month::July),
            "aug" | "august" => Some(time::Month::August),
            "sep" | "sept" | "september" => Some(time::Month::September),
            "oct" | "october" => Some(time::Month::October),
            "nov" | "november" => Some(time::Month::November),
            "dec" | "december" => Some(time::Month::December),
            _ => None,
        }
    };

    let toks: Vec<&str> = trecho
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty() && *t != "at")
        .collect();

    let dt_opt = match toks.as_slice() {
        // Ex.: "5pm" ou "5:30am"
        [hora_tok] => {
            let (h, m) = parsear_hora_ampm(hora_tok)?;
            let t = time::Time::from_hms(h, m, 0).ok()?;
            let mut dt = time::PrimitiveDateTime::new(agora.date(), t).assume_utc();
            if dt <= agora {
                dt += time::Duration::days(1);
            }
            Some(dt)
        }
        // Ex.: "dec", "26", "11pm"
        [mes_tok, dia_tok, hora_tok] => {
            let mes = parsear_mes(mes_tok)?;
            let dia: u8 = dia_tok.parse().ok()?;
            let (h, m) = parsear_hora_ampm(hora_tok)?;
            let t = time::Time::from_hms(h, m, 0).ok()?;
            let ano_atual = agora.year();
            let mut dt = time::Date::from_calendar_date(ano_atual, mes, dia)
                .ok()
                .map(|d| time::PrimitiveDateTime::new(d, t).assume_utc());
            // Virada de ano (ex.: hoje é 28 dez e o reset é 2 jan).
            if dt.is_none_or(|d| d <= agora - time::Duration::days(1)) {
                dt = time::Date::from_calendar_date(ano_atual + 1, mes, dia)
                    .ok()
                    .map(|d| time::PrimitiveDateTime::new(d, t).assume_utc());
            }
            dt
        }
        // Ex.: "jan", "2", "2027", "9am" (virada de ano com ano explícito)
        [mes_tok, dia_tok, ano_tok, hora_tok] => {
            let mes = parsear_mes(mes_tok)?;
            let dia: u8 = dia_tok.parse().ok()?;
            let ano: i32 = ano_tok.parse().ok()?;
            if !(2020..=2100).contains(&ano) {
                return None;
            }
            let (h, m) = parsear_hora_ampm(hora_tok)?;
            let t = time::Time::from_hms(h, m, 0).ok()?;
            time::Date::from_calendar_date(ano, mes, dia)
                .ok()
                .map(|d| time::PrimitiveDateTime::new(d, t).assume_utc())
        }
        _ => None,
    };

    let dt = dt_opt?;
    if dt <= agora || dt > agora + time::Duration::days(31) {
        return None;
    }
    Some(hora_de(dt))
}

struct TurnoVivo {
    id: String,
    resposta: Option<oneshot::Receiver<Result<Value, ErroTurnoRpc>>>,
    pedidos: u32,
    aviso_teto: bool,
    cancelado: bool,
    parar: Vec<oneshot::Sender<Resultado>>,
}

enum IdPermissao {
    Direto(IdRpc),
    DiretoInterno(transp_int::IdRpcInterno),
    Anfitriao(String),
}

/// Um ACK esperando durabilidade: o que o evento `ev_id` (e os anteriores)
/// gravou está em alguma geração de `(desde, ate]` do armazenamento.
#[derive(Clone, Copy)]
struct AckPendente {
    desde: u64,
    ate: u64,
    ev_id: u64,
}

struct PermViva {
    id_rpc: IdPermissao,
    chamada: String,
    opcoes: Vec<acp::Opcao>,
    vence: Instant,
    tipo: &'static str,
}

/// CONV-50: pergunta estruturada de formulário pendente (distinta de permissão).
struct PerguntaViva {
    definicao: contrato::PerguntaFormulario,
    turno: Option<String>,
    vence: Instant,
}

/// Identificador de regra de auditoria para auto-aprovação estrita da memória do Claude.
/// Auto-aprovação segura de escrita exclusivamente na memória privada do Claude.
pub const REGRA_MEMORIA_CLAUDE: &str = "memoria_claude_auto_aprovada";
/// Auto-aprovação segura de leitura para ferramentas MCP internas do Orquestrador.
pub const REGRA_MCP_ORQUESTRADOR_LEITURA: &str = "mcp_orquestrador_leitura_auto_aprovada";
/// Leo: pedido de permissão aprovado pelo motor numa sessão no modo sem permissão.
pub const REGRA_SEM_PERMISSAO: &str = "sem_permissao_aprovado_pelo_motor";

/// Leo: põe na lista de modos da sessão o modo "sem permissão" feito pelo motor
/// (`modo_sem_permissao_pelo_motor` da tabela), quando o agente anunciou o modo base dele.
fn acrescentar_modo_do_motor(e: &EntradaTabela, modos: &mut Vec<acp::Modo>) {
    let Some(v) = &e.sessao.modo_sem_permissao_pelo_motor else {
        return;
    };
    if modos.iter().any(|m| m.id == v.base) && !modos.iter().any(|m| m.id == v.id) {
        modos.push(acp::Modo {
            id: v.id.clone(),
            nome: v.nome.clone().unwrap_or_else(|| "Sem permissão".to_owned()),
            descricao: Some(format!(
                "Roda no modo {} do agente; o motor aprova sozinho todo pedido de permissão.",
                v.base
            )),
        });
    }
}

/// Confere se um caminho `c` (absoluto ou relativo à pasta da sessão) fica dentro da pasta
/// da sessão OU dentro da lista de `pastas_permitidas` (já resolvidas pelo caminho real).
pub fn caminho_dentro_da_sessao_ou_pastas(
    pasta_sessao: &Path,
    pastas_permitidas: &[PathBuf],
    c: &str,
) -> bool {
    let p = if Path::new(c).is_absolute() {
        PathBuf::from(c)
    } else {
        pasta_sessao.join(c)
    };
    caminhos::caminho_real_aproximado(&p).is_some_and(|r| {
        caminhos::dentro_de(pasta_sessao, &r)
            || pastas_permitidas
                .iter()
                .any(|base| caminhos::dentro_de(base, &r))
    })
}

/// Confere se um caminho `c` (absoluto ou relativo à pasta da sessão) fica dentro da pasta
/// da sessão OU dentro das `pastas_permitidas` da política local.
pub fn caminho_dentro_da_sessao_ou_politica(
    pasta_sessao: &Path,
    pol: &crate::politica::Politica,
    c: &str,
) -> bool {
    caminho_dentro_da_sessao_ou_pastas(pasta_sessao, pol.pastas_permitidas_reais(), c)
}

/// Monta os argumentos extras de sessão dependentes da política local e do modo:
/// - `flag_pasta_adicional` (ex.: `--add-dir`) repetida para cada pasta em
///   `politica.pastas_permitidas` diferente da pasta da sessão, dando acesso livre à raiz
///   permitida mesmo quando a sessão abre numa subpasta;
/// - `flag_sem_permissao` (ex.: `--dangerously-skip-permissions`) injetada SOMENTE quando a
///   sessão está em `ClasseModo::SemPermissao` e a política local libera `sem_permissao`.
pub fn montar_argumentos_extras_sessao(
    entrada: &EntradaTabela,
    pasta_sessao: &Path,
    pastas_permitidas: &[PathBuf],
    classe_modo: ClasseModo,
    sem_permissao_liberado: bool,
) -> (Vec<String>, bool) {
    let mut extras = Vec::new();
    if let Some(ref flag_dir) = entrada.sessao.flag_pasta_adicional {
        let mut vistas: Vec<&Path> = Vec::new();
        for p in pastas_permitidas {
            if p.as_path() == pasta_sessao || vistas.contains(&p.as_path()) {
                continue;
            }
            vistas.push(p.as_path());
            extras.push(flag_dir.clone());
            extras.push(p.to_string_lossy().into_owned());
        }
    }
    let com_flag_sem_permissao = if let Some(ref flag_sp) = entrada.sessao.flag_sem_permissao
        && classe_modo == ClasseModo::SemPermissao
        && sem_permissao_liberado
    {
        extras.push(flag_sp.clone());
        true
    } else {
        false
    };
    (extras, com_flag_sem_permissao)
}

/// Leo: a opção que o motor escolhe para aprovar um pedido sozinho: "permitir uma vez";
/// sem ela, "permitir sempre" (que só chega aqui se não foi retida). Sem nenhuma, nada.
fn opcao_de_permitir(opcoes: &[acp::Opcao]) -> Option<(String, TipoOpcao)> {
    [TipoOpcao::PermitirUmaVez, TipoOpcao::PermitirSempre]
        .into_iter()
        .find_map(|t| {
            opcoes
                .iter()
                .find(|o| o.tipo == Some(t))
                .map(|o| (o.id.clone(), t))
        })
}

/// Teto do nome da pasta de projeto do Claude (o da referência): acima disso o Claude Code
/// encurta o nome de um jeito que o motor não reproduz, e a cerca fica fechada.
const TETO_SLUG_MEMORIA_CLAUDE: usize = 200;

/// Nome da pasta de projeto (`projects/<slug>`) em que o Claude Code guarda a memória da
/// conversa que roda em `pasta_conversa`: a raiz do git dessa pasta (ou a própria pasta, fora de
/// git) com tudo que não é letra ou número ASCII virando hífen.
///
/// Reproduz a regra de nomeação de projetos do Claude Code,
/// inclusive no que fica de fora: pasta relativa, worktree (`.git` que não é diretório) e nome
/// com mais de [`TETO_SLUG_MEMORIA_CLAUDE`] caracteres devolvem `None`, e sem slug não há
/// auto-aprovação (o pedido vai pra pessoa).
pub fn slug_memoria_claude_da_pasta(pasta_conversa: &Path) -> Option<String> {
    use std::path::Component;

    if !pasta_conversa.is_absolute()
        || pasta_conversa
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    let mut raiz = pasta_conversa;
    let mut d = pasta_conversa;
    loop {
        // Como o `existsSync` + `statSync` da referência: segue atalho; o que não dá pra ler
        // conta como ausente e a subida continua.
        if let Ok(meta) = std::fs::metadata(d.join(".git")) {
            if !meta.is_dir() {
                return None;
            }
            raiz = d;
            break;
        }
        match d.parent() {
            Some(pai) => d = pai,
            None => break,
        }
    }
    // A referência troca por unidade UTF-16 (`String.replace` do JavaScript): um caractere fora
    // do plano básico vira dois hífens, e o teto conta essas unidades.
    let slug: String = raiz
        .to_str()?
        .encode_utf16()
        .map(|u| match u8::try_from(u) {
            Ok(b) if b.is_ascii_alphanumeric() => char::from(b),
            _ => '-',
        })
        .collect();
    (!slug.is_empty() && slug.len() <= TETO_SLUG_MEMORIA_CLAUDE).then_some(slug)
}

/// O arquivo tem mais de um nome (hard link)? Onde não dá pra saber, conta como tem (cerca
/// fechada).
fn tem_mais_de_um_nome(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink() > 1
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

/// P1: valida estritamente se `caminho_pedido` é um arquivo `.md` dentro de
/// `<CLAUDE_CONFIG_DIR>/projects/<slug>/memory/`, após resolução canônica,
/// recusando qualquer path traversal (`..`), componente `.`, caminho relativo,
/// extensão diferente de `.md`, pasta irmã ou symlink (em qualquer pai desde
/// `pasta_config_claude` até o próprio arquivo).
///
/// Revisão (#6): o `<slug>` tem que ser o do projeto da PRÓPRIA conversa
/// ([`slug_memoria_claude_da_pasta`] de `pasta_conversa`). Sem isso, uma sessão no projeto A com
/// instrução injetada gravaria `projects/<slug-de-B>/memory/MEMORY.md` sem ninguém aprovar, e a
/// memória envenenada entraria nas conversas do projeto B. Arquivo que já existe com mais de um
/// nome (hard link) também é recusado: a escrita cairia em outro arquivo, fora da cerca.
pub fn validar_caminho_memoria_claude(
    pasta_config_claude: &Path,
    pasta_conversa: &Path,
    caminho_pedido: &str,
) -> Result<PathBuf, &'static str> {
    use std::path::Component;

    if caminho_pedido.is_empty()
        || caminho_pedido.contains('\0')
        || caminho_pedido.contains('\\')
        || caminho_pedido.contains("//")
        || caminho_pedido.ends_with('/')
    {
        return Err("caminho_malformado");
    }

    let path_pedido = Path::new(caminho_pedido);
    if !path_pedido.is_absolute() {
        return Err("caminho_nao_absoluto");
    }

    // Rejeita sintaticamente qualquer `.`, `..` ou prefixo antes de tocar o disco.
    for comp in path_pedido.components() {
        match comp {
            Component::RootDir | Component::Normal(_) => {}
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err("path_traversal_ou_componente_invalido");
            }
        }
    }

    // `<CLAUDE_CONFIG_DIR>` precisa existir como diretório real e não ser symlink.
    let meta_cfg =
        std::fs::symlink_metadata(pasta_config_claude).map_err(|_| "pasta_config_indisponivel")?;
    if meta_cfg.file_type().is_symlink() {
        return Err("symlink_na_pasta_config");
    }
    if !meta_cfg.is_dir() {
        return Err("pasta_config_nao_e_diretorio");
    }
    let config_canon =
        std::fs::canonicalize(pasta_config_claude).map_err(|_| "falha_canonicalize_config")?;

    let rel = path_pedido
        .strip_prefix(&config_canon)
        .or_else(|_| path_pedido.strip_prefix(pasta_config_claude))
        .map_err(|_| "fora_da_pasta_config")?;

    let mut segs: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => segs.push(s),
            _ => return Err("componente_relativo_invalido"),
        }
    }

    // Estrutura estrita: projects / <slug> / memory / [subpastas...] / <nome>.md
    if segs.len() < 4 {
        return Err("estrutura_fora_de_memory");
    }
    if segs[0] != "projects" {
        return Err("fora_de_projects");
    }
    let Some(slug) = segs[1].to_str() else {
        return Err("slug_invalido");
    };
    if slug.is_empty() || slug == "." || slug == ".." || slug.contains(['/', '\\', '\0']) {
        return Err("slug_invalido");
    }
    if segs[2] != "memory" {
        return Err("fora_de_memory");
    }
    // Só a memória do projeto desta conversa; a de qualquer outro projeto pede a pessoa.
    let Some(slug_da_conversa) = slug_memoria_claude_da_pasta(pasta_conversa) else {
        return Err("conversa_sem_projeto_de_memoria");
    };
    if slug != slug_da_conversa {
        return Err("memoria_de_outro_projeto");
    }
    let Some(nome_arq) = segs.last().and_then(|s| s.to_str()) else {
        return Err("nome_arquivo_invalido");
    };
    let Some(stem) = nome_arq.strip_suffix(".md") else {
        return Err("extensao_nao_md");
    };
    if stem.is_empty() || stem == "." || stem == ".." {
        return Err("nome_arquivo_invalido");
    }

    // Inspeciona passo a passo cada componente sob `config_canon` sem seguir symlinks.
    let mut atual = config_canon.clone();
    let mut ultimo_existente = config_canon.clone();
    let mut encontrou_ausente = false;
    let total = segs.len();

    for (idx, seg) in segs.iter().enumerate() {
        atual.push(seg);
        let e_arquivo_final = idx + 1 == total;
        match std::fs::symlink_metadata(&atual) {
            Ok(meta) => {
                if encontrou_ausente {
                    return Err("estado_filesystem_inconsistente");
                }
                if meta.file_type().is_symlink() {
                    return Err("symlink_proibido");
                }
                if e_arquivo_final {
                    if !meta.is_file() {
                        return Err("alvo_nao_e_arquivo");
                    }
                    if tem_mais_de_um_nome(&meta) {
                        return Err("hard_link_proibido");
                    }
                } else if !meta.is_dir() {
                    return Err("pai_nao_e_diretorio");
                }
                ultimo_existente = atual.clone();
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                encontrou_ausente = true;
            }
            Err(_) => {
                return Err("erro_inspecao_caminho");
            }
        }
    }

    // Confirmação canônica estrita: o prefixo existente mais profundo não pode desviar
    // de `config_canon` (e, se `memory/` já existe, deve estar estritamente dentro dele).
    let canon_existente =
        std::fs::canonicalize(&ultimo_existente).map_err(|_| "falha_canonicalize_alvo")?;
    if canon_existente != ultimo_existente || !canon_existente.starts_with(&config_canon) {
        return Err("divergencia_canonica");
    }
    let pasta_memory = config_canon.join("projects").join(slug).join("memory");
    if let Ok(meta_mem) = std::fs::symlink_metadata(&pasta_memory) {
        if meta_mem.file_type().is_symlink() || !meta_mem.is_dir() {
            return Err("symlink_proibido");
        }
        let memory_canon =
            std::fs::canonicalize(&pasta_memory).map_err(|_| "falha_canonicalize_memory")?;
        if memory_canon != pasta_memory
            || (ultimo_existente.starts_with(&pasta_memory)
                && !canon_existente.starts_with(&memory_canon))
        {
            return Err("escapou_de_memory");
        }
    }

    Ok(atual)
}

fn coletar_caminhos_do_pedido_memoria(f: &acp::Ferramenta, params_crus: &str) -> Vec<String> {
    let mut caminhos: Vec<String> = Vec::new();
    let mut adicionar = |s: &str| {
        if !caminhos.iter().any(|x| x == s) {
            caminhos.push(s.to_owned());
        }
    };
    for l in &f.locais {
        adicionar(&l.caminho);
    }
    for c in f.conteudo.iter().flatten() {
        if let Conteudo::Diff { caminho, .. } = c {
            adicionar(caminho);
        }
    }
    if let Ok(v) = serde_json::from_str::<Value>(params_crus) {
        let mut fontes = Vec::new();
        fontes.push(&v);
        if let Some(tc) = v.get("toolCall") {
            fontes.push(tc);
            if let Some(ri) = tc.get("rawInput") {
                fontes.push(ri);
            }
            if let Some(inp) = tc.get("input") {
                fontes.push(inp);
            }
        }
        for obj in fontes {
            for chave in [
                "file_path",
                "path",
                "filePath",
                "target_file",
                "destination",
            ] {
                if let Some(s) = obj.get(chave).and_then(Value::as_str) {
                    adicionar(s);
                }
            }
            if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
                for ed in edits {
                    for chave in ["file_path", "path", "filePath"] {
                        if let Some(s) = ed.get(chave).and_then(Value::as_str) {
                            adicionar(s);
                        }
                    }
                }
            }
        }
    }
    caminhos
}

/// P1: decide se um pedido de permissão pode ser auto-aprovado com `PermitirUmaVez`
/// por ser escrita/edição exclusiva em `.md` sob `<CLAUDE_CONFIG_DIR>/projects/<slug>/memory/`,
/// com `<slug>` do projeto da própria conversa (`pasta_conversa`).
/// Qualquer dúvida, agente diferente de Claude, operação diferente de `editar`, caminho
/// ausente/inválido/symlink/hard link/traversal, memória de outro projeto ou ausência de opção
/// `PermitirUmaVez` retorna `None` (cai na aprovação humana normal).
#[allow(clippy::too_many_arguments)]
pub fn avaliar_auto_aprovacao_memoria_claude(
    agente: &str,
    pasta_config_variavel: Option<&str>,
    pasta_config_claude: &Path,
    pasta_conversa: &Path,
    tipo_ferramenta: &str,
    ferramenta: &acp::Ferramenta,
    params_crus: &str,
    opcoes: &[acp::Opcao],
) -> Option<(String, Vec<PathBuf>)> {
    if agente != "claude"
        || pasta_config_variavel != Some("CLAUDE_CONFIG_DIR")
        || tipo_ferramenta != "editar"
    {
        return None;
    }
    let permitir = opcoes
        .iter()
        .find(|o| o.tipo == Some(TipoOpcao::PermitirUmaVez))?;
    let caminhos = coletar_caminhos_do_pedido_memoria(ferramenta, params_crus);
    if caminhos.is_empty() {
        return None;
    }
    let mut validados = Vec::with_capacity(caminhos.len());
    for c in &caminhos {
        match validar_caminho_memoria_claude(pasta_config_claude, pasta_conversa, c) {
            Ok(canon) => validados.push(canon),
            Err(_) => return None,
        }
    }
    Some((permitir.id.clone(), validados))
}

fn extrair_nome_orq_leitura(cru: &str) -> Option<&str> {
    let mut limpo = cru.trim();
    if let Some(rest) = limpo
        .strip_prefix("Run ")
        .or_else(|| limpo.strip_prefix("run "))
    {
        limpo = rest.trim_start();
    }
    if let Some(rest) = limpo
        .strip_prefix("orquestrador:")
        .or_else(|| limpo.strip_prefix("orquestrador/"))
        .or_else(|| limpo.strip_prefix("orquestrador."))
    {
        limpo = rest.trim_start();
    }
    if let Some(rest) = limpo.strip_prefix("mcp_orquestrador_") {
        return Some(rest);
    }
    if let Some(rest) = limpo.strip_prefix("mcp__orquestrador__") {
        return Some(rest);
    }
    if limpo.starts_with("orq_") {
        return Some(limpo);
    }
    None
}

fn candidato_nome_orq_de_params(params: Option<&Value>) -> Option<&str> {
    let v = params?;
    for ponteiro in [
        "/toolCall/name",
        "/toolCall/_meta/claudeCode/toolName",
        "/name",
        "/toolName",
    ] {
        if let Some(s) = v.pointer(ponteiro).and_then(Value::as_str)
            && extrair_nome_orq_leitura(s).is_some()
        {
            return Some(s);
        }
    }
    None
}

fn acao_em_params(v: &Value) -> Option<&str> {
    for ponteiro in [
        "/acao",
        "/args/acao",
        "/toolCall/rawInput/acao",
        "/toolCall/args/acao",
    ] {
        if let Some(s) = v.pointer(ponteiro).and_then(Value::as_str) {
            return Some(s.trim());
        }
    }
    None
}

/// Auto-aprova ferramentas MCP internas do próprio CorpPane (`orq_*` sob servidor `orquestrador`)
/// estritamente de leitura, em qualquer formato ACP (Claude, Antigravity, Codex, Grok, Gemini,
/// OpenCode), evitando bloqueio manual com expiração (`Encerrado: Prazo vencido`).
pub fn avaliar_auto_aprovacao_mcp_orquestrador_leitura(
    ferramenta_nome: &str,
    params_crus: &str,
    opcoes: &[acp::Opcao],
) -> Option<(String, String)> {
    let parsed = serde_json::from_str::<Value>(params_crus).ok();
    let canonico = extrair_nome_orq_leitura(ferramenta_nome).or_else(|| {
        candidato_nome_orq_de_params(parsed.as_ref()).and_then(extrair_nome_orq_leitura)
    })?;
    let acao = parsed.as_ref().and_then(acao_em_params);
    let permitido = matches!(
        canonico,
        "orq_regras"
            | "orq_conversas"
            | "orq_ler"
            | "orq_banco_ler"
            | "orq_contexto"
            | "orq_status"
            | "orq_wiki_ler"
            | "orq_memoria_ler"
            | "orq_equipe"
            | "orq_conectores"
    ) || (canonico == "orq_ideias" && matches!(acao, Some("listar" | "contexto")))
        || (canonico == "orq_proxies" && matches!(acao, Some("listar" | "status")));
    if !permitido {
        return None;
    }
    let permitir = opcoes
        .iter()
        .find(|o| o.tipo == Some(TipoOpcao::PermitirUmaVez))?;
    Some((permitir.id.clone(), canonico.to_owned()))
}

/// P-22: se "permitir sempre" num pedido de escrita pode valer como troca
/// para o modo que aceita edições. `Ok` traz o identificador desse modo no
/// agente; `Err` traz o motivo de "sem efeito" para quem escolher a opção.
pub fn sempre_em_escrita(
    pol: &crate::politica::Politica,
    entrada: &EntradaTabela,
) -> Result<String, &'static str> {
    if pol.regras.permitir_sempre_proibido || entrada.sessao.permitir_sempre_persiste {
        return Err("permitir_sempre_proibido");
    }
    if !pol.modo_permitido(ClasseModo::AceitaEdicoes) {
        return Err("modo_aceita_edicoes_nao_permitido");
    }
    entrada
        .modo_da_classe(ClasseModo::AceitaEdicoes)
        .map(str::to_owned)
        .ok_or("modo_aceita_edicoes_nao_permitido")
}

struct Sessao {
    m: Arc<Motor>,
    d: DadosSessao,
    rx: mpsc::UnboundedReceiver<Msg>,
    /// Agente vivo (e processo), se acordado.
    ag: Option<AgenteVivo>,
    /// Máquina de fim de turno real (ativa somente para `transporte = adaptador_interno`).
    maquina: Option<MaquinaTurnoReal>,
    /// C12-05.2: teto duro de 16 MiB atingido durante turno ativo; encerra o processo ao fechar/cancelar o turno.
    encerrar_por_log_16mib: bool,
    /// Evita stat em `acp.log` a cada pedaço de texto em rajadas de alta taxa (`C12-22`).
    ultimo_check_log: Option<Instant>,
    /// C12-13.3: modelo efetivo capturado no início do turno em execução (mudança mid-turn só vale no próximo).
    modelo_efetivo_turno: Option<String>,
    /// C12-13.5: acumulador limitado (4 KiB) do texto do agente no turno atual para classificação canônica.
    texto_turno_buf: String,
    /// Acumulador limitado (4 KiB) apenas do texto do agente emitido após a última ferramenta do turno:
    /// quando a CLI bate na cota no meio de um turno com ferramentas e texto prévio, o aviso final
    /// `⚠ Individual quota reached...` fica isolado aqui.
    texto_pos_ferramenta_buf: String,
    /// C12-13.5 / TC12-08: ferramentas concluídas no turno atual (impede falso positivo sem erro RPC).
    ferramentas_concluidas_turno: u32,
    /// Evita emissão duplicada de `limite` / `conta.estado` no mesmo turno.
    bloqueio_classificado_turno: bool,
    /// C12-14.2: próximo instante da leitura periódica `/usage` (somente quando habilitada na tabela).
    proxima_leitura_uso: Option<Instant>,
    /// `sessao.parar` em `Ocioso` com comandos promovidos em 2º plano (`C12-06.5`).
    parar_segundo_plano: Vec<oneshot::Sender<Resultado>>,
    turno: Option<TurnoVivo>,
    perms: HashMap<String, PermViva>,
    perguntas: HashMap<String, PerguntaViva>,
    segundo_plano_ate: Option<Instant>,
    /// CONV-88: início do 2º plano no relógio monotônico. O teto de 6 h conta
    /// daqui: relógio de parede que volta não estica o trabalho.
    segundo_plano_inicio: Option<Instant>,
    negadas: HashSet<String>,
    ferramentas: HashMap<String, (&'static str, String)>,
    saidas: HashMap<String, String>,
    troca_autorizada: bool,
    /// P-22: "permitir sempre" respondido por pessoa num pedido de escrita:
    /// (pedido, modo de destino). Vale só para o próximo anúncio de modo.
    troca_por_sempre: Option<(String, String)>,
    modo_incerto: bool,
    matar_em: Option<(Instant, CodigoErro)>,
    atividade: Instant,
    aviso_retido: bool,
    aviso_vaga: bool,
    /// M-72, disco cheio: eventos de estado que não puderam ser gravados,
    /// na ordem, gravados antes de qualquer outro evento da sessão quando o
    /// disco voltar. Eventos de estado nunca são descartados.
    retidos_disco: Vec<EventoNovo>,
    /// Pedaços de texto perdidos com o disco cheio, que viram um `lacuna`.
    perdidos_disco: Option<Value>,
    /// Já reagiu ao disco cheio (turno cancelado) neste episódio.
    reagiu_disco: bool,
    /// ADR-002: lease curto de presença de visualização (`sessao.presenca`).
    observada_ate: Option<Instant>,
    /// ADR-001: fila de ACK aguardando durabilidade no `redb` antes de ir ao
    /// anfitrião.
    acks_pendentes: VecDeque<AckPendente>,
    /// Observador da geração durável do `redb`.
    duravel_rx: watch::Receiver<u64>,
    /// Gravações desta sessão que deram certo: diz se o tratamento de um evento
    /// do anfitrião já gravou o estado (a geração do `redb` é de todas as sessões).
    gravacoes: u64,
    /// `(anterior, atual)` do `ultimo_ev_host` durante o tratamento de um evento
    /// do anfitrião (ver `segurar_ev_host`).
    ev_host: Option<(u64, u64)>,
    /// ADR-001: uma gravação desta sessão falhou (ou o lote dela pode ter se
    /// perdido numa reabertura do armazenamento) e o estado inteiro ainda não
    /// foi regravado com sucesso. Enquanto isso, nenhum ACK sai para o
    /// anfitrião: ele é cumulativo, e confirmar um evento seguinte confirmaria
    /// também o que falhou. Quem solta é a próxima gravação que der certo
    /// (`gravar_com`), que leva junto o que ficou retido.
    acks_presos: bool,
    /// Solto depois de preso (a geração de antes da regravação): o ACK do
    /// último evento já tratado entra na fila na próxima drenagem, fora do meio
    /// do tratamento de um evento.
    acks_refazer: Option<u64>,
    /// Próxima tentativa de regravar o estado preso (espera que dobra até
    /// `REGRAVAR_MAX`). Com o disco cheio, quem volta a gravar é `vigiar_disco`.
    regravar_em: Option<Instant>,
    regravar_espera: Duration,
    /// ADR-001: sessão adotada com servidores MCP precisa religar pontes quando
    /// o motor reconectar ao servidor.
    mcp_pendente_religar: bool,
    /// Próxima tentativa de religar as pontes, quando a credencial falhou com o
    /// nó já conectado (espera que dobra até `ESPERA_TETO_RELIGAR_MCP`). Sem
    /// conexão não há o que agendar: a próxima chama `Msg::Andar`.
    religar_mcp_em: Option<Instant>,
    religar_mcp_espera: Duration,
}

fn erro_ag(c: CodigoErro, frase: impl Into<String>) -> Erro {
    Erro::novo(c, frase)
}

fn campo(c: &str) -> Erro {
    let mut e = Erro::novo(
        contrato::CAMPO_INVALIDO,
        format!("Campo ausente ou inválido: {c}."),
    );
    e.detalhes = Some(json!({"campo": c}));
    e
}

const ORIGENS: [&str; 4] = ["pessoa", "aplicativo", "colega", "rotina"];

/// Quanto o motor espera o anfitrião confirmar que recebeu o `session/prompt`
/// de um turno novo. O anfitrião responde assim que põe o pedido na entrada do
/// agente; com a máquina carregada, isso passou de 5 s e o motor derrubava um
/// agente são, parando a fila. Não há segunda tentativa: no prazo estourado o
/// anfitrião pode ter recebido o pedido, e repetir rodaria o trabalho duas
/// vezes. Fica abaixo dos 30 s que o serviço espera por um comando (S-31),
/// para quem mandou não desistir antes de o motor decidir. Quem espera menos
/// (as entregas do passo do serviço, 15 s) e desiste antes repete com a mesma
/// chave: ou recebe a resposta guardada, ou, se o início falhou, encontra a
/// chave livre (o erro é passageiro) e o pedido roda uma vez só.
const PRAZO_INICIO_TURNO_ANFITRIAO: Duration = Duration::from_secs(20);

/// Volta da marca de cota que acompanha a conta sem licença (`ClassificacaoTurno::SemLicenca`).
/// O perfil fica em `erro`/`sem_licenca` no serviço até um turno ou uma conferência da conta dar
/// certo (`conta.estado` com `autenticado: true`); esta janela só segura o grupo do modelo.
const SEM_LICENCA_VOLTA_S: u64 = 6 * 3_600;

/// Regra P-10: o texto não pode imitar a marca de origem.
pub fn neutralizar(t: &str) -> String {
    t.replace("[origem:", "(origem:")
        .replace("[Origem:", "(Origem:")
        .replace("[ORIGEM:", "(ORIGEM:")
}

fn meta_da_sessao(
    e: &EntradaTabela,
    pol_sem_permissao: bool,
    pessoal: bool,
    projeto: bool,
) -> Value {
    // Sem caminho de opções na tabela, o agente não recebe `_meta` nenhum.
    if e.sessao.opcoes_meta.is_empty() {
        return Value::Null;
    }
    let mut opcoes = serde_json::Map::new();
    if let Some(c) = &e.sessao.campo_fontes_config {
        let mut fontes: Vec<String> = Vec::new();
        if pessoal {
            fontes.extend(e.sessao.fontes_config_pessoal.iter().cloned());
        }
        if projeto {
            fontes.extend(e.sessao.fontes_config_do_projeto.iter().cloned());
        }
        opcoes.insert(c.clone(), json!(fontes));
    }
    if !pol_sem_permissao {
        for (k, v) in &e.sessao.opcoes_sem_modo_sem_permissao {
            opcoes.insert(k.clone(), serde_json::to_value(v).unwrap_or(Value::Null));
        }
    }
    for p in &e.sessao.opcoes_proibidas {
        opcoes.remove(p);
    }
    let mut v = Value::Object(opcoes);
    for parte in e.sessao.opcoes_meta.split('.').rev() {
        v = json!({ parte: v });
    }
    v
}

async fn ler_stderr(sessao: String, m: Arc<Motor>, err: tokio::process::ChildStderr) {
    use tokio::io::AsyncBufReadExt;
    let mut l = tokio::io::BufReader::new(err).lines();
    while let Ok(Some(linha)) = l.next_line().await {
        let t = m.mascara.texto(&linha).unwrap_or(linha);
        eprintln!("motor: [agente {sessao}] {t}");
    }
}

/// Sobe o agente, faz o `initialize` e cria ou reabre a sessão no agente.
/// O terceiro elemento da tupla é o último `ev_id` descartado durante a
/// reprodução do histórico (`M-37`) em modo anfitrião persistente (`0` no modo direto).
async fn subir_agente(
    m: &Arc<Motor>,
    d: &DadosSessao,
    nova: bool,
) -> Result<(AgenteVivo, acp::SessaoAgente, u64), Erro> {
    let qualquer = m.tabela.entrada_para_instalada(&d.agente).ok_or_else(|| {
        erro_ag(
            contrato::AGENTE_DESCONHECIDO,
            "Agente fora da tabela de agentes.",
        )
    })?;
    let exe = processo::achar_executavel(&qualquer.executavel).ok_or_else(|| {
        erro_ag(
            contrato::AGENTE_NAO_INSTALADO,
            "O agente não está instalado nesta máquina.",
        )
    })?;
    // C12-03.2: guarda de integridade pré-spawn (`O_NOFOLLOW`, somente leitura, SHA-256).
    if let Err(e) = motor_provedor_interno::integridade::verificar_antes_de_subir(
        &m.pastas.dados,
        &qualquer.id,
        &exe,
        qualquer.sha256_binario.as_deref(),
    ) {
        return Err(erro_ag(
            contrato::CLI_INTEGRIDADE_VIOLADA,
            format!("Integridade do executável recusada antes de subir: {e}."),
        ));
    }
    // M-43 / C10-28: só perfil de chave de API entrega chave (arquivo local ou
    // `pedido` `credencial_agente.obter` para perfis geridos). Com login no
    // próprio agente, o motor não lê nada do perfil além do tipo e o agente não
    // recebe variável de credencial nenhuma (M-41).
    let perfil_meta = m.segredos.perfil(&d.perfil);
    let tipo = perfil_meta.as_ref().map(|p| p.tipo);
    let login_no_agente = tipo == Some(crate::agentes::TipoCredencial::LoginNoAgente);
    let chave = if let Some(ref pm) = perfil_meta
        && pm.tipo == crate::agentes::TipoCredencial::ChaveApi
    {
        m.obter_chave_api_perfil(
            &d.perfil,
            pm,
            Some(&d.sessao),
            contrato::FinalidadeCredencialAgente::Sessao,
        )
        .await?
    } else {
        None
    };
    if let Some(c) = &chave {
        m.mascara.registrar(c.segredo.expor());
    }
    let pol = m.politica();
    if login_no_agente && !pol.regras.permitir_login_no_agente {
        let mut e = erro_ag(
            contrato::PERFIL_TIPO_NAO_ACEITO,
            "Perfil de login no próprio agente: a política local não libera (permitir_login_no_agente).",
        );
        e.detalhes = Some(json!({"regra": "permitir_login_no_agente"}));
        return Err(e);
    }
    // ADR-001: falha fechada se ainda houver anfitrião vivo (ou descritor
    // ilegível) para esta sessão, nos dois modos: nunca sobe um segundo agente
    // para a mesma sessão, nunca sobrescreve o soquete e nunca recria as pastas
    // da sessão (M-47) que o agente vivo daquele anfitrião ainda usa.
    if anfitriao::tem_anfitriao_vivo(&m.pastas, &d.sessao) {
        return Err(erro_ag(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            "Já existe um anfitrião vivo (ou descritor ilegível) para esta sessão; não é seguro subir outro agente.",
        ));
    }
    // C10-07.3: confere a raiz do perfil antes de cada subida (sem abrir `config/`).
    if let Err(e) = m.segredos.conferir_permissoes_raiz_perfil(&d.perfil) {
        m.emitir(vec![EventoNovo::novo(
            "erro",
            Some(&d.sessao),
            None,
            json!({
                "codigo": e.codigo,
                "mensagem": e.mensagem,
                "pode_repetir": e.pode_repetir,
                "perfil": d.perfil,
                "detalhes": e.detalhes,
            }),
        )]);
        return Err(e);
    }
    // C10-08.2: partida serializada por perfil (subida até initialize + session/new|resume|load)
    // e bloqueio imediato se o perfil estiver em manutenção exclusiva.
    let _guarda_partida = m.adquirir_partida_perfil(&d.perfil, &d.agente).await?;
    let pasta_perfil = m.segredos.pasta_config_do_perfil(&d.perfil);
    processo::preparar_pastas_do_perfil(qualquer, &pasta_perfil).map_err(|e| {
        erro_ag(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            format!("A pasta do perfil não ficou pronta: {e}."),
        )
    })?;
    let pasta_sessao = m.pastas.pastas_da_sessao(&d.sessao);
    if !qualquer.credenciais.pastas_novas.is_empty() {
        caminhos::criar_pasta_privada(&m.pastas.execucao)
            .and_then(|_| processo::garantir_pasta_privada(&m.pastas.execucao.join("a")))
            .and_then(|_| processo::preparar_pastas_da_sessao(qualquer, &pasta_sessao))
            .map_err(|e| {
                erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    format!("A pasta da sessão não ficou pronta: {e}."),
                )
            })?;
    }
    let mut amb = AmbienteAgente::montar_com_variante(
        qualquer,
        chave.as_ref().map(|c| &c.segredo),
        chave.as_ref().and_then(|c| c.variante.as_deref()),
        &pasta_perfil,
        Some(&pasta_sessao),
        &d.sessao,
    );
    // F12: o agente acha o `orq-chave` sem depender de HOME/XDG (a pasta da casa pode ser outra).
    amb.vars.insert(
        crate::orq_chave::VAR_MOTOR.into(),
        m.exe_motor.as_os_str().to_owned(),
    );
    amb.vars.insert(
        crate::orq_chave::VAR_SOQUETE.into(),
        crate::orq_chave::caminho_soquete(&m.pastas, &d.sessao).into_os_string(),
    );
    // Login de CLI do nó via cofre (Wrangler): injeta `CLOUDFLARE_API_TOKEN` no ambiente da
    // sessão (zerado no Drop e mascarado em M-38) quando validado no nó e ainda ausente do env.
    if amb
        .vars
        .get(&std::ffi::OsString::from("CLOUDFLARE_API_TOKEN"))
        .is_none_or(|v| v.is_empty())
        && !qualquer
            .ambiente
            .remover
            .iter()
            .any(|r| processo::casa_remocao_env(std::ffi::OsStr::new("CLOUDFLARE_API_TOKEN"), r))
        && let Some(token_cf) = m.segredos.token_cli("wrangler")
    {
        m.mascara.registrar(token_cf.expor());
        amb.vars.insert(
            std::ffi::OsString::from("CLOUDFLARE_API_TOKEN"),
            std::ffi::OsString::from(token_cf.expor()),
        );
    }
    if !d.servidores_ferramentas.is_empty() {
        amb.vars.insert(
            crate::ponte::ENV_PONTE_TMP.into(),
            std::env::temp_dir().into_os_string(),
        );
    }
    let repasse = if perfil_meta.as_ref().is_some_and(|p| p.repasse) {
        let Some(cfg_rep) = &qualquer.repasse else {
            return Err(erro_ag(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Este agente não suporta perfil de repasse na tabela.",
            ));
        };
        let ouvinte = crate::repasse::OuvinteRepasse::iniciar(
            m.clone(),
            d.sessao.clone(),
            d.perfil.clone(),
            cfg_rep.cabecalhos_permitidos.clone(),
        )
        .await?;
        amb.aplicar_repasse(qualquer, ouvinte.url_base());
        Some(ouvinte)
    } else {
        None
    };
    let mut args_cli = qualquer.argumentos.clone();
    let (extras_sessao, com_flag_sem_permissao) = montar_argumentos_extras_sessao(
        qualquer,
        Path::new(&d.pasta),
        pol.pastas_permitidas_reais(),
        d.modo.classe,
        pol.modo_permitido(ClasseModo::SemPermissao),
    );
    args_cli.extend(extras_sessao);
    let flags_pasta =
        processo::argumentos_de_pasta_perfil(qualquer, &pasta_perfil).map_err(|e| {
            erro_ag(
                contrato::PERFIL_PERMISSOES_INSEGURAS,
                format!("Subpasta do perfil inválida: {e}."),
            )
        })?;
    args_cli.extend(flags_pasta);
    // C12-05.2: log privado sob `<dados>/logs-sessao/<sessao>/acp.log` somente quando
    // a tabela configura `flag_log_sessao` E confirma `log_suporta_o_append = true`.
    let log_sessao = if let Some(ref flag_log) = qualquer.sessao.flag_log_sessao
        && qualquer.sessao.log_suporta_o_append
    {
        let g = GerenciadorLogSessao::preparar(&m.pastas.dados, &d.sessao, true).map_err(|e| {
            erro_ag(
                contrato::AGENTE_FALHOU_AO_INICIAR,
                format!("Não foi possível preparar o log privado da sessão: {e}."),
            )
        })?;
        args_cli.push(flag_log.clone());
        args_cli.push(g.caminho().to_string_lossy().into_owned());
        Some(g)
    } else {
        None
    };
    let mcp: Vec<acp::ServidorMcp> = d
        .servidores_ferramentas
        .iter()
        .map(|s| acp::ServidorMcp {
            nome: s.nome.clone(),
            comando: m.exe_motor.display().to_string(),
            args: vec![
                "ponte-mcp".into(),
                "--sessao".into(),
                d.sessao.clone(),
                "--servidor".into(),
                s.nome.clone(),
            ],
        })
        .collect();

    // Se a ponte Unix já estiver ativa (ex.: reabertura ou troca de perfil),
    // zera a prontidão de `tools/list` antes do novo processo iniciar o MCP.
    crate::ponte::reiniciar_prontidao(&d.sessao);

    if m.cfg.anfitriao_persistente {
        let boot = anfitriao::preparar_bootstrap(
            &d.sessao,
            identidade_dono(d),
            &exe,
            &args_cli,
            &amb,
            pol.regras.privilegio_liberado,
        );
        let (cliente, mut rx, _snap, desc) = anfitriao::subir(
            &m.exe_motor,
            &m.pastas,
            boot,
            m.cfg.teto_diario_anfitriao_bytes,
            m.cfg.prazo_orfao_anfitriao,
        )
        .await
        .map_err(|e| {
            processo::limpar_pastas_da_sessao(&pasta_sessao);
            erro_ag(
                contrato::AGENTE_FALHOU_AO_INICIAR,
                format!("O anfitrião do agente não subiu: {e}."),
            )
        })?;
        // Encerra o anfitrião e o agente, apaga os artefatos e as pastas da sessão.
        let falha_host = |e: Erro| {
            anfitriao::encerrar_por_descritor(&m.pastas, &desc);
            e
        };
        let mut anuncio = match tokio::time::timeout(
            Duration::from_secs(30),
            cliente.inicializar("motor", crate::VERSAO_MOTOR),
        )
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                return Err(falha_host(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    format!("initialize falhou: {e}"),
                )));
            }
            Err(_) => {
                return Err(falha_host(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O agente não respondeu ao initialize.",
                )));
            }
        };
        if !qualquer.usa_adaptador_interno()
            && anuncio.protocolo != u64::from(motor_acp::VERSAO_ACP)
        {
            return Err(falha_host(erro_ag(
                contrato::AGENTE_PROTOCOLO,
                "O agente não fala ACP versão 1.",
            )));
        }
        let versao = qualquer.versao_de(&anuncio);
        let Some(entrada_tab) = m.tabela.entrada(&d.agente, &versao).cloned() else {
            let mut e = erro_ag(
                contrato::AGENTE_VERSAO_DESCONHECIDA,
                format!("A versão {versao} do agente não está na tabela de agentes."),
            );
            e.detalhes = Some(json!({"versao": versao}));
            return Err(falha_host(e));
        };
        // Entrada que a tabela ainda não valida para sessão (falta medição).
        if let Some(motivo) = &entrada_tab.desligada {
            let mut e = erro_ag(
                contrato::AGENTE_VERSAO_DESCONHECIDA,
                format!("A entrada da tabela para este agente está desligada: {motivo}"),
            );
            e.detalhes = Some(json!({"versao": versao, "desligada": motivo}));
            return Err(falha_host(e));
        }
        // Agente sem `agentInfo` (a versão veio de outro lugar, pela tabela): o
        // anúncio leva o nome da tabela e a versão lida, para o contrato.
        if anuncio.agente.get("version").and_then(Value::as_str) != Some(versao.as_str()) {
            let nome = anuncio
                .agente
                .get("name")
                .cloned()
                .unwrap_or_else(|| json!(entrada_tab.nome));
            anuncio.agente = json!({"name": nome, "version": versao});
        }
        let meta = meta_da_sessao(
            &entrada_tab,
            pol.modo_permitido(ClasseModo::SemPermissao),
            d.carregar_config_pessoal,
            d.carregar_config_do_projeto,
        );
        let r = if nova {
            if d.instrucoes.is_some() && !anuncio.instrucoes {
                let mut e = erro_ag(
                    contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                    "O agente não aceita instruções anexadas.",
                );
                e.detalhes = Some(json!({"recurso": "instrucoes"}));
                return Err(falha_host(e));
            }
            cliente
                .nova_sessao(&d.pasta, &mcp, &meta, d.instrucoes.as_deref())
                .await
        } else {
            let id = d.sessao_acp.clone().unwrap_or_default();
            cliente
                .reabrir_sessao(&anuncio, &id, &d.pasta, &mcp, &meta)
                .await
        };
        let mut sa = r.map_err(|e| {
            if e.exige_login() {
                m.emitir(vec![EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({"perfil": d.perfil, "autenticado": false, "falta_login": true}),
                )]);
                return falha_host(erro_ag(
                    contrato::PERFIL_SEM_LOGIN,
                    "O agente diz que falta login neste perfil. Entre pelo fluxo do próprio agente: motor perfil login <perfil>.",
                ));
            }
            falha_host(erro_ag(
                contrato::AGENTE_FALHOU_AO_INICIAR,
                format!("O agente não abriu a sessão: {e}"),
            ))
        })?;
        let ultimo_ev = if !nova {
            descartar_reproducao_anfitriao(&d.sessao, &cliente, &mut rx).map_err(falha_host)?
        } else {
            0
        };
        // Agente que não anuncia modo nenhum pelo ACP: vale o modo em que a
        // tabela diz que ele roda, e só ele (a sessão não troca de modo).
        if sa.modos.is_empty()
            && let Some(fixo) = &entrada_tab.sessao.modo_fixo
        {
            sa.modos = vec![acp::Modo {
                id: fixo.clone(),
                nome: fixo.clone(),
                descricao: None,
            }];
            sa.modo_atual = Some(fixo.clone());
        }
        acrescentar_modo_do_motor(&entrada_tab, &mut sa.modos);
        let ag = AgenteVivo {
            transporte: TransporteAgente::Anfitriao {
                cliente,
                rx,
                pid_anfitriao: desc.pid_anfitriao,
                host_ns: desc.host_ns,
            },
            pid: desc.pid_agente,
            anuncio,
            entrada: entrada_tab,
            modos: sa.modos.clone(),
            opcoes: sa.opcoes_config.clone(),
            modo_inicial: sa.modo_atual.clone(),
            modo_por_opcao: sa.modo_por_opcao.clone(),
            com_flag_sem_permissao,
            log_sessao,
            _repasse: repasse,
        };
        return Ok((ag, sa, ultimo_ev));
    }

    let mut filho = processo::subir(
        &exe,
        &args_cli,
        Path::new(&d.pasta),
        amb,
        pol.regras.privilegio_liberado,
    )
    .map_err(|e| {
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        erro_ag(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            format!("O agente não subiu: {e}."),
        )
    })?;
    let pid = filho.id().unwrap_or(0) as i32;
    // SEG-06: aplica hierarquia explícita de `oom_score_adj` (agente=+200, filhos=+600)
    // com degradação graciosa se o kernel/contêiner recusar.
    if pid > 0 {
        let _ = processo::aplicar_oom_hierarquia(pid, &d.sessao);
    }
    let (Some(entrada), Some(saida)) = (filho.stdin.take(), filho.stdout.take()) else {
        processo::matar_arvore(pid);
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        return Err(erro_ag(
            contrato::AGENTE_FALHOU_AO_INICIAR,
            "Sem entrada ou saída padrão do agente.",
        ));
    };
    if let Some(err) = filho.stderr.take() {
        tokio::spawn(ler_stderr(d.sessao.clone(), m.clone(), err));
    }
    let falha = |pid: i32, e: Erro| {
        processo::matar_arvore(pid);
        processo::limpar_pastas_da_sessao(&pasta_sessao);
        e
    };
    if qualquer.usa_adaptador_interno() {
        let (con, mut rx) = ConexaoInterna::nova(entrada, saida);
        let mut anuncio_int = match tokio::time::timeout(
            Duration::from_secs(30),
            con.inicializar("motor", crate::VERSAO_MOTOR),
        )
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                return Err(falha(
                    pid,
                    erro_ag(
                        contrato::AGENTE_FALHOU_AO_INICIAR,
                        format!("initialize falhou: {e}"),
                    ),
                ));
            }
            Err(_) => {
                return Err(falha(
                    pid,
                    erro_ag(
                        contrato::AGENTE_FALHOU_AO_INICIAR,
                        "O agente não respondeu ao initialize.",
                    ),
                ));
            }
        };
        let mut anuncio = anuncio_interno_para_acp(anuncio_int.clone());
        let versao = qualquer.versao_de(&anuncio);
        let Some(entrada_tab) = m.tabela.entrada(&d.agente, &versao).cloned() else {
            let mut e = erro_ag(
                contrato::AGENTE_VERSAO_DESCONHECIDA,
                format!("A versão {versao} do agente não está na tabela de agentes."),
            );
            e.detalhes = Some(json!({"versao": versao}));
            return Err(falha(pid, e));
        };
        if let Some(motivo) = &entrada_tab.desligada {
            let mut e = erro_ag(
                contrato::AGENTE_VERSAO_DESCONHECIDA,
                format!("A entrada da tabela para este agente está desligada: {motivo}"),
            );
            e.detalhes = Some(json!({"versao": versao, "desligada": motivo}));
            return Err(falha(pid, e));
        }
        if anuncio.agente.get("version").and_then(Value::as_str) != Some(versao.as_str()) {
            let nome = anuncio
                .agente
                .get("name")
                .cloned()
                .unwrap_or_else(|| json!(entrada_tab.nome));
            anuncio.agente = json!({"name": nome, "version": versao});
            anuncio_int.agente = anuncio.agente.clone();
        }
        let meta = meta_da_sessao(
            &entrada_tab,
            pol.modo_permitido(ClasseModo::SemPermissao),
            d.carregar_config_pessoal,
            d.carregar_config_do_projeto,
        );
        let mcp_int = mcp_para_interno(&mcp);
        let r = if nova {
            if d.instrucoes.is_some() && !anuncio.instrucoes {
                let mut e = erro_ag(
                    contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                    "O agente não aceita instruções anexadas.",
                );
                e.detalhes = Some(json!({"recurso": "instrucoes"}));
                return Err(falha(pid, e));
            }
            con.nova_sessao(&d.pasta, &mcp_int, &meta, d.instrucoes.as_deref())
                .await
        } else {
            let id = d.sessao_acp.clone().unwrap_or_default();
            con.reabrir_sessao(&anuncio_int, &id, &d.pasta, &mcp_int, &meta)
                .await
        };
        let mut sa = r.map(sessao_interna_para_acp).map_err(|e| {
            if e.exige_login() {
                m.emitir(vec![EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({"perfil": d.perfil, "autenticado": false, "falta_login": true}),
                )]);
                return falha(
                    pid,
                    erro_ag(
                        contrato::PERFIL_SEM_LOGIN,
                        "O agente diz que falta login neste perfil. Entre pelo fluxo do próprio agente: motor perfil login <perfil>.",
                    ),
                );
            }
            falha(
                pid,
                erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    format!("O agente não abriu a sessão: {e}"),
                ),
            )
        })?;
        if !nova {
            descartar_reproducao_interno(&d.sessao, &con, &mut rx).map_err(|e| falha(pid, e))?;
        }
        if sa.modos.is_empty()
            && let Some(fixo) = &entrada_tab.sessao.modo_fixo
        {
            sa.modos = vec![acp::Modo {
                id: fixo.clone(),
                nome: fixo.clone(),
                descricao: None,
            }];
            sa.modo_atual = Some(fixo.clone());
        }
        acrescentar_modo_do_motor(&entrada_tab, &mut sa.modos);
        let ag = AgenteVivo {
            transporte: TransporteAgente::DiretoInterno { con, rx, filho },
            pid,
            anuncio,
            entrada: entrada_tab,
            modos: sa.modos.clone(),
            opcoes: sa.opcoes_config.clone(),
            modo_inicial: sa.modo_atual.clone(),
            modo_por_opcao: sa.modo_por_opcao.clone(),
            com_flag_sem_permissao,
            log_sessao,
            _repasse: repasse,
        };
        return Ok((ag, sa, 0));
    }
    let (con, rx) = Conexao::nova(entrada, saida);
    let mut anuncio = match tokio::time::timeout(
        Duration::from_secs(30),
        con.inicializar("motor", crate::VERSAO_MOTOR),
    )
    .await
    {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            return Err(falha(
                pid,
                erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    format!("initialize falhou: {e}"),
                ),
            ));
        }
        Err(_) => {
            return Err(falha(
                pid,
                erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O agente não respondeu ao initialize.",
                ),
            ));
        }
    };
    if anuncio.protocolo != u64::from(motor_acp::VERSAO_ACP) {
        return Err(falha(
            pid,
            erro_ag(
                contrato::AGENTE_PROTOCOLO,
                "O agente não fala ACP versão 1.",
            ),
        ));
    }
    let versao = qualquer.versao_de(&anuncio);
    let Some(entrada_tab) = m.tabela.entrada(&d.agente, &versao).cloned() else {
        let mut e = erro_ag(
            contrato::AGENTE_VERSAO_DESCONHECIDA,
            format!("A versão {versao} do agente não está na tabela de agentes."),
        );
        e.detalhes = Some(json!({"versao": versao}));
        return Err(falha(pid, e));
    };
    // Entrada que a tabela ainda não valida para sessão (falta medição).
    if let Some(motivo) = &entrada_tab.desligada {
        let mut e = erro_ag(
            contrato::AGENTE_VERSAO_DESCONHECIDA,
            format!("A entrada da tabela para este agente está desligada: {motivo}"),
        );
        e.detalhes = Some(json!({"versao": versao, "desligada": motivo}));
        return Err(falha(pid, e));
    }
    // Agente sem `agentInfo` (a versão veio de outro lugar, pela tabela): o
    // anúncio leva o nome da tabela e a versão lida, para o contrato.
    if anuncio.agente.get("version").and_then(Value::as_str) != Some(versao.as_str()) {
        let nome = anuncio
            .agente
            .get("name")
            .cloned()
            .unwrap_or_else(|| json!(entrada_tab.nome));
        anuncio.agente = json!({"name": nome, "version": versao});
    }
    let meta = meta_da_sessao(
        &entrada_tab,
        pol.modo_permitido(ClasseModo::SemPermissao),
        d.carregar_config_pessoal,
        d.carregar_config_do_projeto,
    );
    let r = if nova {
        if d.instrucoes.is_some() && !anuncio.instrucoes {
            let mut e = erro_ag(
                contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                "O agente não aceita instruções anexadas.",
            );
            e.detalhes = Some(json!({"recurso": "instrucoes"}));
            return Err(falha(pid, e));
        }
        con.nova_sessao(&d.pasta, &mcp, &meta, d.instrucoes.as_deref())
            .await
    } else {
        let id = d.sessao_acp.clone().unwrap_or_default();
        con.reabrir_sessao(&anuncio, &id, &d.pasta, &mcp, &meta)
            .await
    };
    let mut sa = r.map_err(|e| {
        if e.exige_login() {
            // M-42: falta login, e quem diz é o agente (`auth_required` do
            // ACP). O motor não olha a pasta do perfil para saber.
            m.emitir(vec![EventoNovo::novo("conta.estado", None, None, json!({"perfil": d.perfil, "autenticado": false, "falta_login": true}))]);
            return falha(pid, erro_ag(contrato::PERFIL_SEM_LOGIN, "O agente diz que falta login neste perfil. Entre pelo fluxo do próprio agente: motor perfil login <perfil>."));
        }
        falha(pid, erro_ag(contrato::AGENTE_FALHOU_AO_INICIAR, format!("O agente não abriu a sessão: {e}")))
    })?;
    let mut rx = rx;
    if !nova {
        descartar_reproducao(&d.sessao, &con, &mut rx).map_err(|e| falha(pid, e))?;
    }
    // Agente que não anuncia modo nenhum pelo ACP: vale o modo em que a
    // tabela diz que ele roda, e só ele (a sessão não troca de modo).
    if sa.modos.is_empty()
        && let Some(fixo) = &entrada_tab.sessao.modo_fixo
    {
        sa.modos = vec![acp::Modo {
            id: fixo.clone(),
            nome: fixo.clone(),
            descricao: None,
        }];
        sa.modo_atual = Some(fixo.clone());
    }
    acrescentar_modo_do_motor(&entrada_tab, &mut sa.modos);
    let ag = AgenteVivo {
        transporte: TransporteAgente::Direto { con, rx, filho },
        pid,
        anuncio,
        entrada: entrada_tab,
        modos: sa.modos.clone(),
        opcoes: sa.opcoes_config.clone(),
        modo_inicial: sa.modo_atual.clone(),
        modo_por_opcao: sa.modo_por_opcao.clone(),
        com_flag_sem_permissao,
        log_sessao,
        _repasse: repasse,
    };
    Ok((ag, sa, 0))
}

/// M-37 no modo anfitrião persistente: descarta atualizações de reprodução do
/// histórico enviadas durante `session/load` ou `session/resume` e confirma o
/// último `ev_id` descartado para não reproduzir em eventual reinício.
fn descartar_reproducao_anfitriao(
    sessao: &str,
    cliente: &anfitriao::ClienteAnfitriao,
    rx: &mut mpsc::UnboundedReceiver<anfitriao::MensagemAnfitriao>,
) -> Result<u64, Erro> {
    let mut n = 0usize;
    let mut ultimo = 0u64;
    while let Ok(msg) = rx.try_recv() {
        match msg {
            anfitriao::MensagemAnfitriao::Desconectou => {
                return Err(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O anfitrião fechou a conexão ao reabrir a sessão.",
                ));
            }
            anfitriao::MensagemAnfitriao::Evento(reg) => {
                ultimo = ultimo.max(reg.ev_id);
                match reg.evento {
                    anfitriao::EventoAnfitriao::AgenteFechou { .. } => {
                        return Err(erro_ag(
                            contrato::AGENTE_FALHOU_AO_INICIAR,
                            "O agente fechou a conexão ao reabrir a sessão.",
                        ));
                    }
                    anfitriao::EventoAnfitriao::Permissao { interacao_id, .. } => {
                        let r = cliente.responder_permissao(
                            &interacao_id,
                            json!({"outcome": {"outcome": "cancelled"}}),
                            None,
                        );
                        tokio::spawn(async move {
                            let _ = r.await;
                        });
                    }
                    _ => n += 1,
                }
            }
            anfitriao::MensagemAnfitriao::ReplayFim { .. }
            | anfitriao::MensagemAnfitriao::Stderr(_) => {}
        }
    }
    if ultimo > 0 {
        cliente.ack(ultimo);
    }
    if n > 0 {
        eprintln!(
            "motor: [sessão {sessao}] {n} atualizações da reprodução do histórico descartadas (M-37)"
        );
    }
    Ok(ultimo)
}

/// M-37: ao reabrir a sessão (`session/load` ou `session/resume`), o agente
/// pode reproduzir o histórico como atualizações (o adaptador do Claude
/// repassa até uma marca de interrupção como fala do usuário). O motor já
/// tem o histórico gravado: nada da reprodução vira evento. Tudo o que o
/// agente mandou antes da resposta já está no canal (a leitura é em ordem).
fn descartar_reproducao(
    sessao: &str,
    con: &Conexao,
    rx: &mut mpsc::UnboundedReceiver<EntradaAcp>,
) -> Result<(), Erro> {
    let mut n = 0usize;
    while let Ok(e) = rx.try_recv() {
        match e {
            EntradaAcp::Fechou => {
                return Err(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O agente fechou a conexão ao reabrir a sessão.",
                ));
            }
            EntradaAcp::Permissao { id, .. } => con.permissao_cancelada(&id),
            _ => n += 1,
        }
    }
    if n > 0 {
        eprintln!(
            "motor: [sessão {sessao}] {n} atualizações da reprodução do histórico descartadas (M-37)"
        );
    }
    Ok(())
}

/// M-37 / C12-09.3: descarte completo de replay antes de entrar na máquina de turno real.
fn descartar_reproducao_interno(
    sessao: &str,
    con: &ConexaoInterna,
    rx: &mut mpsc::UnboundedReceiver<EntradaInterna>,
) -> Result<(), Erro> {
    let mut n = 0usize;
    while let Ok(e) = rx.try_recv() {
        match e {
            EntradaInterna::Fechou => {
                return Err(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O agente fechou a conexão ao reabrir a sessão.",
                ));
            }
            EntradaInterna::Permissao { id, .. } => con.permissao_cancelada(&id),
            _ => n += 1,
        }
    }
    if n > 0 {
        eprintln!(
            "motor: [sessão {sessao}] {n} atualizações da reprodução do histórico descartadas (M-37)"
        );
    }
    Ok(())
}

/// Categoria de opção de configuração do ACP para cada recurso do contrato.
fn categoria_do_recurso(recurso: &str) -> &'static str {
    match recurso {
        "modelo" => "model",
        _ => "thought_level",
    }
}

fn validar_opcao(ag: &AgenteVivo, recurso: &str, valor: &str) -> Result<acp::OpcaoConfig, Erro> {
    let Some(o) = acp::opcao_da_categoria(&ag.opcoes, categoria_do_recurso(recurso)) else {
        let mut e = erro_ag(
            contrato::AGENTE_RECURSO_NAO_SUPORTADO,
            format!("O agente não oferece a escolha de {recurso}."),
        );
        e.detalhes = Some(json!({"recurso": recurso}));
        return Err(e);
    };
    if !o.valores.iter().any(|(v, _, _)| v == valor) {
        let mut e = erro_ag(
            contrato::AGENTE_OPCAO_INDISPONIVEL,
            format!("O agente não oferece esse valor de {recurso}."),
        );
        e.detalhes = Some(
            json!({"recurso": recurso, "valor": valor, "oferecidos": o.valores.iter().map(|x| x.0.clone()).collect::<Vec<_>>()}),
        );
        return Err(e);
    }
    Ok(o)
}

/// Fixa o modelo ou o esforço pela opção de configuração da sessão no ACP
/// (`session/set_config_option`). Como no M-19, valor que o agente não
/// oferece é recusado, e o motor não escolhe outro.
async fn fixar_opcao(
    ag: &mut AgenteVivo,
    sessao_acp: &str,
    recurso: &str,
    valor: &str,
) -> Result<(), Erro> {
    let o = validar_opcao(ag, recurso, valor)?;
    if o.atual.as_deref() == Some(valor) {
        return Ok(());
    }
    let nao_fixou = || {
        let mut e = erro_ag(
            contrato::AGENTE_OPCAO_NAO_FIXADA,
            format!("O agente não confirmou o {recurso} pedido."),
        );
        e.detalhes = Some(json!({"recurso": recurso, "valor": valor}));
        e
    };
    let novas = match tokio::time::timeout(
        Duration::from_secs(15),
        ag.definir_opcao(sessao_acp, &o.id, valor),
    )
    .await
    {
        Ok(Ok(v)) => v,
        _ => return Err(nao_fixou()),
    };
    if !novas.is_null() {
        ag.opcoes = novas;
    }
    match acp::opcoes_config(&ag.opcoes)
        .into_iter()
        .find(|x| x.id == o.id)
    {
        Some(x) if x.atual.as_deref() == Some(valor) => Ok(()),
        _ => Err(nao_fixou()),
    }
}

async fn aguardar_mcp_antigravity_se_preciso(d: &DadosSessao) {
    if !d.servidores_ferramentas.is_empty()
        && matches!(
            d.agente.as_str(),
            "antigravity" | "gemini" | "codex" | "grok" | "opencode" | "deepseek"
        )
    {
        let nomes: Vec<String> = d
            .servidores_ferramentas
            .iter()
            .map(|s| s.nome.clone())
            .collect();
        let _ =
            crate::ponte::aguardar_ferramentas_prontas(&d.sessao, &nomes, Duration::from_secs(10))
                .await;
    }
}

async fn aplicar_modelo_e_esforco_opcoes(
    ag: &mut AgenteVivo,
    sessao_acp: &str,
    modelo: Option<&str>,
    esforco: Option<&str>,
) -> Result<(), Erro> {
    // BF-13/BF-27: pré-valida ambos antes de enviar qualquer mudança ao agente.
    if let Some(m) = modelo {
        let _ = validar_opcao(ag, "modelo", m)?;
    }
    if let Some(e) = esforco {
        let _ = validar_opcao(ag, "esforco", e)?;
    }
    if let Some(m) = modelo {
        fixar_opcao(ag, sessao_acp, "modelo", m).await?;
    }
    if let Some(e) = esforco {
        fixar_opcao(ag, sessao_acp, "esforco", e).await?;
    }
    Ok(())
}

/// Fixa modelo e esforço pedidos e confere que o modo continua o da sessão
/// (M-78: a troca de modelo não pode mudar o modo).
async fn fixar_modelo_e_esforco(
    ag: &mut AgenteVivo,
    sessao_acp: &str,
    modelo: Option<&str>,
    esforco: Option<&str>,
    modo: &str,
) -> Result<(), Erro> {
    aplicar_modelo_e_esforco_opcoes(ag, sessao_acp, modelo, esforco).await?;
    // Leo: no modo sem permissão do motor, o agente fica no modo base.
    let modo_ag = ag.entrada.modo_no_agente(modo).to_owned();
    if (modelo.is_some() || esforco.is_some())
        && let Some(o) = acp::opcao_da_categoria(&ag.opcoes, "mode")
        && o.atual.as_deref().is_some_and(|a| a != modo_ag)
    {
        let por_opcao = ag.modo_por_opcao.clone();
        if !pedir_modo(ag, sessao_acp, por_opcao.as_deref(), modo).await {
            return Err(erro_ag(
                contrato::AGENTE_MODO_NAO_FIXADO,
                "O agente mudou de modo com a troca de modelo e não voltou ao da sessão.",
            ));
        }
    }
    Ok(())
}

/// M-18, M-19, M-78: na partida/retomada fixa modelo e esforço ANTES do modo,
/// evitando `config_option_update` atrasado de `setSessionMode` sobrescrever modelo/esforço.
async fn fixar_modo_modelo_e_esforco_na_partida(
    ag: &mut AgenteVivo,
    sa: &acp::SessaoAgente,
    classe: ClasseModo,
    id_pedido: Option<&str>,
    modelo: Option<&str>,
    esforco: Option<&str>,
) -> Result<Modo, Erro> {
    let modo = validar_modo_pedido(ag, sa, classe, id_pedido)?;
    aplicar_modelo_e_esforco_opcoes(ag, &sa.id, modelo, esforco).await?;
    aplicar_modo_na_partida(ag, sa, &modo).await?;
    Ok(modo)
}

/// Busca eventual metadado nativo de grupo de cota de um valor de opção de modelo no JSON cru.
fn grupo_nativo_em_opcoes(opcoes_cruas: &Value, opcao_id: &str, valor: &str) -> Option<String> {
    fn procurar_lista(arr: &[Value], valor: &str) -> Option<String> {
        for item in arr {
            if item.get("value").and_then(Value::as_str) == Some(valor) {
                for chave in ["quotaGroup", "quota_group", "grupo_cota", "group"] {
                    if let Some(g) = item.get(chave).and_then(Value::as_str)
                        && !g.trim().is_empty()
                    {
                        return Some(g.trim().to_owned());
                    }
                }
                if let Some(meta) = item.get("_meta") {
                    for chave in ["quotaGroup", "quota_group", "grupo_cota", "group"] {
                        if let Some(g) = meta.get(chave).and_then(Value::as_str)
                            && !g.trim().is_empty()
                        {
                            return Some(g.trim().to_owned());
                        }
                    }
                }
            }
            if let Some(sub) = item.get("options").and_then(Value::as_array)
                && let Some(g) = procurar_lista(sub, valor)
            {
                return Some(g);
            }
        }
        None
    }
    let lista = opcoes_cruas.as_array()?;
    let op = lista
        .iter()
        .find(|o| o.get("id").and_then(Value::as_str) == Some(opcao_id))?;
    let itens = op.get("options").and_then(Value::as_array)?;
    procurar_lista(itens, valor)
}

/// Constrói `anuncio.opcoes` já enriquecendo valores de categoria `model` com `grupo_cota`
/// quando `[agente.grupos_cota]` está configurado (`C12-12.3`, `EP12-03`).
/// Retorna `(opcoes_json, modelos_desconhecidos)`.
pub(crate) fn opcoes_para_contrato_de(
    entrada: &EntradaTabela,
    opcoes_cruas: &Value,
) -> (Value, Vec<String>) {
    let mut desconhecidos = Vec::new();
    let usar_grupos = entrada.grupos_cota.configurado();
    let arr = acp::opcoes_config(opcoes_cruas)
        .into_iter()
        .map(|o| {
            let eh_modelo = o.categoria.as_deref() == Some("model");
            let valores: Vec<Value> = o
                .valores
                .iter()
                .map(|(v, n, d)| {
                    let mut item = json!({"valor": v, "nome": n, "descricao": d});
                    if eh_modelo && usar_grupos {
                        let meta_g = grupo_nativo_em_opcoes(opcoes_cruas, &o.id, v);
                        let res = entrada.grupos_cota.resolver(v, meta_g.as_deref());
                        item["grupo_cota"] = json!(res.grupo);
                        if res.desconhecido && !desconhecidos.iter().any(|x| x == v) {
                            desconhecidos.push(v.clone());
                        }
                    }
                    item
                })
                .collect();
            json!({
                "id": o.id,
                "categoria": o.categoria,
                "atual": o.atual,
                "valores": valores,
            })
        })
        .collect();
    (Value::Array(arr), desconhecidos)
}

/// Valores atuais das opções de modelo e esforço, para o contrato.
fn opcoes_para_contrato(ag: &AgenteVivo) -> (Value, Vec<String>) {
    opcoes_para_contrato_de(&ag.entrada, &ag.opcoes)
}

fn validar_modo_pedido(
    ag: &AgenteVivo,
    sa: &acp::SessaoAgente,
    classe: ClasseModo,
    id_pedido: Option<&str>,
) -> Result<Modo, Erro> {
    let id = match id_pedido {
        Some(i) => i.to_owned(),
        None => ag
            .entrada
            .modo_da_classe(classe)
            .map(str::to_owned)
            .ok_or_else(|| {
                erro_ag(
                    contrato::AGENTE_MODO_INDISPONIVEL,
                    "A tabela de agentes não tem um modo dessa classe para este agente.",
                )
            })?,
    };
    if ag.entrada.classe_do_modo(&id) != classe {
        return Err(erro_ag(
            contrato::AGENTE_MODO_INDISPONIVEL,
            "O modo pedido não é da classe pedida.",
        ));
    }
    if !sa.modos.iter().any(|m| m.id == id) {
        return Err(erro_ag(
            contrato::AGENTE_MODO_INDISPONIVEL,
            "O agente não oferece o modo pedido.",
        ));
    }
    Ok(Modo { classe, id })
}

async fn aplicar_modo_na_partida(
    ag: &mut AgenteVivo,
    sa: &acp::SessaoAgente,
    modo: &Modo,
) -> Result<(), Erro> {
    let atual = acp::opcao_da_categoria(&ag.opcoes, "mode")
        .and_then(|o| o.atual)
        .or_else(|| sa.modo_atual.clone());
    // Leo: o modo sem permissão do motor já vale se o agente está no modo base dele.
    if atual.as_deref() != Some(modo.id.as_str())
        && atual.as_deref() != Some(ag.entrada.modo_no_agente(&modo.id))
        && !pedir_modo(ag, &sa.id, sa.modo_por_opcao.as_deref(), &modo.id).await
    {
        return Err(erro_ag(
            contrato::AGENTE_MODO_NAO_FIXADO,
            "O agente não confirmou o modo pedido.",
        ));
    }
    Ok(())
}

/// M-18, M-19, M-78: fixa o modo pedido.
async fn fixar_modo(
    ag: &mut AgenteVivo,
    sa: &acp::SessaoAgente,
    classe: ClasseModo,
    id_pedido: Option<&str>,
) -> Result<Modo, Erro> {
    let modo = validar_modo_pedido(ag, sa, classe, id_pedido)?;
    // Leo: o modo sem permissão do motor já vale se o agente está no modo base dele.
    if sa.modo_atual.as_deref() != Some(modo.id.as_str())
        && sa.modo_atual.as_deref() != Some(ag.entrada.modo_no_agente(&modo.id))
        && !pedir_modo(ag, &sa.id, sa.modo_por_opcao.as_deref(), &modo.id).await
    {
        return Err(erro_ag(
            contrato::AGENTE_MODO_NAO_FIXADO,
            "O agente não confirmou o modo pedido.",
        ));
    }
    Ok(modo)
}

/// Pede ao agente o modo `modo`: `session/set_mode`, ou, quando o modo é
/// uma opção de configuração, `session/set_config_option` nela, conferindo
/// que a opção ficou com esse valor. `true`: confirmado.
async fn pedir_modo(
    ag: &mut AgenteVivo,
    sessao_acp: &str,
    por_opcao: Option<&str>,
    modo: &str,
) -> bool {
    // Leo: o modo sem permissão do motor vai ao agente como o modo base dele.
    let modo_ag = ag.entrada.modo_no_agente(modo).to_owned();
    let modo = modo_ag.as_str();
    let Some(opcao) = por_opcao else {
        return matches!(
            tokio::time::timeout(Duration::from_secs(15), ag.definir_modo(sessao_acp, modo)).await,
            Ok(Ok(()))
        );
    };
    let novas = match tokio::time::timeout(
        Duration::from_secs(15),
        ag.definir_opcao(sessao_acp, opcao, modo),
    )
    .await
    {
        Ok(Ok(v)) => v,
        _ => return false,
    };
    if !novas.is_null() {
        ag.opcoes = novas;
    }
    acp::opcoes_config(&ag.opcoes)
        .into_iter()
        .any(|o| o.id == opcao && o.atual.as_deref() == Some(modo))
}

fn anuncio_para_contrato(d: &DadosSessao, ag: &AgenteVivo) -> (Value, Vec<String>) {
    let a = &ag.anuncio;
    let (opcoes, desconhecidos) = opcoes_para_contrato(ag);
    (
        json!({
            "agente": {"id": d.agente, "nome": a.agente["name"], "versao": a.agente["version"]},
            "protocolo": a.protocolo,
            "capacidades": a.capacidades,
            "metodos_autenticacao": a.metodos_autenticacao,
            "modos": ag.modos.iter().map(|x| json!({"id": x.id, "nome": x.nome, "descricao": x.descricao, "classe": ag.entrada.classe_do_modo(&x.id).nome()})).collect::<Vec<_>>(),
            "modo_inicial": ag.modo_inicial,
            "opcoes": opcoes,
        }),
        desconhecidos,
    )
}

/// C12-14.2 / M12-06: dispara leitura programática `/usage --output-format json` em fundo
/// quando habilitada na tabela e respeitando a taxa máxima de `1/30 s` por perfil.
/// Nunca limpa `verificacao_pendente` (`C12-17.3`).
pub(crate) fn disparar_leitura_uso(m: Arc<Motor>, entrada: EntradaTabela, perfil: String) {
    if !entrada.capacidades.uso_programatico_habilitado {
        return;
    }
    let Some(cmd_uso) = entrada.sessao.comando_uso.clone() else {
        return;
    };
    if !m
        .controlador_uso
        .tentar_reservar(&perfil, std::time::Instant::now())
    {
        return;
    }
    tokio::spawn(async move {
        let Some(exe) = processo::achar_executavel(&cmd_uso.executavel) else {
            return;
        };
        if motor_provedor_interno::integridade::verificar_antes_de_subir(
            &m.pastas.dados,
            &entrada.id,
            &exe,
            entrada.sha256_binario.as_deref(),
        )
        .is_err()
        {
            return;
        }
        let pasta_cfg = m.segredos.pasta_config_do_perfil(&perfil);
        if processo::preparar_pastas_do_perfil(&entrada, &pasta_cfg).is_err() {
            return;
        }
        let marca = format!("uso-{}", uuid::Uuid::new_v4());
        let pasta_tmp = m.pastas.execucao.join(&marca);
        if caminhos::criar_pasta_privada(&pasta_tmp).is_err() {
            return;
        }
        let mut args = cmd_uso.argumentos.clone();
        if let Ok(extra) = processo::argumentos_de_pasta_perfil(&entrada, &pasta_cfg) {
            args.extend(extra);
        }
        let amb = AmbienteAgente::montar(&entrada, None, &pasta_cfg, None, &marca);
        let medido_em = time::OffsetDateTime::now_utc().unix_timestamp();
        let saida = match processo::subir(
            &exe,
            &args,
            &pasta_tmp,
            amb,
            m.politica().regras.privilegio_liberado,
        ) {
            Ok(mut filho) => {
                let pid = filho.id().unwrap_or(0) as i32;
                let mut stdout_opt = filho.stdout.take();
                let res = tokio::time::timeout(Duration::from_secs(15), async {
                    let mut buf = Vec::new();
                    if let Some(ref mut out) = stdout_opt {
                        use tokio::io::AsyncReadExt as _;
                        let _ = out.take(1024 * 1024).read_to_end(&mut buf).await;
                    }
                    let st = filho.wait().await;
                    (st, buf)
                })
                .await;
                match res {
                    Ok((Ok(st), buf)) if st.success() => Some(buf),
                    _ => {
                        if pid > 0 {
                            processo::matar_arvore(pid);
                        }
                        let _ = filho.wait().await;
                        None
                    }
                }
            }
            Err(_) => None,
        };
        processo::limpar_pastas_da_sessao(&pasta_tmp);
        let Some(bytes) = saida else {
            return;
        };
        let texto = String::from_utf8_lossy(&bytes);
        let Ok(leituras) = uso::parsear_uso_json(&texto, &entrada.grupos_cota) else {
            return;
        };
        if leituras.is_empty() {
            return;
        }
        let mut evs = Vec::with_capacity(leituras.len());
        for l in leituras {
            let mut d = json!({
                "perfil": perfil,
                "tipo": "uso",
                "grupo_cota": l.grupo_cota,
                "janela": l.janela,
                "uso_pct": l.uso_pct,
                "medido_em": medido_em,
                "fonte": "leitura_uso",
            });
            if let Some(ve) = l.volta_em {
                d["volta_em"] = json!(ve);
            }
            evs.push(EventoNovo::novo("limite", None, None, d));
        }
        m.emitir(evs);
    });
}

/// Pede ao servidor a credencial de cada servidor de ferramentas e liga a
/// ponte local (contrato, seção 7).
async fn credenciais_e_pontes(m: &Arc<Motor>, d: &DadosSessao) -> Result<(), Erro> {
    for s in &d.servidores_ferramentas {
        if m.credenciais
            .lock()
            .expect("cred")
            .contains_key(&(d.sessao.clone(), s.nome.clone()))
        {
            continue;
        }
        let payload = json!({"sessao": d.sessao, "servidor_ferramentas": s.nome, "url": s.url, "ferramentas": s.ferramentas});
        let r = match m
            .pedir_ao_servidor("credencial.emitir", payload.clone(), Duration::from_secs(30))
            .await
        {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                m.pedir_ao_servidor("credencial.emitir", payload, Duration::from_secs(30))
                    .await
                    .map_err(|e| {
                        let detalhe = e.mensagem.trim();
                        let msg = if detalhe.is_empty() {
                            "O servidor não emitiu a credencial do servidor de ferramentas."
                                .to_owned()
                        } else {
                            format!(
                                "O servidor não emitiu a credencial do servidor de ferramentas: {detalhe}"
                            )
                        };
                        erro_ag(contrato::FERRAMENTAS_CREDENCIAL_INDISPONIVEL, msg)
                    })?
            }
        };
        let (Some(valor), Some(id)) = (r["credencial"].as_str(), r["id"].as_str()) else {
            return Err(erro_ag(
                contrato::FERRAMENTAS_CREDENCIAL_INDISPONIVEL,
                "Credencial de servidor de ferramentas mal formada.",
            ));
        };
        let expira_ms = r["expira_em"]
            .as_str()
            .and_then(|t| {
                time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
            })
            .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as u64)
            .unwrap_or(agora_ms() + 600_000);
        m.mascara.registrar_ate(valor, expira_ms);
        m.credenciais.lock().expect("cred").insert(
            (d.sessao.clone(), s.nome.clone()),
            CredFerramentas {
                valor: valor.to_owned(),
                id: id.to_owned(),
                url: s.url.clone(),
                ferramentas: s.ferramentas.clone(),
                expira_ms,
            },
        );
        if let Err(e) = crate::ponte::iniciar(m.clone(), &d.sessao, &s.nome) {
            // Sem a ponte, a credencial sai da memória: guardada, ela faria a
            // próxima tentativa pular este servidor.
            m.credenciais
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(d.sessao.clone(), s.nome.clone()));
            return Err(erro_ag(
                contrato::INTERNO,
                format!("Não deu para ligar a ponte local: {e}"),
            ));
        }
    }
    // F12: `orq-chave` da sessão. Sem ele a sessão segue; só o comando falha.
    if let Err(e) = crate::orq_chave::iniciar(m.clone(), &d.sessao) {
        eprintln!("motor: orq-chave indisponível na sessão {}: {e}", d.sessao);
    }
    Ok(())
}

/// M-52: revoga as credenciais da sessão e as apaga da memória.
fn revogar_credenciais(m: &Arc<Motor>, sessao: &str) {
    let tinha = {
        let mut c = m.credenciais.lock().expect("cred");
        let antes = c.len();
        c.retain(|(s, _), _| s != sessao);
        antes != c.len()
    };
    if tinha {
        let m2 = m.clone();
        let s = sessao.to_owned();
        tokio::spawn(async move {
            let _ = m2
                .pedir_ao_servidor(
                    "credencial.revogar",
                    json!({"sessao": s}),
                    Duration::from_secs(10),
                )
                .await;
        });
    }
}

/// `sessao.abrir` (contrato, seção 4.3).
pub async fn abrir(m: Arc<Motor>, dados: Value, _chave: Option<String>) -> Resultado {
    let agente = texto(&dados, "agente")?.to_owned();
    let perfil = texto(&dados, "perfil")?.to_owned();
    let pasta = texto(&dados, "pasta")?.to_owned();
    let pol = m.politica();
    // M-11, M-69: sem política válida nada abre.
    pol.exigir_valida()?;
    if !m.tabela.conhece(&agente) {
        return Err(erro_ag(
            contrato::AGENTE_DESCONHECIDO,
            "Agente fora da tabela de agentes.",
        ));
    }
    pol.conferir_agente(&agente)?;
    let real = pol.conferir_pasta(Path::new(&pasta))?;
    let (classe, id_modo) = nucleo::classe_pedida(
        &m.tabela,
        &agente,
        dados.get("modo").unwrap_or(&Value::Null),
    )?;
    // M-14: o modo é conferido antes de o agente subir.
    pol.conferir_modo(classe)?;
    // M-77.
    if !processo::abrir_permitido(m.isolamento.as_ref(), pol.regras.abrir_sem_limites_impostos) {
        let mut e = Erro::da_politica(
            contrato::POLITICA_LIMITES_NAO_IMPOSTOS,
            "O motor não consegue impor limites de recurso nesta máquina e a política não libera abrir sessão assim.",
            "abrir_sem_limites_impostos",
        );
        e.detalhes = Some(json!({"motivo": m.isolamento.motivo()}));
        return Err(e);
    }
    let id = uuid::Uuid::new_v4().to_string();
    let Some(guarda_vaga) = m.reservar_vaga(&id) else {
        return Err(Erro::da_politica(
            contrato::POLITICA_TETO_SESSOES,
            "Teto de sessões acordadas (com o agente de pé) ao mesmo tempo.",
            "teto_sessoes_acordadas",
        ));
    };
    let p = m.segredos.perfil(&perfil).ok_or_else(|| {
        erro_ag(
            contrato::PERFIL_NAO_ENCONTRADO,
            "Perfil de credencial não encontrado nesta máquina.",
        )
    })?;
    let qualquer = m
        .tabela
        .agentes
        .iter()
        .find(|e| e.id == agente)
        .expect("conhecido");
    if p.agente != agente || !qualquer.aceita_perfil(p.tipo, p.repasse) {
        return Err(erro_ag(
            contrato::PERFIL_TIPO_NAO_ACEITO,
            "Este perfil não serve para este agente.",
        ));
    }
    // C12-04.3 / TC12-20: provedor com `rotinas_suportadas = false` recusa
    // `primeiro_pedido.origem == "rotina"` antes de subir qualquer processo.
    if !qualquer.suporta_rotinas()
        && dados
            .get("primeiro_pedido")
            .and_then(|pp| pp.get("origem"))
            .and_then(Value::as_str)
            == Some("rotina")
    {
        let mut e = erro_ag(
            contrato::AGENTE_RECURSO_NAO_SUPORTADO,
            "Este agente não aceita pedidos de rotina.",
        );
        e.detalhes = Some(json!({"recurso": "rotinas", "agente": agente}));
        return Err(e);
    }
    // Nona entrega (P-26 (a)): o tipo login no próprio agente só vale com a
    // política local liberando. A recusa vem antes de subir qualquer coisa.
    if p.tipo == crate::agentes::TipoCredencial::LoginNoAgente
        && !pol.regras.permitir_login_no_agente
    {
        let mut e = erro_ag(
            contrato::PERFIL_TIPO_NAO_ACEITO,
            "Perfil de login no próprio agente: a política local não libera (permitir_login_no_agente).",
        );
        e.detalhes = Some(json!({"regra": "permitir_login_no_agente"}));
        return Err(e);
    }
    // M-19 / C12-20.2: se nenhuma entrada da tabela para este agente oferece o modo pedido,
    // falha fechado com `agente.modo_indisponivel` antes de subir qualquer processo.
    let modo_na_tabela =
        m.tabela
            .agentes
            .iter()
            .filter(|e| e.id == agente)
            .any(|e| match &id_modo {
                Some(id) => e.classe_do_modo(id) == classe,
                None => e.modo_da_classe(classe).is_some(),
            });
    if !modo_na_tabela {
        return Err(erro_ag(
            contrato::AGENTE_MODO_INDISPONIVEL,
            "A tabela de agentes não tem um modo dessa classe para este agente.",
        ));
    }
    let guarda_abertura = m.reservar_abertura_perfil(&perfil)?;
    if let Err(e) = m.segredos.conferir_permissoes_raiz_perfil(&perfil) {
        m.emitir(vec![EventoNovo::novo(
            "erro",
            None,
            None,
            json!({
                "codigo": e.codigo,
                "mensagem": e.mensagem,
                "pode_repetir": e.pode_repetir,
                "perfil": perfil,
                "detalhes": e.detalhes,
            }),
        )]);
        return Err(e);
    }
    if p.tipo == crate::agentes::TipoCredencial::ChaveApi
        && !p.gerido
        && m.segredos.chave_do_perfil(&perfil).is_none()
    {
        m.emitir(vec![EventoNovo::novo(
            "conta.estado",
            None,
            None,
            json!({"perfil": perfil, "autenticado": false, "falta_login": true}),
        )]);
        return Err(erro_ag(
            contrato::PERFIL_SEM_LOGIN,
            "O perfil não tem chave de API.",
        ));
    }
    // M-47: a lista de reserva não tem mais de um perfil de login de
    // assinatura do mesmo fornecedor (contando o perfil da sessão).
    if let Some(l) = dados.get("reserva").filter(|v| !v.is_null()) {
        let l = l.as_array().ok_or_else(|| campo("/reserva"))?;
        let mut logins: Vec<(String, String)> = Vec::new();
        let mut anotar = |nome: &str, pp: &crate::segredos::Perfil| {
            if pp.tipo == crate::agentes::TipoCredencial::LoginNoAgente {
                let forn = m
                    .tabela
                    .agentes
                    .iter()
                    .find(|e| e.id == pp.agente)
                    .map(|e| e.fornecedor.clone())
                    .unwrap_or_default();
                if !logins.iter().any(|(n, _)| n == nome) {
                    logins.push((nome.to_owned(), forn));
                }
            }
        };
        anotar(&perfil, &p);
        for (i, it) in l.iter().enumerate() {
            let nome = it["perfil"]
                .as_str()
                .ok_or_else(|| campo(&format!("/reserva/{i}/perfil")))?;
            let pp = m.segredos.perfil(nome).ok_or_else(|| {
                erro_ag(
                    contrato::PERFIL_NAO_ENCONTRADO,
                    "Perfil da lista de reserva não encontrado nesta máquina.",
                )
            })?;
            anotar(nome, &pp);
        }
        let repetido = logins
            .iter()
            .enumerate()
            .find(|(i, (_, f))| logins[..*i].iter().any(|(_, g)| g == f));
        if let Some((_, (_, forn))) = repetido {
            let mut e = erro_ag(
                contrato::SESSAO_RESERVA_INVALIDA,
                "A lista de reserva tem mais de um perfil de login de assinatura do mesmo fornecedor (M-47).",
            );
            e.detalhes = Some(json!({"fornecedor": forn}));
            return Err(e);
        }
    }
    let mut servidores = Vec::new();
    if let Some(l) = dados.get("servidores_ferramentas") {
        let l = l
            .as_array()
            .ok_or_else(|| campo("/servidores_ferramentas"))?;
        for (i, s) in l.iter().enumerate() {
            let nome = s["nome"]
                .as_str()
                .filter(|n| nucleo::id_valido(n))
                .ok_or_else(|| campo(&format!("/servidores_ferramentas/{i}/nome")))?;
            let url = s["url"]
                .as_str()
                .ok_or_else(|| campo(&format!("/servidores_ferramentas/{i}/url")))?;
            if crate::tls::separar_endereco(url).is_none() || !url.starts_with("https://") {
                return Err(erro_ag(
                    contrato::FERRAMENTAS_ENDERECO_INVALIDO,
                    "Servidor de ferramentas só por https.",
                ));
            }
            let f: Vec<String> = s["ferramentas"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if f.is_empty() {
                return Err(campo(&format!("/servidores_ferramentas/{i}/ferramentas")));
            }
            servidores.push(ServidorFerramentas {
                nome: nome.into(),
                url: url.into(),
                ferramentas: f,
            });
        }
    }
    let mut pedidos_opcao: [Option<String>; 2] = [None, None];
    for (i, c) in ["modelo", "esforco"].into_iter().enumerate() {
        match dados.get(c) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if !s.is_empty() => pedidos_opcao[i] = Some(s.clone()),
            Some(_) => return Err(campo(&format!("/{c}"))),
        }
    }
    let [modelo, esforco] = pedidos_opcao;
    let mut d = DadosSessao {
        sessao: id.clone(),
        agente: agente.clone(),
        perfil: perfil.clone(),
        tipo_perfil: tipo_nome(p.tipo).into(),
        pasta: real.display().to_string(),
        modo: Modo {
            classe,
            id: id_modo
                .clone()
                .or_else(|| qualquer.modo_da_classe(classe).map(str::to_owned))
                .unwrap_or_default(),
        },
        modelo: modelo.clone(),
        esforco: esforco.clone(),
        estado: "livre".into(),
        interrompida: false,
        sessao_acp: None,
        fila: Vec::new(),
        fila_parada: false,
        fila_parada_por: None,
        motivo_espera: None,
        turno: None,
        servidores_ferramentas: servidores,
        carregar_config_pessoal: dados["carregar_config_pessoal"].as_bool().unwrap_or(false),
        carregar_config_do_projeto: dados["carregar_config_do_projeto"]
            .as_bool()
            .unwrap_or(false),
        instrucoes: dados["instrucoes"].as_str().map(str::to_owned),
        ultima_atividade: hora_agora(),
        contexto: None,
        pid: None,
        modo_antes_do_sempre: None,
        furos_consecutivos: 0,
        segundo_plano: None,
        segundo_plano_interno: None,
        turno_real: EstadoPersistidoTurno::default(),
        aviso_fila_emitido: false,
        host_ns: None,
        pid_anfitriao: None,
        ultimo_ev_host: 0,
        turno_prompt: None,
        turno_cancelado: false,
        hibernada_em: None,
    };
    credenciais_e_pontes(&m, &d).await.inspect_err(|_| {
        revogar_credenciais(&m, &id);
        crate::ponte::parar(&m, &id);
    })?;
    let falhou = |m: &Arc<Motor>, e: Erro| {
        revogar_credenciais(m, &id);
        crate::ponte::parar(m, &id);
        processo::limpar_pastas_da_sessao(&m.pastas.pastas_da_sessao(&id));
        e
    };
    let (mut ag, sa, ultimo_ev) = subir_agente(&m, &d, true)
        .await
        .map_err(|e| falhou(&m, e))?;
    let modo = match fixar_modo_modelo_e_esforco_na_partida(
        &mut ag,
        &sa,
        classe,
        id_modo.as_deref(),
        modelo.as_deref(),
        esforco.as_deref(),
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            ag.encerrar_definitivo(&m.pastas, &id).await;
            return Err(falhou(&m, e));
        }
    };
    aguardar_mcp_antigravity_se_preciso(&d).await;
    d.modo = modo;
    d.sessao_acp = Some(sa.id.clone());
    d.pid = Some(ag.pid);
    let (hns, hpid) = ag.host_info();
    d.host_ns = hns;
    d.pid_anfitriao = hpid;
    d.ultimo_ev_host = ultimo_ev;
    let (anuncio, modelos_desconhecidos) = anuncio_para_contrato(&d, &ag);
    let config_imposta = m.config_imposta(Some(&agente));
    let mut dados_aberta = json!({
        "agente": agente, "perfil": {"nome": perfil, "tipo": d.tipo_perfil}, "pasta": d.pasta,
        "modo": d.modo, "anuncio": anuncio, "config_imposta": config_imposta,
        "config_pessoal_carregada": d.carregar_config_pessoal,
        "servidores_ferramentas": d.servidores_ferramentas.iter().map(|s| s.nome.clone()).collect::<Vec<_>>(),
    });
    if let Some(x) = &d.modelo {
        dados_aberta["modelo"] = json!(x);
    }
    if let Some(x) = &d.esforco {
        dados_aberta["esforco"] = json!(x);
    }
    let mut evs = vec![
        EventoNovo::novo("sessao.aberta", Some(&id), None, dados_aberta),
        EventoNovo::novo("sessao.estado", Some(&id), None, json!({"estado": "livre"})),
    ];
    for mod_desc in modelos_desconhecidos {
        evs.push(m.aviso(
            Some(&id),
            "agente",
            &format!(
                "Modelo '{mod_desc}' fora das regras de grupo_cota da tabela; isolado em '{}'.",
                ag.entrada.grupos_cota.padrao_desconhecido
            ),
            json!({"detalhes": {"motivo": "modelo_sem_grupo_cota", "modelo": mod_desc}}),
        ));
    }
    if !m.isolamento.por_sessao() {
        evs.push(m.aviso(
            Some(&id),
            "limites_nao_impostos",
            "Sessão aberta sem limites de recurso impostos (liberado pela política).",
            json!({"detalhes": {"motivo": m.isolamento.motivo()}}),
        ));
    }
    if config_imposta["ativa"] == true {
        evs.push(m.aviso(
            Some(&id),
            "config_imposta",
            "Há configuração imposta pela máquina valendo para o agente.",
            json!({"detalhes": config_imposta}),
        ));
    }
    let dv = serde_json::to_value(&d).expect("serializa");
    if let Err(e) = m.arm.escrever(|t| {
        t.sessao(&id, &dv)?;
        for ev in evs {
            t.evento(ev)?;
        }
        Ok(())
    }) {
        ag.encerrar_definitivo(&m.pastas, &id).await;
        return Err(falhou(&m, e.para_contrato()));
    }
    m.confirmar_vaga_perfil(guarda_vaga, Some(&d.perfil));
    let mut res =
        json!({"sessao": id, "anuncio": anuncio, "modo": d.modo, "config_imposta": config_imposta});
    if let Some(x) = &d.modelo {
        res["modelo"] = json!(x);
    }
    if let Some(x) = &d.esforco {
        res["esforco"] = json!(x);
    }
    let tx = iniciar_ator(m.clone(), d, Some(ag));
    drop(guarda_abertura);
    if let Some(pp) = dados.get("primeiro_pedido").filter(|v| !v.is_null()) {
        let mut pd = pp.clone();
        pd["sessao"] = json!(id);
        let (rtx, rrx) = oneshot::channel();
        let _ = tx.send(Msg::Enviar {
            dados: pd,
            chave: None,
            r: rtx,
        });
        res["primeiro_pedido"] = match rrx.await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => json!({"erro": e}),
            Err(_) => Value::Null,
        };
    }
    Ok(res)
}

/// Prazo máximo do `initialize` em `agente.sondar`, com folga abaixo do
/// `prazo_comando_s` padrão do servidor (30 s) para devolver erro tipado
/// (`agente.falhou_ao_iniciar`) antes de o servidor responder `503 no_desconectado`.
pub(crate) const PRAZO_SONDAR_INICIALIZAR: Duration = Duration::from_secs(20);

/// Prazo curto para recolher o processo filho após `matar_arvore` na sondagem.
const PRAZO_SONDAR_ENCERRAR: Duration = Duration::from_secs(2);

/// `agente.sondar`: só o `initialize`, sem sessão nem conta.
pub async fn sondar(m: Arc<Motor>, dados: &Value) -> Resultado {
    sondar_com_prazo(m, dados, PRAZO_SONDAR_INICIALIZAR).await
}

pub(crate) async fn sondar_com_prazo(
    m: Arc<Motor>,
    dados: &Value,
    prazo_inicializar: Duration,
) -> Resultado {
    let agente = texto(dados, "agente")?;
    let Some(e) = m.tabela.entrada_para_instalada(agente) else {
        return Err(erro_ag(
            contrato::AGENTE_DESCONHECIDO,
            "Agente fora da tabela de agentes.",
        ));
    };
    let tipos: Vec<&str> = e.credenciais.tipos.iter().map(|t| tipo_nome(*t)).collect();
    let modos: Vec<Value> = e
        .modos
        .iter()
        .map(|(id, c)| json!({"id": id, "classe": c.nome()}))
        .collect();
    let Some(exe) = processo::achar_executavel(&e.executavel) else {
        return Ok(
            json!({"agente": agente, "instalado": false, "versao_conhecida": false, "tipos_credencial": tipos, "modos_conhecidos": modos}),
        );
    };
    // C12-03.2: guarda de integridade pré-spawn também na sondagem.
    if let Err(err) = motor_provedor_interno::integridade::verificar_antes_de_subir(
        &m.pastas.dados,
        &e.id,
        &exe,
        e.sha256_binario.as_deref(),
    ) {
        return Err(erro_ag(
            contrato::CLI_INTEGRIDADE_VIOLADA,
            format!("Integridade do executável recusada antes da sondagem: {err}."),
        ));
    }
    let mut amb = AmbienteAgente::montar(e, None, Path::new("/nonexistent"), None, "sondagem");
    if let Some(v) = &e.credenciais.pasta_config_variavel {
        amb.vars.remove(&std::ffi::OsString::from(v));
    }
    // Na sondagem não há perfil: as pastas extras (HOME inclusive) ficam
    // como no ambiente do motor.
    for v in e.credenciais.pastas_extras.keys() {
        let k = std::ffi::OsString::from(v);
        match std::env::var_os(v) {
            Some(x) => {
                amb.vars.insert(k, x);
            }
            None => {
                amb.vars.remove(&k);
            }
        }
    }
    let mut f = processo::subir(&exe, &e.argumentos, Path::new("/"), amb, false)
        .map_err(|x| erro_ag(contrato::AGENTE_FALHOU_AO_INICIAR, x.to_string()))?;
    let pid = f.id().unwrap_or(0) as i32;
    let (Some(i), Some(o)) = (f.stdin.take(), f.stdout.take()) else {
        processo::matar_arvore(pid);
        return Err(erro_ag(contrato::AGENTE_FALHOU_AO_INICIAR, "sem stdio"));
    };
    let a = if e.usa_adaptador_interno() {
        let (con, _rx) = ConexaoInterna::nova(i, o);
        let r = tokio::time::timeout(
            prazo_inicializar,
            con.inicializar("motor", crate::VERSAO_MOTOR),
        )
        .await;
        drop(con);
        processo::matar_arvore(pid);
        let _ = tokio::time::timeout(PRAZO_SONDAR_ENCERRAR, f.wait()).await;
        match r {
            Ok(Ok(a)) => anuncio_interno_para_acp(a),
            _ => {
                return Err(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O agente não respondeu ao initialize.",
                ));
            }
        }
    } else {
        let (con, _rx) = Conexao::nova(i, o);
        let r = tokio::time::timeout(
            prazo_inicializar,
            con.inicializar("motor", crate::VERSAO_MOTOR),
        )
        .await;
        drop(con);
        processo::matar_arvore(pid);
        let _ = tokio::time::timeout(PRAZO_SONDAR_ENCERRAR, f.wait()).await;
        match r {
            Ok(Ok(a)) => a,
            _ => {
                return Err(erro_ag(
                    contrato::AGENTE_FALHOU_AO_INICIAR,
                    "O agente não respondeu ao initialize.",
                ));
            }
        }
    };
    let versao = e.versao_de(&a);
    Ok(json!({
        "agente": agente, "instalado": true, "versao": versao,
        "versao_conhecida": m.tabela.entrada(agente, &versao).is_some(),
        "desligada": m.tabela.entrada(agente, &versao).and_then(|x| x.desligada.clone()),
        "anuncio": {"agente": {"id": agente, "nome": a.agente.get("name").cloned().unwrap_or_else(|| json!(e.nome)), "versao": versao}, "protocolo": a.protocolo,
            "capacidades": a.capacidades, "metodos_autenticacao": a.metodos_autenticacao},
        "tipos_credencial": tipos, "modos_conhecidos": modos,
    }))
}

/// CONV-88: o 2º plano gravado volta como prazo monotônico. O que falta
/// nunca passa do teto de 6 h, nem do início gravado mais 6 h: um
/// `expira_ms` adulterado ou um relógio adiantado não estica o trabalho.
/// O início monotônico é refeito pelo tempo já decorrido no relógio de parede
/// (entre 0 e o teto). Encurtado o prazo, o `expira_ms` gravado acompanha;
/// sem nada a correr, o 2º plano fica desligado (`teto_atingido`).
///
/// Devolve `(até quando, início)` no relógio monotônico, ou `None`.
pub fn retomar_segundo_plano(
    sp: &mut contrato::EstadoSegundoPlano,
    agora_ms: u64,
    agora: Instant,
) -> Option<(Instant, Instant)> {
    if !sp.ativo {
        return None;
    }
    let teto_ms = contrato::TETO_SEGUNDO_PLANO_SEGS * 1000;
    let mut restante = sp.expira_ms.saturating_sub(agora_ms).min(teto_ms);
    if sp.iniciado_ms > 0 {
        restante = restante.min(
            sp.iniciado_ms
                .saturating_add(teto_ms)
                .saturating_sub(agora_ms),
        );
    }
    if restante == 0 {
        sp.ativo = false;
        sp.expira_em = None;
        sp.expira_ms = 0;
        sp.motivo = Some("teto_atingido".into());
        return None;
    }
    let novo_fim_ms = agora_ms.saturating_add(restante);
    if novo_fim_ms < sp.expira_ms {
        sp.expira_ms = novo_fim_ms;
        let t =
            time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(novo_fim_ms) * 1_000_000)
                .unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        sp.expira_em = Some(hora_de(t));
    }
    let inicio = if sp.iniciado_ms > 0 {
        inicio_pelo_relogio(sp.iniciado_ms, agora_ms, agora)
    } else {
        agora
    };
    Some((agora + Duration::from_millis(restante), inicio))
}

/// CONV-88: início monotônico refeito pelo tempo já decorrido no relógio de
/// parede desde `iniciado_ms`, entre 0 e o teto de 6 h.
fn inicio_pelo_relogio(iniciado_ms: u64, agora_ms: u64, agora: Instant) -> Instant {
    let decorrido = agora_ms
        .saturating_sub(iniciado_ms)
        .min(contrato::TETO_SEGUNDO_PLANO_SEGS * 1000);
    agora
        .checked_sub(Duration::from_millis(decorrido))
        .unwrap_or(agora)
}

/// CONV-88: um pedido de `duracao` em 2º plano cabe no teto de 6 h? Confere
/// pelo relógio de parede, desde `iniciado_ms` (o que fica gravado), e pelo
/// monotônico, desde `inicio` (o que vale quando o relógio de parede volta).
/// O mais apertado dos dois decide.
pub fn cabe_no_teto_segundo_plano(
    iniciado_ms: u64,
    agora_ms: u64,
    inicio: Instant,
    agora: Instant,
    duracao: Duration,
) -> Result<(), &'static str> {
    const ATINGIDO: &str = "A sessão já atingiu o teto duro de 6 horas em 2º plano.";
    let limite_ms = iniciado_ms.saturating_add(contrato::TETO_SEGUNDO_PLANO_SEGS * 1000);
    let Some(limite_mono) = inicio.checked_add(padroes::TETO_SEGUNDO_PLANO) else {
        return Err(ATINGIDO);
    };
    if agora_ms >= limite_ms || agora >= limite_mono {
        return Err(ATINGIDO);
    }
    let duracao_ms = u64::try_from(duracao.as_millis()).unwrap_or(u64::MAX);
    if agora_ms.saturating_add(duracao_ms) > limite_ms
        || agora
            .checked_add(duracao)
            .is_none_or(|fim| fim > limite_mono)
    {
        return Err(
            "Extensão ultrapassaria o teto duro de 6 horas desde o início do trabalho em 2º plano.",
        );
    }
    Ok(())
}

struct EstadoInicialAtor {
    turno: Option<TurnoVivo>,
    negadas: HashSet<String>,
    matar_em: Option<(Instant, CodigoErro)>,
    perms: HashMap<String, PermViva>,
    perguntas: HashMap<String, PerguntaViva>,
    mcp_pendente_religar: bool,
    maquina: Option<MaquinaTurnoReal>,
}

fn iniciar_ator(
    m: Arc<Motor>,
    d: DadosSessao,
    ag: Option<AgenteVivo>,
) -> mpsc::UnboundedSender<Msg> {
    let maquina = ag
        .as_ref()
        .is_some_and(|a| a.entrada.usa_adaptador_interno())
        .then(|| MaquinaTurnoReal::nova(m.cfg.turno_real));
    iniciar_ator_com(
        m,
        d,
        ag,
        EstadoInicialAtor {
            turno: None,
            negadas: HashSet::new(),
            matar_em: None,
            perms: HashMap::new(),
            perguntas: HashMap::new(),
            mcp_pendente_religar: false,
            maquina,
        },
    )
}

fn iniciar_ator_com(
    m: Arc<Motor>,
    d: DadosSessao,
    ag: Option<AgenteVivo>,
    inicial: EstadoInicialAtor,
) -> mpsc::UnboundedSender<Msg> {
    let (tx, rx) = mpsc::unbounded_channel();
    m.registrar_sessao(&d.sessao, tx.clone());
    let mut d = d;
    let (segundo_plano_ate, segundo_plano_inicio) = match d.segundo_plano.as_mut() {
        Some(sp) => match retomar_segundo_plano(sp, agora_ms(), Instant::now()) {
            Some((ate, inicio)) => {
                m.marcar_segundo_plano(&d.sessao, true);
                (Some(ate), Some(inicio))
            }
            None => (None, None),
        },
        None => (None, None),
    };
    if d.segundo_plano_interno.as_ref().is_some_and(|s| s.ativo) {
        m.marcar_segundo_plano(&d.sessao, true);
    }
    let maquina = inicial.maquina.or_else(|| {
        ag.as_ref()
            .is_some_and(|a| a.entrada.usa_adaptador_interno())
            .then(|| MaquinaTurnoReal::nova(m.cfg.turno_real))
    });
    let proxima_leitura_uso = ag
        .as_ref()
        .is_some_and(|a| {
            a.entrada.capacidades.uso_programatico_habilitado
                && a.entrada.sessao.comando_uso.is_some()
        })
        .then(|| Instant::now() + uso::INTERVALO_LEITURA_USO);
    let modelo_efetivo_turno = inicial.turno.as_ref().and_then(|_| d.modelo.clone());
    let duravel_rx = m.arm.observar_duravel();
    let s = Sessao {
        m,
        d,
        rx,
        ag,
        maquina,
        encerrar_por_log_16mib: false,
        ultimo_check_log: None,
        modelo_efetivo_turno,
        texto_turno_buf: String::new(),
        texto_pos_ferramenta_buf: String::new(),
        ferramentas_concluidas_turno: 0,
        bloqueio_classificado_turno: false,
        proxima_leitura_uso,
        parar_segundo_plano: Vec::new(),
        turno: inicial.turno,
        perms: inicial.perms,
        perguntas: inicial.perguntas,
        segundo_plano_ate,
        segundo_plano_inicio,
        negadas: inicial.negadas,
        ferramentas: HashMap::new(),
        saidas: HashMap::new(),
        troca_autorizada: false,
        troca_por_sempre: None,
        modo_incerto: false,
        matar_em: inicial.matar_em,
        atividade: Instant::now(),
        aviso_retido: false,
        aviso_vaga: false,
        retidos_disco: Vec::new(),
        perdidos_disco: None,
        reagiu_disco: false,
        observada_ate: None,
        acks_pendentes: VecDeque::new(),
        duravel_rx,
        gravacoes: 0,
        ev_host: None,
        acks_presos: false,
        acks_refazer: None,
        regravar_em: None,
        regravar_espera: padroes::INTERVALO_DISCO_CHEIO,
        mcp_pendente_religar: inicial.mcp_pendente_religar,
        religar_mcp_em: None,
        religar_mcp_espera: padroes::ESPERA_INICIAL_RELIGAR_MCP,
    };
    tokio::spawn(s.rodar());
    tx
}

/// Falha fechada (ADR-001): o anfitrião vivo que este motor não adota fica com
/// tudo o que tem (processo, descritor, soquete, diário e pastas da sessão), e
/// a sessão volta em `erro`, com a fila parada e sem agente. O turno e as
/// permissões em aberto ficam gravados como estavam.
fn deixar_em_erro_com_anfitriao_vivo(
    m: &Arc<Motor>,
    mut d: DadosSessao,
    mut evs: Vec<EventoNovo>,
    mensagem: &str,
) {
    d.estado = "erro".into();
    // P-2: não é queda. O anfitrião antigo segue vivo, e a fila espera `fila.soltar`.
    d.parar_fila(parada::ANFITRIAO_VIVO);
    evs.push(EventoNovo::novo(
        "erro",
        Some(&d.sessao),
        d.turno.as_deref(),
        json!({"codigo": contrato::AGENTE_FALHOU_AO_INICIAR.codigo, "mensagem": mensagem, "pode_repetir": false}),
    ));
    evs.push(EventoNovo::novo(
        "sessao.estado",
        Some(&d.sessao),
        None,
        json!({"estado": "erro"}),
    ));
    evs.extend(ev_fila_na_partida(&d));
    if let Ok(dv) = serde_json::to_value(&d) {
        let _ = m.arm.escrever(|t| {
            t.sessao(&d.sessao, &dv)?;
            for ev in evs {
                t.evento(ev)?;
            }
            Ok(())
        });
    }
    let tx = iniciar_ator(m.clone(), d, None);
    let _ = tx.send(Msg::Andar);
}

/// P-2: a fila parou na partida do motor (queda com turno aberto, anfitrião vivo
/// que este motor não adota), antes de a sessão ter ator. Quem lê a cópia da
/// sessão no serviço (a entrega da Caixa, a vigia das filas, a tela) só fica
/// sabendo disso e do motivo por `fila.mudou`: sem ele, a cópia segue com o
/// motivo anterior, e uma fila que agora espera `fila.soltar` é lida como a
/// que a próxima mensagem retoma. O evento vai na mesma gravação da sessão.
fn ev_fila_na_partida(d: &DadosSessao) -> Option<EventoNovo> {
    let dv = serde_json::to_value(d).ok()?;
    Some(EventoNovo::novo(
        "fila.mudou",
        Some(&d.sessao),
        None,
        fila_para_contrato(&dv),
    ))
}

/// Depois de reiniciar o motor (ADR-001, M-22, M-57, M-58):
/// - em modo anfitrião persistente, adota cada anfitrião vivo sem repetir
///   `initialize`/`session/*`, preservando turnos e permissões pendentes;
/// - se o anfitrião morreu (ou em modo direto), aplica o caminho `M-58`
///   (`sessao.interrompida_por_reinicio` e fila parada);
/// - ao final, reconcilia anfitriões órfãos de sessões comprovadamente encerradas.
pub async fn restaurar(m: &Arc<Motor>) {
    let sessoes = m.arm.sessoes().unwrap_or_default();
    let pedidos = m.arm.pedidos().unwrap_or_default();
    let perguntas = m.arm.perguntas().unwrap_or_default();
    let mut sessoes_abertas: HashSet<String> = HashSet::new();

    for v in sessoes {
        let Ok(mut d) = serde_json::from_value::<DadosSessao>(v) else {
            continue;
        };
        if d.estado == "fechada" {
            continue;
        }
        sessoes_abertas.insert(d.sessao.clone());

        let mut evs = Vec::new();
        if let Some(sp) = d.segundo_plano.as_mut()
            && sp.ativo
            && (sp.expira_ms <= agora_ms()
                || (sp.iniciado_ms > 0
                    && sp
                        .iniciado_ms
                        .saturating_add(contrato::TETO_SEGUNDO_PLANO_SEGS * 1000)
                        <= agora_ms()))
        {
            sp.ativo = false;
            sp.expira_em = None;
            sp.expira_ms = 0;
            sp.motivo = Some("teto_atingido".into());
            evs.push(EventoNovo::novo(
                "sessao.segundo_plano",
                Some(&d.sessao),
                None,
                json!({"ativo": false, "teto_s": contrato::TETO_SEGUNDO_PLANO_SEGS, "motivo": "teto_atingido"}),
            ));
        }

        // ADR-001: tenta adotar o anfitrião persistente vivo da sessão.
        // F8: em perfil de repasse, o ouvinte local 127.0.0.1:<p>/r/<segredo> morre com o
        // processo anterior do motor, então o anfitrião antigo é encerrado para subir um ouvinte novo.
        let eh_repasse = m.segredos.perfil(&d.perfil).is_some_and(|p| p.repasse);
        if m.cfg.anfitriao_persistente && d.host_ns.is_some() {
            let dono = identidade_dono(&d);
            match anfitriao::adotar(&m.pastas, &dono, d.host_ns.as_deref(), d.ultimo_ev_host).await
            {
                anfitriao::ResultadoAdocao::Adotado {
                    cliente,
                    rx,
                    snapshot,
                    descritor,
                } => {
                    if eh_repasse
                        || (!snapshot.agente_vivo && snapshot.ultimo_ev_id <= d.ultimo_ev_host)
                    {
                        let _ = cliente.encerrar().await;
                        anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
                    } else {
                        match construir_adotado(
                            m, &mut d, &pedidos, &perguntas, cliente, rx, *snapshot, *descritor,
                            &mut evs,
                        )
                        .await
                        {
                            ResultadoConstrucaoAdotado::Adotado(
                                ag,
                                inicial,
                                pend_upd,
                                perg_upd,
                            ) => {
                                if (!evs.is_empty() || !pend_upd.is_empty() || !perg_upd.is_empty())
                                    && let Ok(dv) = serde_json::to_value(&d)
                                {
                                    let _ = m.arm.escrever(|t| {
                                        t.sessao(&d.sessao, &dv)?;
                                        for p in &pend_upd {
                                            t.pedido(p["pedido"].as_str().unwrap_or_default(), p)?;
                                        }
                                        for q in &perg_upd {
                                            t.pergunta(
                                                q["pergunta"].as_str().unwrap_or_default(),
                                                q,
                                            )?;
                                        }
                                        for ev in evs {
                                            t.evento(ev)?;
                                        }
                                        Ok(())
                                    });
                                }
                                m.marcar_viva_perfil(&d.sessao, Some(&d.perfil));
                                let tx = iniciar_ator_com(m.clone(), d, Some(*ag), *inicial);
                                let _ = tx.send(Msg::Andar);
                                continue;
                            }
                            ResultadoConstrucaoAdotado::Incompativel => {
                                // Snapshot incompatível com a tabela de agentes: falha fechada sem matar processo rival.
                                d.estado = "erro".into();
                                d.parar_fila(parada::ANFITRIAO_VIVO);
                                evs.push(EventoNovo::novo(
                                    "erro",
                                    Some(&d.sessao),
                                    d.turno.as_deref(),
                                    json!({"codigo": contrato::AGENTE_FALHOU_AO_INICIAR.codigo, "mensagem": "Anfitrião vivo incompatível com este motor; sessão marcada em erro sem encerrar o processo.", "pode_repetir": false}),
                                ));
                                evs.push(EventoNovo::novo(
                                    "sessao.estado",
                                    Some(&d.sessao),
                                    None,
                                    json!({"estado": "erro"}),
                                ));
                                evs.extend(ev_fila_na_partida(&d));
                                if let Ok(dv) = serde_json::to_value(&d) {
                                    let _ = m.arm.escrever(|t| {
                                        t.sessao(&d.sessao, &dv)?;
                                        for ev in evs {
                                            t.evento(ev)?;
                                        }
                                        Ok(())
                                    });
                                }
                                let tx = iniciar_ator(m.clone(), d, None);
                                let _ = tx.send(Msg::Andar);
                                continue;
                            }
                            ResultadoConstrucaoAdotado::EncerradoPorDescompasso(motivo) => {
                                // Anfitrião já cancelado e encerrado: avisa e cai no caminho limpo pós-reinício (dormindo ou M-58).
                                evs.push(m.aviso(
                                    Some(&d.sessao),
                                    "outro",
                                    &motivo,
                                    json!({"detalhes": {"motivo": "anfitriao_descompassado"}}),
                                ));
                            }
                        }
                    }
                }
                anfitriao::ResultadoAdocao::IncompativelVivo(motivo) => {
                    // Falha fechada: não encerra o processo nem sobe concorrente (ADR-001).
                    deixar_em_erro_com_anfitriao_vivo(
                        m,
                        d,
                        evs,
                        &format!("Anfitrião persistente vivo não pôde ser adotado: {motivo}."),
                    );
                    continue;
                }
                anfitriao::ResultadoAdocao::Ausente | anfitriao::ResultadoAdocao::Morto => {
                    // Cai no caminho M-58 abaixo.
                }
            }
        } else if let Ok(Some(desc)) = anfitriao::ler_descritor(&m.pastas, &d.sessao)
            && desc.versao == anfitriao::VERSAO_ANFITRIAO
        {
            anfitriao::encerrar_por_descritor(&m.pastas, &desc);
        }

        // Falha fechada (ADR-001): um anfitrião ainda vivo que este motor não
        // adota — versão incompatível, descritor ilegível, ou o modo anfitrião
        // desligado na configuração — fica como está. O caminho M-58 apagaria o
        // descritor, o soquete e o diário dele (e as pastas da sessão que o
        // agente dele usa) por baixo do processo. A sessão fica em erro, e
        // nenhum agente novo sobe por cima (`tem_anfitriao_vivo` em `subir_agente`).
        if anfitriao::tem_anfitriao_vivo(&m.pastas, &d.sessao) {
            deixar_em_erro_com_anfitriao_vivo(
                m,
                d,
                evs,
                "Há um anfitrião persistente ainda vivo que este motor não adota (versão incompatível, descritor ilegível ou modo anfitrião desligado): a sessão fica em erro sem encerrar o processo dele.",
            );
            continue;
        }

        // Caminho M-58 (modo direto ou anfitrião morto).
        let mut pend = Vec::new();
        let mut perg_pend = Vec::new();
        for p in pedidos
            .iter()
            .filter(|p| p["sessao"] == d.sessao.as_str() && p["estado"] == "pendente")
        {
            let mut p2 = p.clone();
            p2["estado"] = json!("sessao_reiniciou");
            evs.push(EventoNovo::novo(
                "permissao.encerrada",
                Some(&d.sessao),
                p["turno"].as_str(),
                json!({"pedido": p["pedido"], "motivo": "sessao_reiniciou"}),
            ));
            pend.push(p2);
        }
        for q in perguntas
            .iter()
            .filter(|q| q["sessao"] == d.sessao.as_str() && q["estado"] == "pendente")
        {
            let mut q2 = q.clone();
            q2["estado"] = json!("sessao_reiniciou");
            evs.push(EventoNovo::novo(
                "pergunta.respondida",
                Some(&d.sessao),
                q["turno"].as_str(),
                json!({"pergunta": q["pergunta"], "motivo": "sessao_reiniciou", "quem": "motor"}),
            ));
            perg_pend.push(q2);
        }
        if let Some(t) = d.turno.take() {
            d.estado = "erro".into();
            d.interrompida = true;
            // P-2: queda. O que já estava na fila espera; o `sessao.enviar`
            // seguinte (ou `fila.soltar`) retoma, sem refazer o turno interrompido.
            d.parar_fila(parada::QUEDA);
            anotar_queda(
                &d,
                contrato::SESSAO_INTERROMPIDA.codigo,
                "o motor voltou com um turno aberto",
            );
            evs.push(EventoNovo::novo(
                "erro",
                Some(&d.sessao),
                Some(&t),
                json!({"codigo": contrato::SESSAO_INTERROMPIDA.codigo, "mensagem": "O motor reiniciou com um turno aberto. Retome com fila.soltar ou sessao.enviar.", "pode_repetir": true}),
            ));
            evs.push(EventoNovo::novo(
                "sessao.estado",
                Some(&d.sessao),
                None,
                json!({"estado": "erro", "interrompida": true}),
            ));
            evs.extend(ev_fila_na_partida(&d));
        } else if d.estado != "erro" && d.estado != "dormindo" && d.estado != "parada_no_limite" {
            d.estado = "dormindo".into();
            evs.push(EventoNovo::novo(
                "sessao.estado",
                Some(&d.sessao),
                None,
                json!({"estado": "dormindo", "motivo": "reinicio_do_motor"}),
            ));
        }
        // M-53: o agente do motor anterior pode ter sobrado (ele roda numa
        // sessão Unix própria); a árvore dele é encerrada.
        if let Some(pid) = d.pid.filter(|p| processo::e_da_sessao(*p, &d.sessao)) {
            processo::matar_arvore(pid);
        }
        if let Some(pid_h) = d
            .pid_anfitriao
            .filter(|p| anfitriao::e_anfitriao_da_sessao(*p, &d.sessao))
        {
            processo::matar_arvore(pid_h);
        }
        anfitriao::remover_artefatos(&m.pastas, &d.sessao);
        processo::limpar_pastas_da_sessao(&m.pastas.pastas_da_sessao(&d.sessao));
        d.pid = None;
        d.host_ns = None;
        d.pid_anfitriao = None;
        d.ultimo_ev_host = 0;
        d.turno_prompt = None;
        if !d.servidores_ferramentas.is_empty() {
            m.revogar_na_conexao
                .lock()
                .expect("revogar")
                .push(d.sessao.clone());
        }
        let dv = serde_json::to_value(&d).expect("serializa");
        let _ = m.arm.escrever(|t| {
            t.sessao(&d.sessao, &dv)?;
            for p in &pend {
                t.pedido(p["pedido"].as_str().unwrap_or_default(), p)?;
            }
            for q in &perg_pend {
                t.pergunta(q["pergunta"].as_str().unwrap_or_default(), q)?;
            }
            for ev in evs {
                t.evento(ev)?;
            }
            Ok(())
        });
        let tx = iniciar_ator(m.clone(), d, None);
        let _ = tx.send(Msg::Andar);
    }

    // Reconciliação conservadora de anfitriões órfãos de sessões comprovadamente encerradas.
    anfitriao::reconciliar_orfaos(&m.pastas, &sessoes_abertas).await;
    // C12-05.2: remove pastas residuais em `<dados>/logs-sessao/` de sessões fechadas.
    log_sessao::limpar_logs_orfaos(&m.pastas.dados, &sessoes_abertas);
}

enum ResultadoConstrucaoAdotado {
    Adotado(
        Box<AgenteVivo>,
        Box<EstadoInicialAtor>,
        Vec<Value>,
        Vec<Value>,
    ),
    Incompativel,
    EncerradoPorDescompasso(String),
}

/// M-74: as chamadas já negadas no turno, pelos pedidos gravados: por pessoa,
/// vencidas ou pelo teto de pedidos. A memória do motor caiu com ele, e uma
/// chamada negada antes da religada que avance depois dela continua a cancelar o
/// turno.
fn negadas_do_turno(pedidos: &[Value], sessao: &str, turno: &str) -> HashSet<String> {
    pedidos
        .iter()
        .filter(|p| p["sessao"] == sessao && p["turno"] == turno)
        .filter(|p| {
            p["negada"] == true
                || matches!(
                    p["estado"].as_str(),
                    Some("vencida") | Some("teto_de_pedidos")
                )
        })
        .filter_map(|p| p["chamada"].as_str().map(str::to_owned))
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn construir_adotado(
    m: &Arc<Motor>,
    d: &mut DadosSessao,
    pedidos: &[Value],
    perguntas: &[Value],
    cliente: anfitriao::ClienteAnfitriao,
    rx: mpsc::UnboundedReceiver<anfitriao::MensagemAnfitriao>,
    snapshot: anfitriao::SnapshotAnfitriao,
    descritor: anfitriao::DescritorAnfitriao,
    evs: &mut Vec<EventoNovo>,
) -> ResultadoConstrucaoAdotado {
    let Some(anuncio_val) = snapshot.anuncio.as_ref() else {
        return ResultadoConstrucaoAdotado::Incompativel;
    };
    let Some(sessao_res) = snapshot.sessao_resultado.as_ref() else {
        return ResultadoConstrucaoAdotado::Incompativel;
    };
    // EP12-02 (viii): consulta a tabela antes de exigir protocolo ACP v1,
    // liberando `transporte = adaptador_interno`.
    let Some(qualquer) = m.tabela.entrada_para_instalada(&d.agente) else {
        return ResultadoConstrucaoAdotado::Incompativel;
    };
    let mut anuncio = acp::anuncio_do_resultado(anuncio_val);
    if !qualquer.usa_adaptador_interno() && anuncio.protocolo != u64::from(motor_acp::VERSAO_ACP) {
        return ResultadoConstrucaoAdotado::Incompativel;
    }
    let versao = qualquer.versao_de(&anuncio);
    let Some(entrada_tab) = m.tabela.entrada(&d.agente, &versao).cloned() else {
        return ResultadoConstrucaoAdotado::Incompativel;
    };
    if entrada_tab.desligada.is_some() {
        return ResultadoConstrucaoAdotado::Incompativel;
    }
    if anuncio.agente.get("version").and_then(Value::as_str) != Some(versao.as_str()) {
        let nome = anuncio
            .agente
            .get("name")
            .cloned()
            .unwrap_or_else(|| json!(entrada_tab.nome));
        anuncio.agente = json!({"name": nome, "version": versao});
    }
    let sid = snapshot
        .sessao_acp
        .clone()
        .or_else(|| d.sessao_acp.clone())
        .unwrap_or_default();
    let mut sa = acp::sessao_do_resultado(sid.clone(), sessao_res);
    let mut opcoes = if !snapshot.opcoes_config.is_null() {
        snapshot.opcoes_config.clone()
    } else {
        sa.opcoes_config.clone()
    };
    // Agente que não anuncia modo nenhum pelo ACP: o da tabela (como na subida).
    if sa.modos.is_empty()
        && let Some(fixo) = &entrada_tab.sessao.modo_fixo
    {
        sa.modos = vec![acp::Modo {
            id: fixo.clone(),
            nome: fixo.clone(),
            descricao: None,
        }];
        sa.modo_atual = Some(fixo.clone());
    }
    acrescentar_modo_do_motor(&entrada_tab, &mut sa.modos);

    // 1. Confere coerência de turno entre o anfitrião e o `redb` ANTES de mutar
    // estado ou emitir eventos: se o anfitrião segura um turno que o `redb` não
    // conhece (ou outro `turno_id`), cancela e encerra o anfitrião para cair no
    // caminho limpo pós-reinício (nunca deixa a sessão travada em `-32002`).
    if let Some(ref th) = snapshot.turno_ativo
        && d.turno.as_deref() != Some(th.turno_id.as_str())
    {
        if !sid.is_empty() && !th.concluido {
            cliente.cancelar(&sid);
        }
        let _ = cliente.encerrar().await;
        anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
        return ResultadoConstrucaoAdotado::EncerradoPorDescompasso(
            "Anfitrião tinha um turno não confirmado ou divergente do armazenamento e foi encerrado na retomada.".into(),
        );
    }

    // 2. Reconcilia o modo vivo do anfitrião com `d.modo.id` gravado no `redb`
    // (ex.: queda entre `session/set_mode` e o commit durável do `redb`).
    let mut modo_reconciliado = None;
    // Modo por opção de configuração: o modo vivo é o valor dessa opção (o
    // anfitrião atualiza o cache a cada `session/set_config_option`).
    let modo_vivo = match sa.modo_por_opcao.as_deref() {
        Some(id) => acp::opcoes_config(&opcoes)
            .into_iter()
            .find(|o| o.id == id)
            .and_then(|o| o.atual),
        None => snapshot.modo_atual.clone(),
    };
    // Leo: o modo sem permissão do motor vive no agente como o modo base.
    let modo_no_agente = entrada_tab.modo_no_agente(&d.modo.id).to_owned();
    if snapshot.agente_vivo
        && !sid.is_empty()
        && modo_vivo.as_deref().is_some_and(|mh| mh != modo_no_agente)
    {
        let voltou = match sa.modo_por_opcao.as_deref() {
            None => matches!(
                tokio::time::timeout(
                    Duration::from_secs(5),
                    cliente.definir_modo(&sid, &modo_no_agente),
                )
                .await,
                Ok(Ok(()))
            ),
            Some(id) => match tokio::time::timeout(
                Duration::from_secs(5),
                cliente.definir_opcao(&sid, id, &modo_no_agente),
            )
            .await
            {
                Ok(Ok(novas)) => {
                    if !novas.is_null() {
                        opcoes = novas;
                    }
                    acp::opcoes_config(&opcoes)
                        .into_iter()
                        .any(|o| o.id == id && o.atual.as_deref() == Some(modo_no_agente.as_str()))
                }
                _ => false,
            },
        };
        if voltou {
            modo_reconciliado = Some(d.modo.id.clone());
        } else {
            if snapshot.turno_ativo.as_ref().is_some_and(|t| !t.concluido) {
                cliente.cancelar(&sid);
            }
            let _ = cliente.encerrar().await;
            anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
            return ResultadoConstrucaoAdotado::EncerradoPorDescompasso(
                "Anfitrião em modo divergente do armazenamento recusou reconciliação na retomada e foi encerrado.".into(),
            );
        }
    }

    // 3. Coerência entre `redb` e o anfitrião vivo (`ADR-001` + `C12-04.1` / `EP12-06(b)`).
    let usa_interno = entrada_tab.usa_adaptador_interno();
    if usa_interno && snapshot.agente_vivo {
        // Caso 2 (`C12-04.1`): queda exata entre gravar `prompt_rpc_concluido = true`
        // no `redb` e enviar `TrabalhoAtivo`/`ack(PromptFim)` ao anfitrião.
        if let Some(ref tid) = d.turno
            && snapshot
                .turno_ativo
                .as_ref()
                .is_some_and(|th| th.turno_id == *tid && th.resultado_ev_id.is_some())
            && snapshot.trabalho_ativo.is_none()
        {
            cliente.trabalho_ativo(true, Some(tid));
        }

        // Caso 3 (`C12-04.1`): `d.turno == None` com comando promovido em 2º plano.
        if d.turno.is_none() && snapshot.turno_ativo.is_none() {
            let tem_sp_redb = !d.turno_real.ferramentas_em_segundo_plano.is_empty();
            let ta_sp_ok = matches!(
                snapshot.trabalho_ativo,
                Some(anfitriao::TrabalhoAtivoResumo { turno_id: None })
            );
            if tem_sp_redb && !ta_sp_ok {
                let _ = cliente.encerrar().await;
                anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
                return ResultadoConstrucaoAdotado::EncerradoPorDescompasso(
                    "Anfitrião sem marca de trabalho ativo em 2º plano foi encerrado na retomada."
                        .into(),
                );
            }
            if !tem_sp_redb && snapshot.trabalho_ativo.is_some() {
                let _ = cliente.encerrar().await;
                anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
                return ResultadoConstrucaoAdotado::EncerradoPorDescompasso(
                    "Anfitrião tinha trabalho ativo divergente do armazenamento e foi encerrado na retomada."
                        .into(),
                );
            }
        }
    }

    if let Some(ref tid) = d.turno
        && snapshot.turno_ativo.is_none()
        && snapshot.agente_vivo
    {
        // Caso 1 (`C12-04.1`): pós-`ack(PromptFim)` em `AguardandoPassos`/`JanelaSossego`
        // ou turno espontâneo — o anfitrião carrega `trabalho_ativo == Some(tid)`.
        let caso1_interno = usa_interno
            && (d.turno_real.prompt_rpc_concluido || d.turno_real.turno_espontaneo)
            && snapshot
                .trabalho_ativo
                .as_ref()
                .and_then(|ta| ta.turno_id.as_deref())
                == Some(tid.as_str());
        if !caso1_interno {
            let host_tem_novos = snapshot.ultimo_ev_id > d.ultimo_ev_host;
            let pode_reenviar = !host_tem_novos
                && !d.turno_cancelado
                && d.turno_prompt.as_ref().is_some_and(|pc| pc.turno == *tid);
            if pode_reenviar && let Some(ref pc) = d.turno_prompt {
                let rx_envio = cliente.enviar_prompt(&pc.turno, &sid, &pc.blocos, &pc.meta, false);
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(5), rx_envio).await,
                    Ok(Ok(Ok(_)))
                ) {
                    let _ = cliente.encerrar().await;
                    anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
                    return ResultadoConstrucaoAdotado::EncerradoPorDescompasso(
                        "Falha ao reenviar prompt confirmado ao anfitrião na retomada; anfitrião encerrado.".into(),
                    );
                }
            } else {
                let _ = cliente.encerrar().await;
                anfitriao::encerrar_por_descritor(&m.pastas, &descritor);
                return ResultadoConstrucaoAdotado::EncerradoPorDescompasso(
                    "Anfitrião vivo sem o turno gravado no armazenamento foi encerrado na retomada."
                        .into(),
                );
            }
        }
    }

    d.pid = Some(descritor.pid_agente);
    d.pid_anfitriao = Some(descritor.pid_anfitriao);
    d.host_ns = Some(descritor.host_ns.clone());
    if !sid.is_empty() {
        d.sessao_acp = Some(sid.clone());
    }

    // Restaura permissões pendentes sem duplicar `permissao.pedida`.
    let mut perms = HashMap::new();
    let mut pend_upd = Vec::new();
    let agora_m = agora_ms();
    let agora_i = Instant::now();
    for p in pedidos
        .iter()
        .filter(|p| p["sessao"] == d.sessao.as_str() && p["estado"] == "pendente")
    {
        let pid = p["pedido"].as_str().unwrap_or_default().to_owned();
        let iid = p["interacao_id"].as_str();
        let inter = iid.and_then(|id| {
            snapshot
                .interacoes_pendentes
                .iter()
                .find(|i| i.interacao_id == id)
        });
        match inter {
            Some(i) if !i.respondida => {
                let permitidas: HashSet<&str> = p["opcoes"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|o| o["opcao"].as_str()).collect())
                    .unwrap_or_default();
                let opcoes_p: Vec<acp::Opcao> = match acp::traduzir_linha_agente(&i.linha_acp) {
                    acp::LinhaAcpTraduzida::Permissao { pedido, .. } => pedido
                        .opcoes
                        .into_iter()
                        .filter(|o| permitidas.contains(o.id.as_str()))
                        .collect(),
                    _ => Vec::new(),
                };
                let falta_ms = p["vence_ms"].as_u64().unwrap_or(0).saturating_sub(agora_m);
                perms.insert(
                    pid,
                    PermViva {
                        id_rpc: IdPermissao::Anfitriao(i.interacao_id.clone()),
                        chamada: p["chamada"].as_str().unwrap_or_default().to_owned(),
                        opcoes: opcoes_p,
                        vence: agora_i + Duration::from_millis(falta_ms),
                        tipo: tipo_ferramenta_estatico(
                            p["tipo_ferramenta"].as_str().unwrap_or("outro"),
                        ),
                    },
                );
            }
            Some(_) => {
                // Já foi respondida no anfitrião: o evento `InteracaoRespondida`
                // virá no replay em ordem causal para encerrá-la no `redb`.
            }
            None => {
                let mut p2 = p.clone();
                p2["estado"] = json!("sessao_reiniciou");
                evs.push(EventoNovo::novo(
                    "permissao.encerrada",
                    Some(&d.sessao),
                    p["turno"].as_str(),
                    json!({"pedido": p["pedido"], "motivo": "sessao_reiniciou"}),
                ));
                pend_upd.push(p2);
            }
        }
    }

    // Restaura perguntas estruturadas pendentes que ainda não venceram.
    let mut perguntas_vivas = HashMap::new();
    let mut perg_upd = Vec::new();
    for q in perguntas
        .iter()
        .filter(|q| q["sessao"] == d.sessao.as_str() && q["estado"] == "pendente")
    {
        let qid = q["pergunta"].as_str().unwrap_or_default().to_owned();
        let vence_ms = q["vence_ms"].as_u64().unwrap_or(0);
        if vence_ms <= agora_m {
            let mut q2 = q.clone();
            q2["estado"] = json!("vencida");
            evs.push(EventoNovo::novo(
                "pergunta.respondida",
                Some(&d.sessao),
                q["turno"].as_str(),
                json!({"pergunta": qid, "motivo": "vencida", "quem": "motor"}),
            ));
            perg_upd.push(q2);
        } else if let Ok(def) =
            serde_json::from_value::<contrato::PerguntaFormulario>(q["definicao"].clone())
        {
            perguntas_vivas.insert(
                qid,
                PerguntaViva {
                    definicao: def,
                    turno: q["turno"].as_str().map(str::to_owned),
                    vence: agora_i + Duration::from_millis(vence_ms.saturating_sub(agora_m)),
                },
            );
        }
    }

    let turno = d.turno.as_ref().map(|tid| {
        let pedidos_no_turno = pedidos
            .iter()
            .filter(|p| p["sessao"] == d.sessao.as_str() && p["turno"] == tid.as_str())
            .count() as u32;
        TurnoVivo {
            id: tid.clone(),
            resposta: None,
            pedidos: pedidos_no_turno,
            aviso_teto: pedidos_no_turno > m.cfg.teto_pedidos_por_turno,
            cancelado: d.turno_cancelado,
            parar: Vec::new(),
        }
    });
    // M-74: cancelado antes da queda do motor e ainda sem parar: repete o
    // cancelamento e o prazo dele (o agente pode estar ignorando).
    let matar_em = (d.turno_cancelado && turno.is_some()).then(|| {
        if snapshot.agente_vivo && !sid.is_empty() {
            cliente.cancelar(&sid);
        }
        (
            agora_i + m.cfg.prazo_parada_apos_cancelar,
            contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA,
        )
    });

    let log_sessao = if entrada_tab.sessao.flag_log_sessao.is_some()
        && entrada_tab.sessao.log_suporta_o_append
    {
        GerenciadorLogSessao::preparar(&m.pastas.dados, &d.sessao, true).ok()
    } else {
        None
    };
    let maquina = if entrada_tab.usa_adaptador_interno() {
        let mut mq = MaquinaTurnoReal::nova(m.cfg.turno_real);
        mq.restaurar_persistido(
            &d.turno_real,
            perms.len(),
            perguntas_vivas.len(),
            agora_i.into_std(),
            time::OffsetDateTime::now_utc(),
        );
        d.turno_real = mq.exportar_persistido();
        Some(mq)
    } else {
        None
    };

    let com_flag_sem_permissao = entrada_tab.sessao.flag_sem_permissao.is_some()
        && d.modo.classe == ClasseModo::SemPermissao;
    let ag = AgenteVivo {
        transporte: TransporteAgente::Anfitriao {
            cliente,
            rx,
            pid_anfitriao: descritor.pid_anfitriao,
            host_ns: descritor.host_ns,
        },
        pid: descritor.pid_agente,
        anuncio,
        entrada: entrada_tab,
        modos: sa.modos,
        opcoes,
        modo_inicial: modo_reconciliado.or(modo_vivo).or(sa.modo_atual),
        modo_por_opcao: sa.modo_por_opcao,
        com_flag_sem_permissao,
        log_sessao,
        _repasse: None,
    };

    let negadas = d
        .turno
        .as_deref()
        .map(|t| negadas_do_turno(pedidos, &d.sessao, t))
        .unwrap_or_default();
    let inicial = EstadoInicialAtor {
        turno,
        negadas,
        matar_em,
        perms,
        perguntas: perguntas_vivas,
        mcp_pendente_religar: !d.servidores_ferramentas.is_empty(),
        maquina,
    };
    ResultadoConstrucaoAdotado::Adotado(Box::new(ag), Box::new(inicial), pend_upd, perg_upd)
}

enum Ev {
    Msg(Option<Msg>),
    Duravel,
    Agente(Option<EntradaAcp>),
    AgenteInterno(Option<EntradaInterna>),
    Anfitriao(Option<anfitriao::MensagemAnfitriao>),
    FimTurno(Result<Result<Value, ErroTurnoRpc>, oneshot::error::RecvError>),
    Prazo,
}

impl CondutorAgente for Sessao {
    fn transporte(&self) -> TransporteTabela {
        if self.maquina.is_some()
            || self
                .ag
                .as_ref()
                .is_some_and(|a| a.entrada.usa_adaptador_interno())
        {
            TransporteTabela::AdaptadorInterno
        } else {
            TransporteTabela::AcpV1
        }
    }

    fn tem_atividade_em_curso(&self) -> bool {
        self.turno.is_some()
            || self.d.turno.is_some()
            || !self.perms.is_empty()
            || !self.perguntas.is_empty()
            || self.segundo_plano_ativo()
            || self
                .maquina
                .as_ref()
                .is_some_and(MaquinaTurnoReal::tem_atividade_em_curso)
    }

    fn em_turno_real(&self) -> bool {
        self.turno.is_some()
            || self
                .maquina
                .as_ref()
                .is_some_and(MaquinaTurnoReal::em_turno_real)
    }

    fn ferramentas_abertas_qtd(&self) -> usize {
        self.maquina
            .as_ref()
            .map_or(0, MaquinaTurnoReal::ferramentas_abertas_qtd)
    }

    fn ferramentas_em_segundo_plano_qtd(&self) -> usize {
        self.maquina
            .as_ref()
            .map_or(0, MaquinaTurnoReal::ferramentas_em_segundo_plano_qtd)
    }
}

impl Sessao {
    fn sincronizar_estado_maquina(&mut self) {
        if let Some(ref mq) = self.maquina {
            self.d.turno_real = mq.exportar_persistido();
        }
    }

    fn sinalizar_trabalho_ativo(&self) {
        let Some(ref mq) = self.maquina else {
            return;
        };
        let Some(cli) = self.ag.as_ref().and_then(AgenteVivo::cliente_anfitriao) else {
            return;
        };
        if mq.em_turno_real() {
            cli.trabalho_ativo(true, self.d.turno.as_deref());
        } else if mq.ferramentas_em_segundo_plano_qtd() > 0 {
            cli.trabalho_ativo(true, None);
        } else {
            cli.trabalho_ativo(false, None);
        }
    }

    /// C12-11.2: antes de despachar o próximo item da fila, drena eventual
    /// atividade espontânea já presente no canal do agente para que o turno
    /// espontâneo tenha precedência e preserve o item no topo da fila.
    async fn drenar_espontaneo_antes_da_fila(&mut self) {
        if self.maquina.is_none() || self.turno.is_some() || self.d.fila.is_empty() {
            return;
        }
        for _ in 0..32 {
            let proximo_int = self.ag.as_mut().and_then(|a| match &mut a.transporte {
                TransporteAgente::DiretoInterno { rx, .. } => rx.try_recv().ok(),
                _ => None,
            });
            if let Some(e) = proximo_int {
                self.tratar_entrada_interna(e).await;
                if self.turno.is_some() {
                    return;
                }
                continue;
            }
            let proximo_host = self.ag.as_mut().and_then(|a| match &mut a.transporte {
                TransporteAgente::Anfitriao { rx, .. } => rx.try_recv().ok(),
                _ => None,
            });
            if let Some(h) = proximo_host {
                self.tratar_anfitriao(h).await;
                if self.turno.is_some() {
                    return;
                }
                continue;
            }
            break;
        }
    }

    async fn rodar(mut self) {
        self.tentar_andar().await;
        loop {
            if self.m.saindo() {
                break;
            }
            self.drenar_acks();
            let prazo = self.proximo_prazo();
            let ev = {
                let rx = &mut self.rx;
                let tem_acks = !self.acks_pendentes.is_empty();
                let duravel_rx = &mut self.duravel_rx;
                let (ag_dir, ag_int, ag_host) = match self.ag.as_mut() {
                    Some(a) => match &mut a.transporte {
                        TransporteAgente::Direto { rx, .. } => (Some(rx), None, None),
                        TransporteAgente::DiretoInterno { rx, .. } => (None, Some(rx), None),
                        TransporteAgente::Anfitriao { rx, .. } => (None, None, Some(rx)),
                    },
                    None => (None, None, None),
                };
                let tr = self.turno.as_mut().and_then(|t| t.resposta.as_mut());
                tokio::select! {
                    biased;
                    m = rx.recv() => Ev::Msg(m),
                    _ = async {
                        if tem_acks {
                            let _ = duravel_rx.changed().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => Ev::Duravel,
                    e = async { match ag_dir { Some(r) => r.recv().await, None => std::future::pending().await } } => Ev::Agente(e),
                    ei = async { match ag_int { Some(r) => r.recv().await, None => std::future::pending().await } } => Ev::AgenteInterno(ei),
                    h = async { match ag_host { Some(r) => r.recv().await, None => std::future::pending().await } } => Ev::Anfitriao(h),
                    r = async { match tr { Some(r) => r.await, None => std::future::pending().await } } => Ev::FimTurno(r),
                    _ = async { match prazo { Some(p) => tokio::time::sleep_until(p).await, None => std::future::pending().await } } => Ev::Prazo,
                }
            };
            if self.m.saindo() {
                break;
            }
            match ev {
                Ev::Msg(None) => break,
                Ev::Msg(Some(msg)) => {
                    if self.tratar_msg(msg).await {
                        break;
                    }
                }
                Ev::Duravel => {
                    self.drenar_acks();
                }
                Ev::Agente(None) | Ev::AgenteInterno(None) | Ev::Anfitriao(None)
                    if self.m.saindo() =>
                {
                    break;
                }
                Ev::Agente(None) | Ev::AgenteInterno(None) => self.agente_caiu(None).await,
                Ev::Agente(Some(e)) => self.tratar_entrada(e).await,
                Ev::AgenteInterno(Some(e)) => self.tratar_entrada_interna(e).await,
                Ev::Anfitriao(None) => self.agente_caiu(None).await,
                Ev::Anfitriao(Some(h)) => self.tratar_anfitriao(h).await,
                Ev::FimTurno(r) => {
                    // Tudo o que o agente mandou antes da resposta já está no
                    // canal (a leitura é em ordem): processa antes do fim (M-33).
                    loop {
                        let e_acp = self.ag.as_mut().and_then(|a| match &mut a.transporte {
                            TransporteAgente::Direto { rx, .. } => rx.try_recv().ok(),
                            _ => None,
                        });
                        if let Some(e) = e_acp {
                            self.tratar_entrada(e).await;
                            continue;
                        }
                        let e_int = self.ag.as_mut().and_then(|a| match &mut a.transporte {
                            TransporteAgente::DiretoInterno { rx, .. } => rx.try_recv().ok(),
                            _ => None,
                        });
                        if let Some(e) = e_int {
                            self.tratar_entrada_interna(e).await;
                            continue;
                        }
                        break;
                    }
                    if let Some(t) = self.turno.as_mut() {
                        t.resposta = None;
                    }
                    let r = r.unwrap_or_else(|_| {
                        Err(ErroTurnoRpc {
                            codigo: acp::ErroRpc::CONEXAO_ENCERRADA,
                            mensagem: "conexão encerrada".into(),
                            dados: None,
                        })
                    });
                    self.fim_do_turno(r).await;
                }
                Ev::Prazo => self.prazos().await,
            }
            self.drenar_acks();
            self.drenar_espontaneo_antes_da_fila().await;
            self.tentar_andar().await;
        }
    }

    /// Sessão com anfitrião vivo: só aí existe ACK a enviar.
    fn em_anfitriao(&self) -> bool {
        self.ag
            .as_ref()
            .is_some_and(|a| matches!(a.transporte, TransporteAgente::Anfitriao { .. }))
    }

    /// ADR-001: nenhum ACK sai até o estado da sessão ser regravado com
    /// sucesso (`gravar_com`). Arma também a nova tentativa, com espera que
    /// dobra: com o disco cheio, quem volta a gravar é `vigiar_disco`.
    fn prender_acks(&mut self) {
        if !self.em_anfitriao() {
            return;
        }
        self.acks_presos = true;
        let espera = self.regravar_espera;
        self.regravar_em = Some(Instant::now() + espera);
        self.regravar_espera = (espera * 2).min(padroes::REGRAVAR_MAX);
    }

    /// Fila de ACK zerada: o anfitrião desta sessão saiu ou é outro.
    fn zerar_acks(&mut self) {
        self.acks_pendentes.clear();
        self.ev_host = None;
        self.acks_presos = false;
        self.acks_refazer = None;
        self.regravar_em = None;
        self.regravar_espera = padroes::INTERVALO_DISCO_CHEIO;
    }

    /// ADR-001: o `ultimo_ev_host` vai na mesma gravação do efeito do evento, e o
    /// anfitrião não repete o que o `redb` diz que foi tratado. Quem grava mais
    /// de uma vez no tratamento de um evento segura o número anterior até a
    /// gravação que importa (`soltar_ev_host`): se o motor cair no meio, o evento
    /// volta na adoção em vez de se perder. Fora do tratamento, não faz nada.
    fn segurar_ev_host(&mut self) {
        if let Some((anterior, _)) = self.ev_host {
            self.d.ultimo_ev_host = anterior;
        }
    }

    fn soltar_ev_host(&mut self) {
        if let Some((_, atual)) = self.ev_host {
            self.d.ultimo_ev_host = atual;
        }
    }

    /// `desde`: a geração do armazenamento antes das gravações do evento.
    fn enfileirar_ack(&mut self, desde: u64, ev_id: u64) {
        let ate = self.m.arm.geracao_atual();
        if let Some(ultimo) = self.acks_pendentes.back_mut()
            && ultimo.ate == ate
        {
            ultimo.desde = ultimo.desde.min(desde);
            ultimo.ev_id = ultimo.ev_id.max(ev_id);
        } else {
            self.acks_pendentes
                .push_back(AckPendente { desde, ate, ev_id });
        }
        self.drenar_acks();
    }

    fn drenar_acks(&mut self) {
        if !self.acks_presos
            && let Some(desde) = self.acks_refazer.take()
        {
            // O estado inteiro foi regravado depois de preso: vale o ACK do último
            // evento já tratado, na geração da regravação.
            self.acks_pendentes.clear();
            if self.em_anfitriao() {
                self.enfileirar_ack(desde, self.d.ultimo_ev_host);
                return;
            }
        }
        if self.acks_presos || self.acks_pendentes.is_empty() {
            return;
        }
        let duravel = *self.duravel_rx.borrow();
        let mut ate: Option<u64> = None;
        while let Some(&a) = self.acks_pendentes.front() {
            if a.ate > duravel {
                break;
            }
            if self.m.arm.geracao_perdida_em(a.desde, a.ate) {
                // O lote em que o evento foi gravado pode ter se perdido na
                // reabertura do armazenamento (disco cheio): espera a regravação.
                self.prender_acks();
                break;
            }
            self.acks_pendentes.pop_front();
            ate = Some(ate.map_or(a.ev_id, |x| x.max(a.ev_id)));
        }
        if let Some(ev_id) = ate
            && let Some(cli) = self.ag.as_ref().and_then(AgenteVivo::cliente_anfitriao)
        {
            cli.ack(ev_id);
        }
    }

    fn segundo_plano_externo_ativo(&self) -> bool {
        self.d.segundo_plano.as_ref().is_some_and(|sp| sp.ativo)
            && self
                .segundo_plano_ate
                .is_some_and(|ate| ate > Instant::now())
    }

    fn segundo_plano_interno_ativo(&self) -> bool {
        self.d
            .segundo_plano_interno
            .as_ref()
            .is_some_and(|sp| sp.ativo)
            || self
                .maquina
                .as_ref()
                .is_some_and(MaquinaTurnoReal::tem_segundo_plano_interno)
    }

    fn segundo_plano_ativo(&self) -> bool {
        self.segundo_plano_externo_ativo() || self.segundo_plano_interno_ativo()
    }

    fn prazo_hibernacao(&self) -> Duration {
        self.m
            .cfg
            .hibernar_sem_observador_apos
            .unwrap_or(self.m.cfg.dormir_apos)
    }

    /// ADR-002 + C12-04.2: todos os invariantes não temporais que precisam valer
    /// para hibernar a sessão com segurança (sem perder turno, aprovação ou contexto).
    fn elegivel_para_hibernar(&self) -> bool {
        let Some(ag) = self.ag.as_ref() else {
            return false;
        };
        ag.entrada
            .retomada_nativa_habilitada(ag.anuncio.retoma_sessao, ag.anuncio.carrega_sessao)
            && self.d.estado == "livre"
            && !self.tem_atividade_em_curso()
            && !self.d.interrompida
            && self.acks_pendentes.is_empty()
            && !self.acks_presos
            && (self.d.fila.is_empty() || self.d.fila_parada)
            && self.retidos_disco.is_empty()
            && self.perdidos_disco.is_none()
            && self.matar_em.is_none()
            && !self.modo_incerto
    }

    fn pode_hibernar_agora(&self, agora: Instant) -> bool {
        self.elegivel_para_hibernar() && self.observada_ate.is_none_or(|t| t <= agora)
    }

    fn proximo_prazo(&self) -> Option<Instant> {
        let mut p: Option<Instant> = self.perms.values().map(|x| x.vence).min();
        if let Some(qp) = self.perguntas.values().map(|x| x.vence).min() {
            p = Some(p.map_or(qp, |x| x.min(qp)));
        }
        if let Some((t, _)) = self.matar_em {
            p = Some(p.map_or(t, |x| x.min(t)));
        }
        if let Some(ate) = self.segundo_plano_ate {
            p = Some(p.map_or(ate, |x| x.min(ate)));
        }
        if let Some(t) = self.regravar_em {
            p = Some(p.map_or(t, |x| x.min(t)));
        }
        if let Some(t) = self.religar_mcp_em {
            p = Some(p.map_or(t, |x| x.min(t)));
        }
        if let Some(mq) = &self.maquina
            && let Some(t_std) = mq.proximo_prazo()
        {
            let t = Instant::from_std(t_std);
            p = Some(p.map_or(t, |x| x.min(t)));
        }
        if let Some(t) = self.proxima_leitura_uso {
            p = Some(p.map_or(t, |x| x.min(t)));
        }
        // ADR-002 + CONV-88: agenda hibernação apenas se todos os guardas estiverem satisfeitos.
        if self.elegivel_para_hibernar() {
            let ociosa_em = self.atividade + self.prazo_hibernacao();
            let t = match self.observada_ate {
                Some(obs) => ociosa_em.max(obs),
                None => ociosa_em,
            };
            p = Some(p.map_or(t, |x| x.min(t)));
        }
        p
    }

    // ---- gravação ----

    fn gravar_com(
        &mut self,
        evs: Vec<EventoNovo>,
        extra: impl FnOnce(&mut Transacao<'_>) -> Res<()>,
    ) -> Result<(), Erro> {
        self.d.ultima_atividade = hora_agora();
        let dv = serde_json::to_value(&self.d).expect("serializa");
        let id = self.d.sessao.clone();
        // M-72, M-33: o que ficou retido com o disco cheio vai antes, em
        // ordem; os pedaços perdidos viram um `lacuna` no lugar deles.
        let mut todos = Vec::with_capacity(evs.len() + self.retidos_disco.len() + 1);
        if let Some(l) = &self.perdidos_disco {
            todos.push(EventoNovo::novo("lacuna", Some(&id), None, l.clone()));
        }
        todos.extend(self.retidos_disco.iter().cloned());
        let novos = evs.clone();
        todos.extend(evs);
        let ger_antes = self.m.arm.geracao_atual();
        let r = self.m.arm.escrever(|t| {
            t.sessao(&id, &dv)?;
            for ev in todos {
                t.evento(ev)?;
            }
            extra(t)
        });
        match r {
            Ok(()) => {
                self.retidos_disco.clear();
                self.perdidos_disco = None;
                self.reagiu_disco = false;
                self.gravacoes = self.gravacoes.wrapping_add(1);
                // Tudo o que estava em memória (inclusive o retido) acabou de
                // ser gravado: os ACKs presos voltam na próxima drenagem.
                if std::mem::take(&mut self.acks_presos) {
                    self.acks_refazer = Some(ger_antes);
                }
                self.regravar_em = None;
                self.regravar_espera = padroes::INTERVALO_DISCO_CHEIO;
                self.m.gravar_estado_vivo();
                Ok(())
            }
            Err(e) => {
                eprintln!("motor: falha ao gravar a sessão {id}: {e}");
                // ADR-001: o ACK do evento em tratamento (e os seguintes) não
                // podem sair antes de isto ficar gravado.
                self.prender_acks();
                if e.cheio {
                    self.reter_com_disco_cheio(novos);
                    self.reagir_disco_cheio();
                }
                Err(e.para_contrato())
            }
        }
    }

    /// M-72: guarda os eventos de estado que não couberam e conta os
    /// pedaços de texto perdidos (que viram `lacuna`).
    fn reter_com_disco_cheio(&mut self, evs: Vec<EventoNovo>) {
        for ev in evs {
            if ev.nome != "mensagem.pedaco" {
                self.retidos_disco.push(ev);
                continue;
            }
            let bytes = ev.dados["texto"].as_str().map_or(0, str::len) as u64;
            let agora = hora_agora();
            let l = self.perdidos_disco.get_or_insert_with(|| {
                json!({"seq_anterior": self.m.arm.ultimo_seq(), "de_hora": agora, "ate_hora": agora, "pedacos": 0, "bytes": 0, "motivo": "disco_cheio"})
            });
            l["ate_hora"] = json!(agora);
            l["pedacos"] = json!(l["pedacos"].as_u64().unwrap_or(0) + 1);
            l["bytes"] = json!(l["bytes"].as_u64().unwrap_or(0) + bytes);
        }
    }

    /// M-72: disco cheio. Cancela o turno com segurança (`session/cancel`,
    /// permissões pendentes respondidas `cancelled`, escada do M-74 armada)
    /// e não começa turno novo até o disco voltar (`motivo_espera`).
    fn reagir_disco_cheio(&mut self) {
        if self.reagiu_disco {
            return;
        }
        self.reagiu_disco = true;
        if self.turno.as_ref().is_some_and(|t| !t.cancelado) {
            eprintln!(
                "motor: [sessão {}] disco cheio: turno cancelado (M-72)",
                self.d.sessao
            );
            self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
        }
    }

    fn gravar(&mut self, evs: Vec<EventoNovo>) -> Result<(), Erro> {
        // Lote em memória (perf/motor-redb-lote-20261223): só eventos de
        // volume (pedaço, uso, plano, ferramenta, sinal de vida) ou só o
        // registro da sessão, sem nada retido do disco cheio nem ACK preso,
        // vão para o lote do armazenamento sem transação. O registro da
        // sessão (com `ultima_atividade` e `ultimo_ev_host`) vai junto e
        // é gravado uma vez por lote, não mais a cada pedaço.
        let so_volume = evs
            .iter()
            .all(|e| crate::armazenamento::evento_de_volume(e.nome));
        if so_volume
            && self.retidos_disco.is_empty()
            && self.perdidos_disco.is_none()
            && !self.acks_presos
            && self.regravar_em.is_none()
            && self.m.arm.lote_em_memoria()
            && !self.m.arm.esta_cheio()
        {
            self.d.ultima_atividade = hora_agora();
            let dv = serde_json::to_value(&self.d).expect("serializa");
            let id = self.d.sessao.clone();
            let novos = evs.clone();
            return match self.m.arm.gravar_volume(Some((id.as_str(), &dv)), evs) {
                Ok(()) => {
                    self.reagiu_disco = false;
                    self.gravacoes = self.gravacoes.wrapping_add(1);
                    Ok(())
                }
                Err(e) => {
                    // Só acontece se o disco encheu entre a conferência e a
                    // gravação (aí `gravar_volume` grava na hora): o mesmo
                    // tratamento de `gravar_com`.
                    eprintln!("motor: falha ao gravar a sessão {id}: {e}");
                    self.prender_acks();
                    if e.cheio {
                        self.reter_com_disco_cheio(novos);
                        self.reagir_disco_cheio();
                    }
                    Err(e.para_contrato())
                }
            };
        }
        self.gravar_com(evs, |_| Ok(()))
    }

    /// Como `gravar_com`, para comando que desfaz em memória o que mudou se
    /// a gravação falhar: os eventos dele não ficam retidos para depois do
    /// disco cheio (M-72), senão sairiam contando uma mudança desfeita. O
    /// que já estava retido antes continua na fila.
    fn gravar_ou_desfazer(
        &mut self,
        evs: Vec<EventoNovo>,
        extra: impl FnOnce(&mut Transacao<'_>) -> Res<()>,
    ) -> Result<(), Erro> {
        let retidos_antes = self.retidos_disco.len();
        let r = self.gravar_com(evs, extra);
        if r.is_err() {
            self.retidos_disco.truncate(retidos_antes);
        }
        r
    }

    fn ev(&self, nome: &'static str, dados: Value) -> EventoNovo {
        let turno = self.turno.as_ref().map(|t| t.id.clone());
        EventoNovo::novo(nome, Some(&self.d.sessao), turno.as_deref(), dados)
    }

    fn ev_estado(&self, estado: &str) -> EventoNovo {
        let d = json!({"estado": estado, "interrompida": self.d.interrompida});
        EventoNovo::novo("sessao.estado", Some(&self.d.sessao), None, d)
    }

    fn ev_fila(&self) -> EventoNovo {
        let v = serde_json::to_value(&self.d).expect("serializa");
        EventoNovo::novo(
            "fila.mudou",
            Some(&self.d.sessao),
            None,
            fila_para_contrato(&v),
        )
    }

    fn ev_erro(&self, c: CodigoErro, frase: &str) -> EventoNovo {
        self.ev(
            "erro",
            json!({"codigo": c.codigo, "mensagem": frase, "pode_repetir": c.pode_repetir}),
        )
    }

    /// Guarda o resultado do comando junto com o efeito (M-15, M-17).
    fn reg_resultado(
        chave: Option<&str>,
        nome: &str,
        conteudo: Option<String>,
        r: &Value,
    ) -> Option<(String, RegistroComando)> {
        let chave = chave?;
        let conteudo = conteudo?;
        Some((
            chave.to_owned(),
            RegistroComando {
                nome: nome.into(),
                conteudo,
                hora_ms: agora_ms(),
                resposta: Some(RespostaGuardada {
                    ok: true,
                    resultado: Some(r.clone()),
                    erro: None,
                }),
            },
        ))
    }

    fn mudar_estado(&mut self, novo: &str) -> Option<EventoNovo> {
        if self.d.estado == novo {
            return None;
        }
        self.d.estado = novo.into();
        Some(self.ev_estado(novo))
    }

    // ---- mensagens do núcleo ----

    async fn tratar_msg(&mut self, msg: Msg) -> bool {
        match msg {
            Msg::Enviar { dados, chave, r } => {
                let res = self.enviar(dados, chave).await;
                let _ = r.send(res);
            }
            Msg::Parar { r } => self.parar(r),
            Msg::Definir { dados, r } => {
                let res = self.definir(&dados).await;
                let _ = r.send(res);
            }
            Msg::TrocarPerfil { dados, r } => {
                let res = self.trocar_perfil(&dados).await;
                let _ = r.send(res);
            }
            Msg::SegundoPlano { dados, r } => {
                let res = self.definir_segundo_plano(&dados);
                let _ = r.send(res);
            }
            Msg::Presenca { dados, r } => {
                let res = self.tratar_presenca(&dados).await;
                let _ = r.send(res);
            }
            Msg::Fechar { r } => {
                let res = self.fechar().await;
                let fechou = res.is_ok();
                let _ = r.send(res);
                return fechou;
            }
            Msg::FilaEditar { dados, chave, r } => {
                let res = self.fila_editar(&dados, chave);
                let _ = r.send(res);
            }
            Msg::FilaTirar { dados, chave, r } => {
                let res = self.fila_tirar(&dados, chave);
                let _ = r.send(res);
            }
            Msg::FilaSoltar { automatico, r } => {
                let d_antes = self.d.clone();
                let aviso_retido_antes = self.aviso_retido;
                let aviso_vaga_antes = self.aviso_vaga;
                let estava_erro_ou_interrompida = self.d.estado == "erro" || self.d.interrompida;
                // P-2: o `fila.soltar` que o serviço manda por conta própria
                // (`automatico: true`: troca de conta, fim da espera do limite) só
                // desfaz o que se desfaz sozinho, a parada por queda. A parada de
                // propósito (pessoa, freio contra laço, anfitrião vivo não adotado,
                // sessão gravada antes do motivo) fica até alguém soltar de fato:
                // a sessão só sai de `parada_no_limite`, porque o limite passou, e
                // nenhum agente é acordado.
                let mantem_parada =
                    automatico && self.d.fila_parada && !self.d.fila_parada_por_queda();
                if !mantem_parada {
                    self.d.soltar_fila();
                    self.d.motivo_espera = None;
                    self.aviso_retido = false;
                    self.aviso_vaga = false;
                }
                let mut evs = Vec::new();
                // EP12-07 / C12-13.4 (3): `fila.soltar` retira `parada_no_limite` -> `livre` (ou `dormindo` se sem agente vivo).
                if self.d.estado == "parada_no_limite" {
                    let destino = if self.ag.is_some() {
                        "livre"
                    } else {
                        "dormindo"
                    };
                    self.d.estado = destino.into();
                    evs.push(EventoNovo::novo(
                        "sessao.estado",
                        Some(&self.d.sessao),
                        None,
                        json!({"estado": destino, "motivo": "retomada_apos_limite"}),
                    ));
                } else if !mantem_parada && estava_erro_ou_interrompida && self.d.fila.is_empty() {
                    // BF-13/BF-27: fila.soltar em sessão erro/interrompida com fila vazia
                    // limpa `interrompida` e acorda o agente (ou entra em `dormindo` por vaga).
                    let limpou_interrompida = self.d.interrompida;
                    self.d.interrompida = false;
                    if self.ag.is_some() {
                        if let Some(ev) = self.mudar_estado("livre") {
                            evs.push(ev);
                        } else if limpou_interrompida {
                            evs.push(self.ev_estado(&self.d.estado));
                        }
                    } else if limpou_interrompida && self.d.estado != "erro" {
                        evs.push(self.ev_estado(&self.d.estado));
                    }
                }
                let n = self.d.fila.len();
                evs.push(self.ev_fila());
                let res = match self.gravar_ou_desfazer(evs, |_| Ok(())) {
                    Ok(()) => {
                        if !mantem_parada
                            && estava_erro_ou_interrompida
                            && self.d.fila.is_empty()
                            && self.ag.is_none()
                        {
                            if let Some(guarda_vaga) = self.m.reservar_vaga(&self.d.sessao) {
                                let _ = self.acordar_com_vaga(guarda_vaga).await;
                            } else {
                                self.d.motivo_espera = Some("teto_sessoes".into());
                                self.aviso_vaga = true;
                                self.m.esperar_vaga(&self.d.sessao);
                                let mut evs_vaga: Vec<EventoNovo> =
                                    self.mudar_estado("dormindo").into_iter().collect();
                                evs_vaga.push(self.ev_fila());
                                evs_vaga.push(self.m.aviso(
                                    Some(&self.d.sessao),
                                    "nao_pode_acordar",
                                    "A sessão não pode acordar agora: teto de sessões acordadas.",
                                    json!({"posicao": 1, "detalhes": {"motivo": "teto_sessoes"}}),
                                ));
                                let _ = self.gravar(evs_vaga);
                            }
                        }
                        if mantem_parada {
                            let mut v = json!({"situacao": "parada", "itens": n});
                            if let Some(motivo) = self.d.fila_parada_por.as_deref() {
                                v["parada_por"] = json!(motivo);
                            }
                            Ok(v)
                        } else {
                            Ok(json!({"situacao": "andando", "itens": n}))
                        }
                    }
                    Err(e) => {
                        self.d = d_antes;
                        self.aviso_retido = aviso_retido_antes;
                        self.aviso_vaga = aviso_vaga_antes;
                        Err(e)
                    }
                };
                let _ = r.send(res);
            }
            Msg::FilaPromover { dados, chave, r } => {
                let res = self.fila_promover(&dados, chave).await;
                let _ = r.send(res);
            }
            Msg::Responder {
                pedido,
                opcao,
                quem,
                r,
            } => {
                let res = self.responder(&pedido, &opcao, quem).await;
                let _ = r.send(res);
            }
            Msg::ResponderPergunta { dados, r } => {
                let res = self.responder_pergunta(&dados);
                let _ = r.send(res);
            }
            Msg::Acordar => {
                self.aviso_vaga = false;
            }
            Msg::Andar => {
                // Conexão nova ou fila mexida: tenta já, sem esperar o prazo.
                self.religar_mcp_em = None;
                self.religar_mcp_se_pendente().await;
            }
            Msg::DiscoCheio => {
                self.reagir_disco_cheio();
                // Gravações desta sessão podem ter ido no lote que se perde na
                // reabertura: prende até regravar (`gravar_com` solta).
                self.prender_acks();
            }
            Msg::DiscoVoltou => {
                if self.acks_presos
                    || !self.retidos_disco.is_empty()
                    || self.perdidos_disco.is_some()
                {
                    let _ = self.gravar(Vec::new());
                }
            }
            Msg::InspecionarManutencao { r } => {
                let _ = r.send(self.info_manutencao());
            }
            Msg::HibernarParaManutencao { r } => {
                let res = self.hibernar_para_manutencao().await;
                let _ = r.send(res);
            }
        }
        false
    }

    /// ADR-001: reabre as pontes da sessão adotada. Se a credencial falhar com o
    /// nó conectado, marca outra tentativa: sem ela, a ponte só abriria na
    /// próxima reconexão ou no próximo turno, e o agente vivo ficaria até lá sem
    /// as ferramentas.
    async fn religar_mcp_se_pendente(&mut self) {
        if !self.mcp_pendente_religar || self.ag.is_none() || !self.m.conectado() {
            self.religar_mcp_em = None;
            return;
        }
        // `tentar_andar` passa por aqui a cada evento: a espera vale para ele.
        if self.religar_mcp_em.is_some_and(|t| t > Instant::now()) {
            return;
        }
        if credenciais_e_pontes(&self.m, &self.d).await.is_ok() {
            self.mcp_pendente_religar = false;
            self.religar_mcp_em = None;
            self.religar_mcp_espera = padroes::ESPERA_INICIAL_RELIGAR_MCP;
        } else {
            self.religar_mcp_em = Some(Instant::now() + self.religar_mcp_espera);
            self.religar_mcp_espera =
                (self.religar_mcp_espera * 2).min(padroes::ESPERA_TETO_RELIGAR_MCP);
        }
    }

    /// Por que a fila não pode andar agora (motivo de espera), ou `None`.
    fn motivo_espera(&self) -> Option<&'static str> {
        if self.d.fila_parada {
            return Some("parada");
        }
        if self.d.estado == "parada_no_limite" {
            return Some("limite");
        }
        if self.m.desparelhado.load(Ordering::SeqCst) {
            return Some("parada");
        }
        if self.m.arm.esta_cheio() || (self.acks_presos && self.em_anfitriao()) {
            // Com ACKs presos, o anfitrião recusaria o próximo pedido: o fim do
            // turno anterior ainda não foi confirmado a ele.
            return Some("disco_cheio");
        }
        if self.m.arm.retencao().degrau >= 1 {
            return Some("eventos_retidos");
        }
        None
    }

    fn montar_blocos_item(item: &ItemFila) -> Vec<acp::BlocoPedido> {
        let mut blocos = Vec::new();
        if item.origem != "pessoa" {
            blocos.push(acp::BlocoPedido::Texto(format!(
                "[origem: {}. Não é palavra de uma pessoa.]",
                item.origem
            )));
        }
        blocos.push(acp::BlocoPedido::Texto(neutralizar(&item.texto)));
        // Revisão 8: antes dos arquivos enviados pela pessoa, o aviso de que são dados e o
        // caminho de cada um por escrito (nem todo agente lê `resource_link`).
        if let Some(aviso) = crate::anexos::aviso_ao_agente(&item.anexos) {
            blocos.push(acp::BlocoPedido::Texto(neutralizar(&aviso)));
        }
        for a in item.anexos.as_array().into_iter().flatten() {
            match a["tipo"].as_str() {
                Some("arquivo_na_pasta") => blocos.push(acp::BlocoPedido::Arquivo {
                    caminho: a["caminho"].as_str().unwrap_or_default().into(),
                }),
                Some("texto") => blocos.push(acp::BlocoPedido::Texto(neutralizar(
                    a["texto"].as_str().unwrap_or_default(),
                ))),
                Some("imagem") => blocos.push(acp::BlocoPedido::Imagem {
                    mime: a["mime"].as_str().unwrap_or_default().into(),
                    dados_b64: a["dados_b64"].as_str().unwrap_or_default().into(),
                }),
                _ => {}
            }
        }
        blocos
    }

    /// Dúvida #102989: o lembrete que a própria conversa deixou (`orq_agendar`, uma ocorrência
    /// só) entra em agente sem `rotinas_suportadas`, desde que ele tenha
    /// `lembrete_proprio_suportado`. Quem o marca é o servidor, na entrega do agendado, com
    /// `lembrete_proprio: true` no `sessao.enviar` de origem `rotina`. Só o booleano `true`
    /// vale: texto, número, `false` ou campo ausente são como se não viesse. Só é lido aqui,
    /// para a origem `rotina`: com outra origem e no `sessao.abrir` o campo não tem efeito.
    ///
    /// Com o agente de pé vale a entrada dele. Dormindo ou em erro, ainda não se sabe qual
    /// entrada vai valer na retomada, então todas as do agente têm de ter a marca; sem entrada
    /// para conferir, não vale (falha fechado).
    fn lembrete_proprio_vale(&self, dados: &Value) -> bool {
        if dados.get("lembrete_proprio") != Some(&Value::Bool(true)) {
            return false;
        }
        match self.ag.as_ref() {
            Some(a) => a.entrada.suporta_lembrete_proprio(),
            None => self.m.tabela.lembrete_proprio_em_todas(&self.d.agente),
        }
    }

    async fn enviar(&mut self, dados: Value, chave: Option<String>) -> Resultado {
        if self.d.estado == "fechada" {
            return Err(Erro::novo(
                contrato::SESSAO_FECHADA,
                "A sessão está fechada.",
            ));
        }
        let txt = dados
            .get("texto")
            .and_then(Value::as_str)
            .ok_or_else(|| campo("/texto"))?;
        let origem = dados
            .get("origem")
            .and_then(Value::as_str)
            .filter(|o| ORIGENS.contains(o))
            .ok_or_else(|| campo("/origem"))?;
        // C12-04.3 / TC12-20: provedor com `rotinas_suportadas = false` recusa
        // `origem == "rotina"` também em `sessao.enviar`. A única passagem é o lembrete que a
        // própria conversa deixou (`lembrete_proprio_vale`); rotina sem a marca segue recusada.
        if origem == "rotina" {
            let suporta = self
                .ag
                .as_ref()
                .map(|a| a.entrada.suporta_rotinas())
                .or_else(|| {
                    self.m
                        .tabela
                        .agentes
                        .iter()
                        .find(|e| e.id == self.d.agente)
                        .map(|e| e.suporta_rotinas())
                })
                .unwrap_or(true);
            if !suporta && !self.lembrete_proprio_vale(&dados) {
                let mut e = erro_ag(
                    contrato::AGENTE_RECURSO_NAO_SUPORTADO,
                    "Este agente não aceita pedidos de rotina.",
                );
                e.detalhes = Some(json!({"recurso": "rotinas", "agente": self.d.agente}));
                return Err(e);
            }
        }
        let prioridade = match dados.get("prioridade") {
            None | Some(Value::Null) => contrato::PrioridadeEnvio::Normal,
            Some(Value::String(s)) => {
                contrato::PrioridadeEnvio::de_str(s).ok_or_else(|| campo("/prioridade"))?
            }
            Some(_) => return Err(campo("/prioridade")),
        };
        let anexos = dados.get("anexos").cloned().unwrap_or(json!([]));
        let Some(lista) = anexos.as_array() else {
            return Err(campo("/anexos"));
        };
        for (i, a) in lista.iter().enumerate() {
            match a["tipo"].as_str() {
                Some("arquivo_na_pasta") => {
                    let c = a["caminho"]
                        .as_str()
                        .ok_or_else(|| campo(&format!("/anexos/{i}/caminho")))?;
                    if !self.dentro_da_pasta(c) {
                        return Err(Erro::da_politica(
                            contrato::POLITICA_PASTA,
                            "Anexo fora da pasta da sessão.",
                            "pastas_permitidas",
                        ));
                    }
                }
                Some("texto") | Some("imagem") => {}
                _ => return Err(campo(&format!("/anexos/{i}/tipo"))),
            }
        }
        let modo = dados.get("modo").filter(|v| !v.is_null()).cloned();
        if let Some(md) = &modo {
            let (classe, _) = nucleo::classe_pedida(&self.m.tabela, &self.d.agente, md)?;
            self.m.politica().conferir_modo(classe)?;
        }
        let texto_mascarado = self.m.mascara.texto(txt).unwrap_or_else(|| txt.to_owned());
        let item = ItemFila {
            item: uuid::Uuid::new_v4().to_string(),
            texto: texto_mascarado,
            anexos,
            origem: origem.into(),
            criado_em: hora_agora(),
            modo,
            prioridade,
        };
        let conteudo = chave.as_ref().and_then(|_| {
            self.m
                .arm
                .comando(chave.as_deref().unwrap_or_default())
                .ok()
                .flatten()
                .map(|r| r.conteudo)
        });
        // P-2: a fila parada pela queda do agente se desfaz com o `sessao.enviar`
        // seguinte, de qualquer origem. A marca sai antes de avaliar o pedido e
        // volta se ele não entrar: pedido com erro não muda nada. Quem reabre o
        // agente é o `tentar_andar` que o laço da sessão chama depois deste
        // comando, e a fila anda na ordem, sem refazer o turno interrompido: uma
        // mensagem dá uma tentativa de abrir, nunca um laço. A parada de
        // propósito (pessoa, freio contra laço, anfitrião vivo não adotado,
        // sessão gravada antes do motivo) e a espera no limite da conta não
        // passam por aqui.
        let solta = self.d.fila_parada_por_queda() && self.d.estado != "parada_no_limite";
        let antes = (
            self.d.motivo_espera.clone(),
            self.aviso_retido,
            self.aviso_vaga,
        );
        if solta {
            self.d.soltar_fila();
            self.d.motivo_espera = None;
            self.aviso_retido = false;
            self.aviso_vaga = false;
        }
        let r = self
            .enviar_item(item, origem, prioridade, chave, conteudo)
            .await;
        if solta && !self.d.fila_parada {
            match &r {
                // O pedido não entrou: nada muda, a fila segue parada pela queda.
                Err(_) => {
                    self.d.parar_fila(parada::QUEDA);
                    (self.d.motivo_espera, self.aviso_retido, self.aviso_vaga) = antes;
                }
                // Entregue direto (fila vazia, agente de pé): nenhum item passou
                // pela fila, mas ela deixou de estar parada, e a cópia da sessão
                // no serviço só fica sabendo por `fila.mudou`.
                Ok(v) if v["situacao"] == "entregue_agora" => {
                    let _ = self.gravar(vec![self.ev_fila()]);
                }
                Ok(_) => {}
            }
        }
        r
    }

    /// Resto de [`Self::enviar`], com o pedido já conferido: entrega agora,
    /// injeta no turno ativo ou põe na fila.
    async fn enviar_item(
        &mut self,
        mut item: ItemFila,
        origem: &str,
        prioridade: contrato::PrioridadeEnvio,
        chave: Option<String>,
        conteudo: Option<String>,
    ) -> Resultado {
        // EP12-07 / C12-13.4 (4): em `parada_no_limite`, apenas `sessao.enviar` de
        // `origem == "pessoa"` com `fila_parada == false` retira a sessão de
        // `parada_no_limite` -> `livre` antes de avaliar `pode_agora`. Mensagens de
        // `aplicativo`, `colega` ou `rotina` permanecem na fila sem furar espera.
        if self.d.estado == "parada_no_limite" && origem == "pessoa" && !self.d.fila_parada {
            let destino = if self.ag.is_some() {
                "livre"
            } else {
                "dormindo"
            };
            self.d.estado = destino.into();
            self.d.motivo_espera = None;
            let ev_est = EventoNovo::novo(
                "sessao.estado",
                Some(&self.d.sessao),
                None,
                json!({"estado": destino, "motivo": "novo_pedido_pessoa"}),
            );
            self.gravar(vec![ev_est])?;
        }
        let pode_agora = !self.em_turno_real()
            && self.d.fila.is_empty()
            && self.ag.is_some()
            && self.motivo_espera().is_none()
            && self.perms.is_empty();
        if pode_agora {
            let turno = self
                .iniciar_turno(item.clone(), false, chave.as_deref(), conteudo)
                .await?;
            return Ok(
                json!({"situacao": "entregue_agora", "item": item.item, "turno": turno, "prioridade": prioridade.nome()}),
            );
        }

        // CONV-16 / C12-10: `entrar_ja` injeta no turno ativo sem cancelar somente
        // quando o agente declara suporte; caso contrário, fallback limpo para `furar_fila`.
        let mut fallback_entrar_ja = false;
        let prioridade_pedida = prioridade.nome();
        if prioridade == contrato::PrioridadeEnvio::EntrarJa {
            let turno_ativo = self
                .turno
                .as_ref()
                .filter(|t| !t.cancelado)
                .map(|t| t.id.clone());
            let suporta_mid_turn = self
                .ag
                .as_ref()
                .is_some_and(|ag| ag.modo_injecao_no_turno().is_some());
            if let Some(turno_id) = turno_ativo
                && let Some(ag) = self.ag.as_ref()
                && suporta_mid_turn
                && self.perms.is_empty()
                && item.modo.is_none()
                && let Some(sessao_acp) = self.d.sessao_acp.as_deref().filter(|s| !s.is_empty())
            {
                let sessao_acp = sessao_acp.to_owned();
                let blocos = Self::montar_blocos_item(&item);
                let mut meta = acp::meta_do_pedido(&item.origem);
                if let Some(o) = meta.as_object_mut() {
                    o.insert("prioridade".into(), json!("entrar_ja"));
                }
                // BF-12: aguarda a confirmação nos 3 transportes antes de gravar/responder sucesso.
                if ag
                    .enviar_injetado(&turno_id, &sessao_acp, &blocos, &meta)
                    .await?
                    == ResultadoInjecao::Injetado
                {
                    // BF-31: mantém `situacao` dentro do conjunto fechado do contrato (`entregue_agora | na_fila`).
                    let r = json!({
                        "situacao": "entregue_agora",
                        "item": item.item,
                        "turno": turno_id,
                        "prioridade": "entrar_ja",
                        "injetado": true,
                    });
                    let ev = self.ev(
                        "sessao.info",
                        json!({
                            "entrar_ja": {
                                "item": item.item,
                                "turno": turno_id,
                                "origem": item.origem,
                                "texto": item.texto,
                                "anexos": item.anexos,
                            }
                        }),
                    );
                    let reg = Self::reg_resultado(chave.as_deref(), "sessao.enviar", conteudo, &r);
                    self.gravar_com(vec![ev], |t| match &reg {
                        Some((k, rg)) => t.comando(k, rg),
                        None => Ok(()),
                    })?;
                    self.atividade = Instant::now();
                    return Ok(r);
                }
            }
            fallback_entrar_ja = true;
            item.prioridade = contrato::PrioridadeEnvio::FurarFila;
        }

        if self.d.fila.len() >= padroes::TETO_FILA_SESSAO {
            return Err(Erro::novo(
                contrato::FILA_CHEIA,
                format!(
                    "A fila da sessão atingiu o teto de {} itens.",
                    padroes::TETO_FILA_SESSAO
                ),
            ));
        }

        // CONV-17: `furar_fila` entra à frente dos pendentes `normal` (FIFO entre prioritários).
        let pos_idx = if item.prioridade.eh_prioritaria() {
            self.d
                .fila
                .iter()
                .position(|x| !x.prioridade.eh_prioritaria())
                .unwrap_or(self.d.fila.len())
        } else {
            self.d.fila.len()
        };
        self.d.fila.insert(pos_idx, item.clone());

        let motivo = self.motivo_espera();
        let mut r = json!({
            "situacao": "na_fila",
            "item": item.item,
            "posicao": pos_idx + 1,
            "prioridade": item.prioridade.nome(),
        });
        if fallback_entrar_ja {
            r["fallback_de"] = json!("entrar_ja");
        }
        if let Some(mo) = motivo {
            r["motivo_espera"] = json!(mo);
        }
        let mut evs = vec![self.ev_fila()];
        // C12-11.1 / TC12-15: na 1ª vez na vida da sessão em que um envio vai à fila
        // por haver turno real aberto num provedor sem injeção no turno, emite aviso único.
        let emitir_aviso_fila = self.maquina.is_some()
            && self.em_turno_real()
            && !self.d.aviso_fila_emitido
            && self
                .ag
                .as_ref()
                .is_none_or(|a| a.modo_injecao_no_turno().is_none());
        if emitir_aviso_fila {
            self.d.aviso_fila_emitido = true;
            evs.push(self.m.aviso(
                Some(&self.d.sessao),
                "agente",
                "Mensagem colocada na fila: este agente conclui o turno em andamento antes de receber a próxima mensagem.",
                json!({"detalhes": {"motivo": "mensagem_enfileirada_sem_injecao", "prioridade_pedida": prioridade_pedida}}),
            ));
        }
        let reg = Self::reg_resultado(chave.as_deref(), "sessao.enviar", conteudo, &r);
        // DeepSeek 1214 #8: `gravar_ou_desfazer`, porque o item sai da fila abaixo;
        // o `fila.mudou` e o aviso não podem ficar retidos (disco cheio) e sair depois.
        if let Err(e) = self.gravar_ou_desfazer(evs, |t| match &reg {
            Some((k, rg)) => t.comando(k, rg),
            None => Ok(()),
        }) {
            // Não gravou: o pedido não entrou na fila (M-17, M-22).
            self.d.fila.remove(pos_idx);
            if emitir_aviso_fila {
                self.d.aviso_fila_emitido = false;
            }
            return Err(e);
        }
        Ok(r)
    }

    fn dentro_da_pasta(&self, c: &str) -> bool {
        let pol = self.m.politica();
        caminho_dentro_da_sessao_ou_politica(Path::new(&self.d.pasta), &pol, c)
    }

    /// Começa um turno com o item (M-20, M-21). Grava antes de mandar.
    async fn iniciar_turno(
        &mut self,
        item: ItemFila,
        da_fila: bool,
        chave: Option<&str>,
        conteudo: Option<String>,
    ) -> Result<String, Erro> {
        if self.ag.is_none() {
            return Err(Erro::novo(contrato::INTERNO, "agente não está de pé"));
        }
        // ADR-001 + M-21: no modo anfitrião, confirma no anfitrião todos os
        // eventos já gravados (inclusive `turno.fim` anterior) antes de disparar
        // o próximo `session/prompt`.
        if !self.acks_pendentes.is_empty() {
            let _ = self.m.arm.esperar_duravel().await;
            self.drenar_acks();
        }
        let (turno, sessao_acp, blocos, meta) =
            self.gravar_inicio_turno(&item, da_fila, chave, conteudo)?;
        // Só agora, gravado o começo, o pedido vai ao agente (ou ao anfitrião).
        match self.ag.as_ref().map(|a| &a.transporte) {
            Some(TransporteAgente::Direto { con, .. }) => {
                let rx_acp = con.pedido(&sessao_acp, &blocos, &meta);
                let (tx_conv, rx_conv) = oneshot::channel();
                tokio::spawn(async move {
                    let res = match rx_acp.await {
                        Ok(Ok(v)) => Ok(v),
                        Ok(Err(e)) => Err(ErroTurnoRpc::from(e)),
                        Err(_) => Err(ErroTurnoRpc {
                            codigo: acp::ErroRpc::CONEXAO_ENCERRADA,
                            mensagem: "conexão encerrada".into(),
                            dados: None,
                        }),
                    };
                    let _ = tx_conv.send(res);
                });
                if let Some(t) = self.turno.as_mut() {
                    t.resposta = Some(rx_conv);
                }
            }
            Some(TransporteAgente::DiretoInterno { con, .. }) => {
                let b = blocos_para_interno(&blocos);
                let rx_int = con.pedido(&sessao_acp, &b, &meta);
                let (tx_conv, rx_conv) = oneshot::channel();
                tokio::spawn(async move {
                    let res = match rx_int.await {
                        Ok(Ok(v)) => Ok(v),
                        Ok(Err(e)) => Err(ErroTurnoRpc::from(e)),
                        Err(_) => Err(ErroTurnoRpc {
                            codigo: acp::ErroRpc::CONEXAO_ENCERRADA,
                            mensagem: "conexão encerrada".into(),
                            dados: None,
                        }),
                    };
                    let _ = tx_conv.send(res);
                });
                if let Some(t) = self.turno.as_mut() {
                    t.resposta = Some(rx_conv);
                }
            }
            Some(TransporteAgente::Anfitriao { cliente, .. }) => {
                let rx_inicio = cliente.enviar_prompt(&turno, &sessao_acp, &blocos, &meta, false);
                let motivo_falha =
                    match tokio::time::timeout(PRAZO_INICIO_TURNO_ANFITRIAO, rx_inicio).await {
                        Ok(Ok(Ok(_))) => None,
                        Ok(Ok(Err(e))) => Some(format!(
                            "O anfitrião recusou iniciar o turno (código {}): {}.",
                            e.codigo, e.mensagem
                        )),
                        Ok(Err(_)) => {
                            Some("A conexão com o anfitrião fechou ao iniciar o turno.".to_owned())
                        }
                        Err(_) => Some(
                            "Tempo esgotado aguardando o anfitrião iniciar o turno.".to_owned(),
                        ),
                    };
                if let Some(motivo) = motivo_falha {
                    // Saída do motor no meio do envio: o começo do turno e o pedido
                    // já estão gravados, e a adoção confere com o anfitrião se ele
                    // chegou (ou repete só o pedido confirmado, ADR-001). Devolver erro
                    // recolocaria o item na fila, e ele rodaria duas vezes.
                    if self.m.saindo() {
                        return Ok(turno);
                    }
                    self.agente_caiu(Some((contrato::AGENTE_MORREU, &motivo)))
                        .await;
                    return Err(Erro::novo(contrato::AGENTE_MORREU, motivo));
                }
            }
            None => {}
        }
        self.atividade = Instant::now();
        Ok(turno)
    }

    /// Parte síncrona de [`Self::iniciar_turno`]: arma o turno em memória e grava
    /// o começo dele (M-20, M-21). Se a gravação falha, desfaz tudo e devolve o
    /// erro; o pedido não foi ao agente. Devolve `(turno, sessao_acp, blocos, meta)`.
    fn gravar_inicio_turno(
        &mut self,
        item: &ItemFila,
        da_fila: bool,
        chave: Option<&str>,
        conteudo: Option<String>,
    ) -> Result<(String, String, Vec<acp::BlocoPedido>, Value), Erro> {
        let sessao_acp = self.d.sessao_acp.clone().unwrap_or_default();
        let turno = uuid::Uuid::new_v4().to_string();
        let blocos = Self::montar_blocos_item(item);
        let meta = acp::meta_do_pedido(&item.origem);
        self.d.turno = Some(turno.clone());
        self.d.turno_prompt = Some(PromptConfirmado {
            turno: turno.clone(),
            blocos: blocos.clone(),
            meta: meta.clone(),
        });
        self.d.turno_cancelado = false;
        self.d.motivo_espera = None;
        self.d.interrompida = false;
        self.aviso_retido = false;
        if let Some(ref mut mq) = self.maquina {
            mq.iniciar_turno_pedido();
            self.sincronizar_estado_maquina();
        }
        if let Some(log) = self.ag.as_mut().and_then(|a| a.log_sessao.as_mut()) {
            let _ = log.marcar_inicio_turno();
        }
        self.ultimo_check_log = None;
        self.modelo_efetivo_turno = self.d.modelo.clone().or_else(|| {
            self.ag
                .as_ref()
                .and_then(|a| acp::opcao_da_categoria(&a.opcoes, "model"))
                .and_then(|o| o.atual)
        });
        self.texto_turno_buf.clear();
        self.texto_pos_ferramenta_buf.clear();
        self.ferramentas_concluidas_turno = 0;
        self.bloqueio_classificado_turno = false;
        self.turno = Some(TurnoVivo {
            id: turno.clone(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        let mut evs = vec![self.ev(
            "turno.inicio",
            json!({"turno": turno, "origem": item.origem, "pedido": {"texto": item.texto, "anexos": item.anexos, "origem": item.origem}, "item": item.item}),
        )];
        let estado_antes = self.d.estado.clone();
        let matar_armado_antes = self.matar_em.is_some();
        if let Some(e) = self.mudar_estado("rodando") {
            evs.push(e);
        }
        if da_fila {
            evs.push(self.ev_fila());
        }
        let r = json!({"situacao": "entregue_agora", "item": item.item, "turno": turno});
        let reg = Self::reg_resultado(chave, "sessao.enviar", conteudo, &r);
        // DeepSeek 1214 #19: o turno não começou, então nada do que mudou aqui
        // pode ficar: nem o estado `rodando` (prenderia troca de perfil,
        // hibernação e manutenção sem turno nenhum) nem os eventos retidos
        // com o disco cheio (`turno.inicio` sairia depois de um turno que não houve).
        // O disco cheio também cancela "o turno" (M-72) e arma `matar_em`; sem turno
        // para encerrar, nada o desarmaria e o agente cairia no fim do prazo.
        if let Err(e) = self.gravar_ou_desfazer(evs, |t| match &reg {
            Some((k, rg)) => t.comando(k, rg),
            None => Ok(()),
        }) {
            self.turno = None;
            self.d.turno = None;
            self.d.turno_prompt = None;
            self.d.turno_cancelado = false;
            self.d.estado = estado_antes;
            if !matar_armado_antes {
                self.matar_em = None;
            }
            if let Some(ref mut mq) = self.maquina {
                let _ = mq.ao_agente_morrer();
                self.sincronizar_estado_maquina();
            }
            return Err(e);
        }
        Ok((turno, sessao_acp, blocos, meta))
    }

    async fn tentar_andar(&mut self) {
        self.religar_mcp_se_pendente().await;
        loop {
            if self.em_turno_real() || self.d.fila.is_empty() || self.d.estado == "fechada" {
                return;
            }
            if let Some(motivo) = self.motivo_espera() {
                if self.d.motivo_espera.as_deref() != Some(motivo) {
                    self.d.motivo_espera = Some(motivo.into());
                    let mut evs = vec![self.ev_fila()];
                    if motivo == "eventos_retidos" && !self.aviso_retido {
                        self.aviso_retido = true;
                        evs.push(self.m.aviso(
                            Some(&self.d.sessao),
                            "eventos_retidos",
                            "Eventos não confirmados demais: turno novo espera (M-72).",
                            json!({"posicao": 1}),
                        ));
                    }
                    if motivo == "teto_sessoes" && !self.aviso_vaga {
                        self.aviso_vaga = true;
                        self.m.esperar_vaga(&self.d.sessao);
                        evs.push(self.m.aviso(
                            Some(&self.d.sessao),
                            "nao_pode_acordar",
                            "A sessão não pode acordar agora: teto de sessões acordadas.",
                            json!({"posicao": 1, "detalhes": {"motivo": "teto_sessoes"}}),
                        ));
                    }
                    let _ = self.gravar(evs);
                } else if motivo == "teto_sessoes" {
                    self.m.esperar_vaga(&self.d.sessao);
                }
                if motivo == "eventos_retidos" {
                    // Reavalia quando o servidor confirmar.
                    let tx = self.m.sessao_tx(&self.d.sessao);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if let Some(tx) = tx {
                            let _ = tx.send(Msg::Andar);
                        }
                    });
                }
                return;
            }
            if self.ag.is_none() {
                let Some(guarda_vaga) = self.m.reservar_vaga(&self.d.sessao) else {
                    if self.d.motivo_espera.as_deref() != Some("teto_sessoes") {
                        self.d.motivo_espera = Some("teto_sessoes".into());
                        let mut evs = vec![self.ev_fila()];
                        if !self.aviso_vaga {
                            self.aviso_vaga = true;
                            self.m.esperar_vaga(&self.d.sessao);
                            evs.push(self.m.aviso(
                                Some(&self.d.sessao),
                                "nao_pode_acordar",
                                "A sessão não pode acordar agora: teto de sessões acordadas.",
                                json!({"posicao": 1, "detalhes": {"motivo": "teto_sessoes"}}),
                            ));
                        }
                        let _ = self.gravar(evs);
                    } else {
                        self.m.esperar_vaga(&self.d.sessao);
                    }
                    return;
                };
                if !self.acordar_com_vaga(guarda_vaga).await {
                    return;
                }
            }
            if !self.perms.is_empty() {
                return;
            }
            // CONV-17 anti-starvation: após `MAX_FUROS_CONSECUTIVOS` prioritários
            // seguidos, promove o item `normal` mais antigo na fila.
            let idx = if self.d.fila[0].prioridade.eh_prioritaria()
                && self.d.furos_consecutivos >= padroes::MAX_FUROS_CONSECUTIVOS
            {
                self.d
                    .fila
                    .iter()
                    .position(|x| !x.prioridade.eh_prioritaria())
                    .unwrap_or(0)
            } else {
                0
            };
            let item = self.d.fila.remove(idx);
            let furos_antes = self.d.furos_consecutivos;
            if item.prioridade.eh_prioritaria() {
                self.d.furos_consecutivos = self.d.furos_consecutivos.saturating_add(1);
            } else {
                self.d.furos_consecutivos = 0;
            }
            if let Some(md) = item.modo.clone()
                && let Err(e) = self.trocar_modo_pedido(&md, "servidor").await
            {
                self.d.furos_consecutivos = furos_antes;
                self.d.fila.insert(idx, item);
                if self.m.saindo() {
                    // A conexão caiu com o motor: a fila segue na volta.
                    return;
                }
                self.d.parar_fila(parada::QUEDA);
                anotar_queda(&self.d, &e.codigo, "a troca de modo falhou");
                let evs = vec![
                    self.ev("erro", json!({"codigo": e.codigo, "mensagem": e.mensagem, "pode_repetir": e.pode_repetir})),
                    self.ev_fila(),
                ];
                let _ = self.gravar(evs);
                return;
            }
            if self
                .iniciar_turno(item.clone(), true, None, None)
                .await
                .is_err()
            {
                self.d.furos_consecutivos = furos_antes;
                self.d.fila.insert(idx, item);
                let _ = self.gravar(vec![self.ev_fila()]);
                return;
            }
        }
    }

    /// Acorda a sessão (M-24): sobe o agente e retoma a sessão no modo dela
    /// (M-78), conferindo de novo a pasta e a política (M-12), mantendo a vaga
    /// reservada por `GuardaVagaSessao` até a confirmação ou liberação em erro/cancelamento (BF-04).
    async fn acordar_com_vaga(&mut self, guarda_vaga: crate::nucleo::GuardaVagaSessao) -> bool {
        // P-22: na retomada ou na recarga, a sessão volta ao modo de antes do
        // "permitir sempre", não ao que ele ligou.
        let mut evs_modo = Vec::new();
        if let Some(antes) = self.d.modo_antes_do_sempre.take() {
            self.d.modo = antes;
            evs_modo.push(self.ev(
                "sessao.info",
                json!({"modo": self.d.modo, "quem_mudou": "motor", "origem": "retomada"}),
            ));
        }
        let pol = self.m.politica();
        let conferir = (|| -> Result<(), Erro> {
            pol.exigir_valida()?;
            pol.conferir_agente(&self.d.agente)?;
            pol.conferir_pasta(Path::new(&self.d.pasta))?;
            pol.conferir_modo(self.d.modo.classe)?;
            if !processo::abrir_permitido(
                self.m.isolamento.as_ref(),
                pol.regras.abrir_sem_limites_impostos,
            ) {
                return Err(Erro::da_politica(
                    contrato::POLITICA_LIMITES_NAO_IMPOSTOS,
                    "Limites de recurso não impostos.",
                    "abrir_sem_limites_impostos",
                ));
            }
            Ok(())
        })();
        let r = match conferir {
            Err(e) => Err(e),
            Ok(()) => match credenciais_e_pontes(&self.m, &self.d).await {
                Err(e) => Err(e),
                Ok(()) => {
                    let pedir_nova = self
                        .d
                        .sessao_acp
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty);
                    let res_subir = match subir_agente(&self.m, &self.d, pedir_nova).await {
                        Ok((ag, sa, ultimo_ev)) => Ok((ag, sa, ultimo_ev, pedir_nova)),
                        Err(e)
                            if !pedir_nova
                                && e.codigo == contrato::AGENTE_FALHOU_AO_INICIAR.codigo =>
                        {
                            subir_agente(&self.m, &self.d, true)
                                .await
                                .map(|(ag, sa, ultimo_ev)| (ag, sa, ultimo_ev, true))
                        }
                        Err(e) => Err(e),
                    };
                    match res_subir {
                        Err(e) => Err(e),
                        Ok((mut ag, sa, ultimo_ev, renovada)) => {
                            match fixar_modo_modelo_e_esforco_na_partida(
                                &mut ag,
                                &sa,
                                self.d.modo.classe,
                                Some(&self.d.modo.id),
                                self.d.modelo.as_deref(),
                                self.d.esforco.as_deref(),
                            )
                            .await
                            {
                                Ok(_) => {
                                    aguardar_mcp_antigravity_se_preciso(&self.d).await;
                                    Ok((ag, ultimo_ev, renovada.then(|| sa.id.clone())))
                                }
                                Err(e) => {
                                    ag.encerrar_definitivo(&self.m.pastas, &self.d.sessao).await;
                                    Err(e)
                                }
                            }
                        }
                    }
                }
            },
        };
        match r {
            Ok((ag, ultimo_ev, novo_sessao_acp)) => {
                if let Some(sid_novo) = novo_sessao_acp.filter(|s| !s.is_empty()) {
                    self.d.sessao_acp = Some(sid_novo);
                }
                self.d.pid = Some(ag.pid);
                let (hns, hpid) = ag.host_info();
                self.d.host_ns = hns;
                self.d.pid_anfitriao = hpid;
                self.d.ultimo_ev_host = ultimo_ev;
                self.d.hibernada_em = None;
                self.zerar_acks();
                if ag.entrada.usa_adaptador_interno() {
                    self.maquina = Some(MaquinaTurnoReal::nova(self.m.cfg.turno_real));
                    self.sincronizar_estado_maquina();
                }
                self.proxima_leitura_uso = (ag.entrada.capacidades.uso_programatico_habilitado
                    && ag.entrada.sessao.comando_uso.is_some())
                .then(|| Instant::now() + uso::INTERVALO_LEITURA_USO);
                self.ag = Some(ag);
                self.m
                    .confirmar_vaga_perfil(guarda_vaga, Some(&self.d.perfil));
                self.d.interrompida = false;
                self.atividade = Instant::now();
                let mut evs = evs_modo;
                evs.extend(self.mudar_estado("livre"));
                let _ = self.gravar(evs);
                true
            }
            // O motor está saindo: a retomada cai com ele, e a fila segue na volta.
            Err(_) if self.m.saindo() => false,
            Err(e) => {
                self.d.parar_fila(parada::QUEDA);
                anotar_queda(&self.d, &e.codigo, "o agente não abriu");
                let mut evs = evs_modo;
                evs.push(self.ev(
                    "erro",
                    json!({"codigo": e.codigo, "mensagem": e.mensagem, "pode_repetir": e.pode_repetir, "regra": e.regra, "detalhes": e.detalhes}),
                ));
                // C10-08.2 / C10-28.4: manutenção, partida ocupada ou credencial indisponível
                // mantêm a sessão adormecida (`dormindo`) para retomar depois, sem ir a `erro`.
                let manter_dormindo = e.codigo == contrato::PERFIL_EM_MANUTENCAO.codigo
                    || e.codigo == contrato::PERFIL_PARTIDA_OCUPADA.codigo
                    || e.codigo == contrato::PERFIL_CREDENCIAL_INDISPONIVEL.codigo;
                if !manter_dormindo {
                    evs.extend(self.mudar_estado("erro"));
                }
                evs.push(self.ev_fila());
                let _ = self.gravar(evs);
                // O agente não subiu: a credencial e a ponte que a tentativa
                // ligou saem com ela, como na queda (BF-03). Ficando, a ponte
                // pede renovação sem parar, e a tentativa seguinte reusaria a
                // credencial vencida: o agente abriria sem as ferramentas.
                revogar_credenciais(&self.m, &self.d.sessao);
                crate::ponte::parar(&self.m, &self.d.sessao);
                false
            }
        }
    }

    async fn trocar_modo_pedido(&mut self, md: &Value, quem: &str) -> Result<Modo, Erro> {
        let (classe, id) = nucleo::classe_pedida(&self.m.tabela, &self.d.agente, md)?;
        self.m.politica().conferir_modo(classe)?;
        let precisa_reiniciar_sem_bypass = self
            .ag
            .as_ref()
            .is_some_and(|ag| ag.com_flag_sem_permissao && classe != ClasseModo::SemPermissao);
        if precisa_reiniciar_sem_bypass {
            if self.em_turno_real() || self.turno.is_some() {
                return Err(Erro::novo(
                    contrato::SESSAO_EM_TURNO,
                    "Não é possível sair do modo sem permissão com um turno em andamento; pare a sessão ou aguarde o fim do turno.",
                ));
            }
            let novo = {
                let Some(ag) = self.ag.as_ref() else {
                    return Err(erro_ag(
                        contrato::AGENTE_MODO_INDISPONIVEL,
                        "A sessão não está com o agente ativo.",
                    ));
                };
                let id_resolvido = match id {
                    Some(i) => i,
                    None => ag
                        .entrada
                        .modo_da_classe(classe)
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            erro_ag(
                                contrato::AGENTE_MODO_INDISPONIVEL,
                                "A tabela de agentes não tem um modo dessa classe para este agente.",
                            )
                        })?,
                };
                if ag.entrada.classe_do_modo(&id_resolvido) != classe {
                    return Err(erro_ag(
                        contrato::AGENTE_MODO_INDISPONIVEL,
                        "O modo pedido não é da classe pedida.",
                    ));
                }
                if !ag.modos.iter().any(|m| m.id == id_resolvido) {
                    return Err(erro_ag(
                        contrato::AGENTE_MODO_INDISPONIVEL,
                        "O agente não oferece o modo pedido.",
                    ));
                }
                Modo {
                    classe,
                    id: id_resolvido,
                }
            };
            if let Some(ag) = self.ag.take() {
                ag.encerrar_definitivo(&self.m.pastas, &self.d.sessao).await;
            }
            self.m.marcar_viva_perfil(&self.d.sessao, None);
            self.d.pid = None;
            self.d.host_ns = None;
            self.d.pid_anfitriao = None;
            self.d.modo = novo.clone();
            self.d.modo_antes_do_sempre = None;
            match self.subir_no_modo_da_sessao().await {
                Ok((ag, ultimo_ev, _renovada)) => {
                    self.d.pid = Some(ag.pid);
                    let (hns, hpid) = ag.host_info();
                    self.d.host_ns = hns;
                    self.d.pid_anfitriao = hpid;
                    self.d.ultimo_ev_host = ultimo_ev;
                    self.zerar_acks();
                    if ag.entrada.usa_adaptador_interno() {
                        self.maquina = Some(MaquinaTurnoReal::nova(self.m.cfg.turno_real));
                        self.sincronizar_estado_maquina();
                    }
                    self.ag = Some(ag);
                    self.m
                        .marcar_viva_perfil(&self.d.sessao, Some(&self.d.perfil));
                    self.atividade = Instant::now();
                    let ev = self.ev("sessao.info", json!({"modo": novo, "quem_mudou": quem}));
                    self.gravar(vec![ev])?;
                    return Ok(novo);
                }
                Err(e) => {
                    let mut evs =
                        vec![self.ev("sessao.info", json!({"modo": novo, "quem_mudou": quem}))];
                    evs.extend(self.mudar_estado("dormindo"));
                    let _ = self.gravar(evs);
                    return Err(e);
                }
            }
        }
        let novo = if let Some(ag) = self.ag.as_mut() {
            let sa = acp::SessaoAgente {
                id: self.d.sessao_acp.clone().unwrap_or_default(),
                modos: ag.modos.clone(),
                // Leo: o modo em que o agente está de fato (o base, no modo do motor).
                modo_atual: Some(ag.entrada.modo_no_agente(&self.d.modo.id).to_owned()),
                opcoes_config: Value::Null,
                modo_por_opcao: ag.modo_por_opcao.clone(),
            };
            fixar_modo(ag, &sa, classe, id.as_deref()).await?
        } else {
            // Dormindo: vale na próxima retomada (M-78).
            let e = self
                .m
                .tabela
                .agentes
                .iter()
                .find(|e| e.id == self.d.agente)
                .expect("conhecido");
            let id = id
                .or_else(|| e.modo_da_classe(classe).map(str::to_owned))
                .ok_or_else(|| erro_ag(contrato::AGENTE_MODO_INDISPONIVEL, "Modo indisponível."))?;
            Modo { classe, id }
        };
        self.d.modo = novo.clone();
        // P-22: modo escolhido de novo pela pessoa substitui o de antes do
        // "permitir sempre".
        self.d.modo_antes_do_sempre = None;
        let ev = self.ev("sessao.info", json!({"modo": novo, "quem_mudou": quem}));
        self.gravar(vec![ev])?;
        self.aprovar_pendentes_sem_permissao().await;
        Ok(novo)
    }

    /// Leo: ao entrar no modo sem permissão, os pedidos que esperavam uma pessoa são
    /// aprovados pelo motor, como os que chegarem depois (`nova_permissao`).
    async fn aprovar_pendentes_sem_permissao(&mut self) {
        if self.d.modo.classe != ClasseModo::SemPermissao
            || !self.m.politica().modo_permitido(ClasseModo::SemPermissao)
        {
            return;
        }
        let alvos: Vec<(String, String)> = self
            .perms
            .iter()
            .filter(|(_, p)| p.tipo != "trocar_modo")
            .filter_map(|(k, p)| opcao_de_permitir(&p.opcoes).map(|(o, _)| (k.clone(), o)))
            .collect();
        for (pedido, opcao) in alvos {
            let _ = self.responder(&pedido, &opcao, json!("motor")).await;
        }
    }

    async fn definir(&mut self, d: &Value) -> Resultado {
        let mut pedidos: Vec<(&'static str, String)> = Vec::new();
        for c in ["modelo", "esforco"] {
            match d.get(c) {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) if !s.is_empty() => pedidos.push((c, s.clone())),
                Some(_) => return Err(campo(&format!("/{c}"))),
            }
        }
        let md = d.get("modo").filter(|v| !v.is_null());
        if md.is_none() && pedidos.is_empty() {
            return Err(campo("/modo"));
        }
        // BF-13/BF-27: pré-valida `modelo` e `esforco` antes de aplicar qualquer alteração
        // ao agente (inclusive `modo` ou `modelo` antes de um `esforco` inválido).
        if let Some(ag) = self.ag.as_ref() {
            for (c, v) in &pedidos {
                let _ = validar_opcao(ag, c, v)?;
            }
        }
        if let Some(md) = md {
            self.trocar_modo_pedido(md, "servidor").await?;
        }
        if !pedidos.is_empty() {
            let sid = self.d.sessao_acp.clone().unwrap_or_default();
            let modo = self.d.modo.id.clone();
            if let Some(ag) = self.ag.as_mut() {
                let modelo = pedidos
                    .iter()
                    .find(|p| p.0 == "modelo")
                    .map(|p| p.1.as_str());
                let esforco = pedidos
                    .iter()
                    .find(|p| p.0 == "esforco")
                    .map(|p| p.1.as_str());
                fixar_modelo_e_esforco(ag, &sid, modelo, esforco, &modo).await?;
            }
            // Dormindo: vale na próxima retomada, conferido lá (M-78).
            let modelo_anterior = self.d.modelo.clone();
            let mut info = json!({"quem_mudou": "servidor"});
            for (c, v) in &pedidos {
                info[*c] = json!(v);
                if *c == "modelo" {
                    self.d.modelo = Some(v.clone());
                } else {
                    self.d.esforco = Some(v.clone());
                }
            }
            let mut evs = vec![self.ev("sessao.info", info)];
            // EP12-07 / C12-13.4 (2): mudar `modelo` (efetivamente diferente) retira
            // a sessão de `parada_no_limite` -> `livre`; mudar só `esforco` ou repetir
            // o mesmo modelo mantém `parada_no_limite`.
            let modelo_mudou = pedidos
                .iter()
                .any(|(c, v)| *c == "modelo" && modelo_anterior.as_deref() != Some(v.as_str()));
            if modelo_mudou && self.d.estado == "parada_no_limite" {
                let destino = if self.ag.is_some() {
                    "livre"
                } else {
                    "dormindo"
                };
                self.d.estado = destino.into();
                self.d.motivo_espera = None;
                evs.push(EventoNovo::novo(
                    "sessao.estado",
                    Some(&self.d.sessao),
                    None,
                    json!({"estado": destino, "motivo": "modelo_trocado"}),
                ));
            }
            self.gravar(evs)?;
        }
        let mut r = json!({"modo": self.d.modo});
        if let Some(x) = &self.d.modelo {
            r["modelo"] = json!(x);
        }
        if let Some(x) = &self.d.esforco {
            r["esforco"] = json!(x);
        }
        Ok(r)
    }

    /// CONV-30: troca o perfil de credencial numa sessão aberta sem perder o
    /// histórico (`redb`), validando existência/escopo e reiniciando apenas o
    /// processo filho do agente com o novo perfil (sem vazar credencial antiga).
    ///
    /// Tudo o que pode recusar a troca é conferido antes de derrubar o agente
    /// que está funcionando: a política (válida, agente, pasta, modo, limites),
    /// o perfil e as credenciais das pontes. Se o agente novo não subir depois
    /// disso, a sessão fica no perfil anterior, sem processo, em `dormindo`, e
    /// isso é gravado e avisado (`sessao.estado`): memória, `redb` e servidor
    /// contam a mesma coisa, e o próximo pedido acorda no perfil anterior.
    async fn trocar_perfil(&mut self, d: &Value) -> Resultado {
        if self.d.estado == "fechada" {
            return Err(Erro::novo(
                contrato::SESSAO_FECHADA,
                "A sessão está fechada.",
            ));
        }
        if self.em_turno_real()
            || self.segundo_plano_interno_ativo()
            || self.d.estado == "rodando"
            || self.d.estado == "esperando_permissao"
        {
            let mut e = Erro::novo(
                contrato::SESSAO_EM_TURNO,
                if self.segundo_plano_interno_ativo() && !self.em_turno_real() {
                    "Não é possível trocar de perfil com ferramenta em segundo plano em andamento; aguarde concluir ou pare a sessão."
                } else {
                    "Não é possível trocar de perfil com um turno em andamento; aguarde ou pare o turno."
                },
            );
            e.detalhes = Some(json!({
                "estado": self.d.estado,
                "segundo_plano_interno": self.segundo_plano_interno_ativo(),
            }));
            return Err(e);
        }
        let pol = self.m.politica();
        pol.exigir_valida()?;
        let novo_nome = texto(d, "perfil")?;
        let _guarda_abertura = self.m.reservar_abertura_perfil(novo_nome)?;
        let Some(p) = self.m.segredos.perfil(novo_nome) else {
            return Err(Erro::novo(
                contrato::PERFIL_NAO_ENCONTRADO,
                "Perfil de credencial não encontrado neste nó.",
            ));
        };
        if let Err(e) = self.m.segredos.conferir_permissoes_raiz_perfil(novo_nome) {
            self.m.emitir(vec![EventoNovo::novo(
                "erro",
                Some(&self.d.sessao),
                None,
                json!({
                    "codigo": e.codigo,
                    "mensagem": e.mensagem,
                    "pode_repetir": e.pode_repetir,
                    "perfil": novo_nome,
                    "detalhes": e.detalhes,
                }),
            )]);
            return Err(e);
        }
        if p.agente != self.d.agente {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "O perfil escolhido pertence a outro agente e não pode ser usado nesta sessão.",
            ));
        }
        let Some(ent_tab) = self.m.tabela.entrada_para_instalada(&self.d.agente) else {
            return Err(erro_ag(
                contrato::AGENTE_DESCONHECIDO,
                "Agente fora da tabela de agentes.",
            ));
        };
        if !ent_tab.aceita_perfil(p.tipo, p.repasse) {
            return Err(Erro::novo(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Este agente não aceita o tipo de credencial do perfil.",
            ));
        }
        if p.tipo == crate::agentes::TipoCredencial::LoginNoAgente
            && !pol.regras.permitir_login_no_agente
        {
            return Err(Erro::da_politica(
                contrato::PERFIL_TIPO_NAO_ACEITO,
                "Perfil de login no próprio agente bloqueado pela política local.",
                "permitir_login_no_agente",
            ));
        }
        if p.tipo == crate::agentes::TipoCredencial::ChaveApi
            && !p.gerido
            && self.m.segredos.chave_do_perfil(novo_nome).is_none()
        {
            return Err(Erro::novo(
                contrato::PERFIL_SEM_LOGIN,
                "Perfil de chave de API sem chave gravada.",
            ));
        }

        let estava_vivo = self.ag.is_some();
        if estava_vivo {
            // As mesmas conferências da retomada (M-12, M-77), antes de derrubar.
            pol.conferir_agente(&self.d.agente)?;
            pol.conferir_pasta(Path::new(&self.d.pasta))?;
            pol.conferir_modo(self.d.modo.classe)?;
            if !processo::abrir_permitido(
                self.m.isolamento.as_ref(),
                pol.regras.abrir_sem_limites_impostos,
            ) {
                return Err(Erro::da_politica(
                    contrato::POLITICA_LIMITES_NAO_IMPOSTOS,
                    "Limites de recurso não impostos.",
                    "abrir_sem_limites_impostos",
                ));
            }
            credenciais_e_pontes(&self.m, &self.d).await?;
        }

        let perfil_anterior = self.d.perfil.clone();
        let tipo_anterior = self.d.tipo_perfil.clone();
        let sessao_acp_anterior = self.d.sessao_acp.clone();
        let tipo_novo = tipo_nome(p.tipo).to_owned();
        // Antigravity aceita `session/resume` de UUID de outro perfil silenciosamente e depois
        // quebra no primeiro `session/prompt` com `-32603: Failed to read session <uuid>`.
        // Quando troca para perfil diferente estando hibernada (`!estava_vivo`), a sessão ACP
        // anterior também pertence ao HOME isolado do perfil antigo: zera `sessao_acp` e sinaliza
        // `sessao_acp_renovada: true` para o serviço injetar o contexto de continuidade na retomada.
        let forcar_nova_acp = novo_nome != perfil_anterior
            && (self.d.agente == "antigravity"
                || !estava_vivo
                || d.get("nova_sessao_acp").and_then(Value::as_bool) == Some(true));

        self.d.perfil = novo_nome.to_owned();
        self.d.tipo_perfil = tipo_novo.clone();
        if forcar_nova_acp {
            self.d.sessao_acp = None;
        }
        let mut sessao_acp_renovada = forcar_nova_acp;

        if estava_vivo {
            self.derrubar_agente().await;
            match self.subir_no_modo_da_sessao().await {
                Ok((ag, ultimo_ev, renovada)) => {
                    sessao_acp_renovada = sessao_acp_renovada || renovada;
                    self.d.pid = Some(ag.pid);
                    let (hns, hpid) = ag.host_info();
                    self.d.host_ns = hns;
                    self.d.pid_anfitriao = hpid;
                    self.d.ultimo_ev_host = ultimo_ev;
                    self.d.hibernada_em = None;
                    self.zerar_acks();
                    if ag.entrada.usa_adaptador_interno() {
                        self.maquina = Some(MaquinaTurnoReal::nova(self.m.cfg.turno_real));
                        self.sincronizar_estado_maquina();
                    }
                    self.proxima_leitura_uso = (ag.entrada.capacidades.uso_programatico_habilitado
                        && ag.entrada.sessao.comando_uso.is_some())
                    .then(|| Instant::now() + uso::INTERVALO_LEITURA_USO);
                    self.ag = Some(ag);
                    self.m
                        .marcar_viva_perfil(&self.d.sessao, Some(&self.d.perfil));
                    self.atividade = Instant::now();
                }
                Err(mut e) => {
                    // O agente anterior já caiu: volta o perfil anterior, sem
                    // processo, e o estado novo vai para o disco e o servidor.
                    self.d.perfil = perfil_anterior.clone();
                    self.d.tipo_perfil = tipo_anterior;
                    self.d.sessao_acp = sessao_acp_anterior;
                    self.d.pid = None;
                    self.d.host_ns = None;
                    self.d.pid_anfitriao = None;
                    self.d.ultimo_ev_host = 0;
                    self.zerar_acks();
                    self.atividade = Instant::now();
                    self.d.estado = "dormindo".into();
                    let ev = EventoNovo::novo(
                        "sessao.estado",
                        Some(&self.d.sessao),
                        None,
                        json!({"estado": "dormindo", "motivo": "troca_de_perfil_falhou"}),
                    );
                    if let Err(g) = self.gravar(vec![ev]) {
                        eprintln!(
                            "motor: [sessão {}] troca de perfil falhou e o estado não foi gravado: {}",
                            self.d.sessao, g.mensagem
                        );
                    }
                    let mut det = match e.detalhes.take() {
                        Some(Value::Object(o)) => o,
                        _ => serde_json::Map::new(),
                    };
                    det.insert("perfil_mantido".into(), json!(perfil_anterior));
                    det.insert("estado".into(), json!("dormindo"));
                    e.detalhes = Some(Value::Object(det));
                    return Err(e);
                }
            }
        }

        let res = json!({
            "perfil_anterior": perfil_anterior,
            "perfil_novo": self.d.perfil,
            "tipo_novo": tipo_novo,
            "reiniciou_processo": estava_vivo,
            "sessao_acp_renovada": sessao_acp_renovada,
        });
        let mut evs = vec![self.ev("sessao.perfil_trocado", res.clone())];
        // EP12-07 / C12-13.4 (1): troca bem-sucedida com agente vivo retira
        // `parada_no_limite` -> `livre` (se estava dormindo, mantém `dormindo`).
        if self.d.estado == "parada_no_limite" {
            let destino = if estava_vivo { "livre" } else { "dormindo" };
            self.d.estado = destino.into();
            self.d.motivo_espera = None;
            evs.push(EventoNovo::novo(
                "sessao.estado",
                Some(&self.d.sessao),
                None,
                json!({"estado": destino, "motivo": "perfil_trocado"}),
            ));
        }
        self.gravar(evs)?;
        Ok(res)
    }

    /// Sobe o agente reabrindo a sessão dele (ou criando uma sessão ACP nova se `sessao_acp`
    /// estiver vazio ou não existir no perfil destino, ex.: troca de perfil com HOME isolado)
    /// e põe de novo o modo, o modelo e o esforço da sessão. Falhou no meio: a árvore do processo
    /// que chegou a subir é encerrada.
    async fn subir_no_modo_da_sessao(&mut self) -> Result<(AgenteVivo, u64, bool), Erro> {
        let pedir_nova = self
            .d
            .sessao_acp
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
        let (mut ag, sa, ultimo_ev, renovada) = match subir_agente(&self.m, &self.d, pedir_nova).await
        {
            Ok((ag, sa, ultimo_ev)) => (ag, sa, ultimo_ev, pedir_nova),
            Err(e) if !pedir_nova && e.codigo == contrato::AGENTE_FALHOU_AO_INICIAR.codigo => {
                let (ag, sa, ultimo_ev) = subir_agente(&self.m, &self.d, true).await?;
                (ag, sa, ultimo_ev, true)
            }
            Err(e) => return Err(e),
        };
        match fixar_modo_modelo_e_esforco_na_partida(
            &mut ag,
            &sa,
            self.d.modo.classe,
            Some(&self.d.modo.id),
            self.d.modelo.as_deref(),
            self.d.esforco.as_deref(),
        )
        .await
        {
            Ok(_) => {
                if (renovada || self.d.sessao_acp.is_none()) && !sa.id.is_empty() {
                    self.d.sessao_acp = Some(sa.id.clone());
                }
                aguardar_mcp_antigravity_se_preciso(&self.d).await;
                Ok((ag, ultimo_ev, renovada))
            }
            Err(e) => {
                ag.encerrar_definitivo(&self.m.pastas, &self.d.sessao).await;
                Err(e)
            }
        }
    }

    /// ADR-002: trata `sessao.presenca` (lease leve de visualização sem poluir a
    /// tabela de idempotência do `redb`).
    async fn tratar_presenca(&mut self, d: &Value) -> Resultado {
        if self.d.estado == "fechada" {
            return Err(Erro::novo(
                contrato::SESSAO_FECHADA,
                "A sessão está fechada.",
            ));
        }
        let observando = d
            .get("observando")
            .and_then(Value::as_bool)
            .ok_or_else(|| campo("/observando"))?;
        let agora = Instant::now();
        if observando {
            let prazo = match d.get("prazo_s") {
                None | Some(Value::Null) => self.m.cfg.prazo_presenca,
                Some(Value::Number(n)) => {
                    let s = n.as_u64().ok_or_else(|| campo("/prazo_s"))?;
                    if s == 0 {
                        return Err(campo("/prazo_s"));
                    }
                    Duration::from_secs(s).min(padroes::TETO_PRAZO_PRESENCA)
                }
                Some(_) => return Err(campo("/prazo_s")),
            };
            self.observada_ate = Some(agora + prazo);
            let mut acordou = false;
            if d.get("acordar").and_then(Value::as_bool) == Some(true)
                && self.d.estado == "dormindo"
                && self.ag.is_none()
                && let Some(guarda_vaga) = self.m.reservar_vaga(&self.d.sessao)
            {
                acordou = self.acordar_com_vaga(guarda_vaga).await;
            }
            Ok(json!({
                "observando": true,
                "prazo_s": prazo.as_secs(),
                "estado": self.d.estado,
                "acordou": acordou,
            }))
        } else {
            self.observada_ate = None;
            let pedir_hibernar = d.get("hibernar_se_ociosa").and_then(Value::as_bool) == Some(true);
            let ja_venceu = agora >= self.atividade + self.prazo_hibernacao();
            let hibernou = if (pedir_hibernar || ja_venceu) && self.pode_hibernar_agora(agora) {
                self.hibernar().await
            } else {
                false
            };
            Ok(json!({
                "observando": false,
                "estado": self.d.estado,
                "hibernou": hibernou,
            }))
        }
    }

    /// ADR-002: hiberna a sessão com segurança (desliga anfitrião e agente, grava
    /// `hibernada_em` e emite `sessao.estado` com `motivo: "ociosidade"`).
    async fn hibernar(&mut self) -> bool {
        if !self.pode_hibernar_agora(Instant::now()) {
            return false;
        }
        self.derrubar_agente().await;
        let agora_str = hora_agora();
        self.d.hibernada_em = Some(agora_str.clone());
        self.d.estado = "dormindo".into();
        self.observada_ate = None;
        let ev = EventoNovo::novo(
            "sessao.estado",
            Some(&self.d.sessao),
            None,
            json!({"estado": "dormindo", "motivo": "ociosidade", "hibernada_em": agora_str}),
        );
        let _ = self.gravar(vec![ev]);
        true
    }

    fn em_turno_para_manutencao(&self) -> bool {
        self.tem_atividade_em_curso()
            || self.d.estado == "rodando"
            || self.d.estado == "esperando_permissao"
    }

    /// C10-08.2: resumo do estado da sessão para entrada em manutenção exclusiva.
    fn info_manutencao(&self) -> InfoManutencaoSessao {
        InfoManutencaoSessao {
            perfil: self.d.perfil.clone(),
            fechada: self.d.estado == "fechada",
            em_turno: self.em_turno_para_manutencao(),
            acordada: self.ag.is_some(),
            suporta_retomada: self.ag.as_ref().is_some_and(|ag| {
                ag.entrada
                    .retomada_nativa_habilitada(ag.anuncio.retoma_sessao, ag.anuncio.carrega_sessao)
            }),
        }
    }

    /// C10-08.2: hiberna sessão ociosa elegível pelo caminho do ADR-002 antes de
    /// entrar em manutenção exclusiva do perfil (ignora lease de presença visual).
    async fn hibernar_para_manutencao(&mut self) -> Result<bool, ErroManutencaoSessao> {
        if self.d.estado == "fechada" || self.ag.is_none() {
            return Ok(false);
        }
        if self.em_turno_para_manutencao() {
            return Err(ErroManutencaoSessao::EmTurno);
        }
        let suporta_retomada = self.ag.as_ref().is_some_and(|ag| {
            ag.entrada
                .retomada_nativa_habilitada(ag.anuncio.retoma_sessao, ag.anuncio.carrega_sessao)
        });
        if !suporta_retomada {
            return Err(ErroManutencaoSessao::SemRetomada);
        }
        self.derrubar_agente().await;
        let agora_str = hora_agora();
        self.d.hibernada_em = Some(agora_str.clone());
        self.d.estado = "dormindo".into();
        self.observada_ate = None;
        let ev = EventoNovo::novo(
            "sessao.estado",
            Some(&self.d.sessao),
            None,
            json!({"estado": "dormindo", "motivo": "manutencao", "hibernada_em": agora_str}),
        );
        let _ = self.gravar(vec![ev]);
        Ok(true)
    }

    /// CONV-88: liga/estende/desliga lease de trabalho em 2º plano (teto duro 6 h).
    ///
    /// O teto conta do início no relógio monotônico (`segundo_plano_inicio`),
    /// além do relógio de parede que fica gravado: relógio de parede que volta
    /// não estica o trabalho acima de 6 h reais. Se a gravação falhar, nada
    /// muda (memória, marca do nó e o que está gravado ficam como antes).
    fn definir_segundo_plano(&mut self, d: &Value) -> Resultado {
        if self.d.estado == "fechada" {
            return Err(Erro::novo(
                contrato::SESSAO_FECHADA,
                "A sessão está fechada.",
            ));
        }
        let ativo = d
            .get("ativo")
            .and_then(Value::as_bool)
            .ok_or_else(|| campo("/ativo"))?;
        let motivo = d.get("motivo").and_then(Value::as_str).map(str::to_owned);
        let origem = d.get("origem").and_then(Value::as_str).map(str::to_owned);
        let antes = (
            self.d.segundo_plano.clone(),
            self.segundo_plano_ate,
            self.segundo_plano_inicio,
        );

        let estado = if ativo {
            let duracao_s = match d.get("duracao_s") {
                None | Some(Value::Null) => contrato::TETO_SEGUNDO_PLANO_SEGS,
                Some(Value::Number(n)) => n.as_u64().ok_or_else(|| campo("/duracao_s"))?,
                Some(_) => return Err(campo("/duracao_s")),
            };
            if duracao_s == 0 || duracao_s > contrato::TETO_SEGUNDO_PLANO_SEGS {
                return Err(Erro::novo(
                    contrato::SEGUNDO_PLANO_TETO,
                    format!(
                        "Duração em 2º plano deve ficar entre 1 e {} segundos (6 horas).",
                        contrato::TETO_SEGUNDO_PLANO_SEGS
                    ),
                ));
            }
            let duracao = Duration::from_secs(duracao_s);
            let agora = agora_ms();
            let agora_i = Instant::now();
            let (iniciado_ms, iniciado_em, inicio_mono) = match self
                .d
                .segundo_plano
                .as_ref()
                .filter(|s| s.ativo && s.iniciado_ms > 0)
            {
                Some(anterior) => (
                    anterior.iniciado_ms,
                    anterior.iniciado_em.clone().unwrap_or_else(hora_agora),
                    self.segundo_plano_inicio.unwrap_or_else(|| {
                        inicio_pelo_relogio(anterior.iniciado_ms, agora, agora_i)
                    }),
                ),
                None => (agora, hora_agora(), agora_i),
            };
            cabe_no_teto_segundo_plano(iniciado_ms, agora, inicio_mono, agora_i, duracao)
                .map_err(|frase| Erro::novo(contrato::SEGUNDO_PLANO_TETO, frase))?;
            let pedido_expira_ms = agora.saturating_add(duracao_s.saturating_mul(1000));
            let expira_em = hora_de(time::OffsetDateTime::now_utc() + duracao);
            self.segundo_plano_ate = Some(agora_i + duracao);
            self.segundo_plano_inicio = Some(inicio_mono);
            contrato::EstadoSegundoPlano {
                ativo: true,
                iniciado_em: Some(iniciado_em),
                expira_em: Some(expira_em),
                iniciado_ms,
                expira_ms: pedido_expira_ms,
                teto_s: contrato::TETO_SEGUNDO_PLANO_SEGS,
                motivo,
                origem,
            }
        } else {
            self.segundo_plano_ate = None;
            self.segundo_plano_inicio = None;
            contrato::EstadoSegundoPlano {
                ativo: false,
                iniciado_em: self
                    .d
                    .segundo_plano
                    .as_ref()
                    .and_then(|s| s.iniciado_em.clone()),
                expira_em: None,
                iniciado_ms: 0,
                expira_ms: 0,
                teto_s: contrato::TETO_SEGUNDO_PLANO_SEGS,
                motivo: motivo.or_else(|| Some("desligado".into())),
                origem,
            }
        };
        self.d.segundo_plano = Some(estado.clone());
        self.m
            .marcar_segundo_plano(&self.d.sessao, ativo || self.segundo_plano_interno_ativo());
        self.atividade = Instant::now();
        let v = serde_json::to_value(&estado).unwrap_or_else(
            |_| json!({"ativo": ativo, "teto_s": contrato::TETO_SEGUNDO_PLANO_SEGS}),
        );
        let ev = self.ev("sessao.segundo_plano", v.clone());
        if let Err(e) = self.gravar_ou_desfazer(vec![ev], |_| Ok(())) {
            let (sp, ate, inicio) = antes;
            self.d.segundo_plano = sp;
            self.segundo_plano_ate = ate;
            self.segundo_plano_inicio = inicio;
            self.m.marcar_segundo_plano(
                &self.d.sessao,
                ate.is_some() || self.segundo_plano_interno_ativo(),
            );
            return Err(e);
        }
        Ok(v)
    }

    fn parar(&mut self, r: oneshot::Sender<Resultado>) {
        // P-2: parada de propósito. Vale mais que a queda: se o agente não obedecer
        // e o M-74 o encerrar, `agente_caiu` não a troca.
        self.d.parar_fila(parada::PESSOA);
        let n = self.d.fila.len();
        let mut evs = vec![self.ev_fila()];
        // CONV-88 + EP12-07 / C12-08.3: parada explícita do usuário prevalece sobre
        // ambos os leases de 2º plano (externo e interno).
        let tinha_ext = self.segundo_plano_externo_ativo()
            || self.d.segundo_plano.as_ref().is_some_and(|s| s.ativo);
        let tinha_int = self.segundo_plano_interno_ativo();
        if tinha_ext || tinha_int {
            self.segundo_plano_ate = None;
            self.segundo_plano_inicio = None;
            self.m.marcar_segundo_plano(&self.d.sessao, false);
            if let Some(sp) = self.d.segundo_plano.as_mut() {
                sp.ativo = false;
                sp.expira_em = None;
                sp.expira_ms = 0;
                sp.motivo = Some("parada_usuario".into());
            }
            if let Some(sp) = self.d.segundo_plano_interno.as_mut() {
                sp.ativo = false;
                sp.expira_em = None;
                sp.expira_ms = 0;
                sp.motivo = Some("parada_usuario".into());
            }
            let mut ev_sp = json!({
                "ativo": false,
                "teto_s": contrato::TETO_SEGUNDO_PLANO_SEGS,
                "motivo": "parada_usuario",
            });
            if tinha_int && !tinha_ext {
                ev_sp["origem"] = json!("motor");
            }
            evs.push(self.ev("sessao.segundo_plano", ev_sp));
        }
        if let Err(e) = self.gravar(evs) {
            let _ = r.send(Err(e));
            return;
        }
        let perg_cancel: Vec<String> = self.perguntas.keys().cloned().collect();
        self.encerrar_perguntas(perg_cancel, "turno_cancelado");

        if let Some(ref mut mq) = self.maquina {
            let agora = std::time::Instant::now();
            match mq.ao_sessao_parar(agora) {
                AcaoParada::SemTurno => {
                    if let Some(t) = self.turno.as_mut() {
                        t.parar.push(r);
                        if !t.cancelado {
                            self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
                        }
                    } else {
                        let _ = r.send(Ok(json!({"situacao": "sem_turno", "itens_na_fila": n})));
                    }
                }
                AcaoParada::CancelarImediatoSemM74 { tokens } => {
                    // C12-06.5: em JanelaSossego, envia session/cancel preventivo SEM M-74,
                    // preserva o processo filho vivo e fecha o turno imediatamente.
                    if let Some(ag) = &self.ag {
                        ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                    }
                    let lista: Vec<(String, &str)> = self
                        .perms
                        .drain()
                        .map(|(k, _)| (k, "turno_cancelado"))
                        .collect();
                    self.encerrar_pedidos(lista, None);
                    if let Some(t) = self.turno.as_mut() {
                        t.cancelado = true;
                        t.parar.push(r);
                    } else {
                        let _ = r.send(Ok(json!({"situacao": "sem_turno", "itens_na_fila": n})));
                    }
                    self.concluir_turno_real_interno("cancelado", None, tokens, false);
                }
                AcaoParada::CancelarRpcAtivo | AcaoParada::CancelarAguardandoPassos { .. } => {
                    if let Some(t) = self.turno.as_mut() {
                        t.cancelado = true;
                        t.parar.push(r);
                    } else {
                        let _ = r.send(Ok(json!({"situacao": "sem_turno", "itens_na_fila": n})));
                        return;
                    }
                    if let Some(ag) = &self.ag {
                        ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                    }
                    let mut evs_p = Vec::new();
                    for (pid, p) in self.perms.drain() {
                        if let Some(ag) = &self.ag {
                            ag.permissao_cancelada(
                                &p.id_rpc,
                                Some(json!({"pedido": pid, "motivo": "turno_cancelado", "quem": "motor"})),
                            );
                        }
                        evs_p.push((pid, "turno_cancelado"));
                    }
                    self.encerrar_pedidos(evs_p, None);
                    self.sincronizar_estado_maquina();
                    if self.em_anfitriao() && !self.d.turno_cancelado {
                        self.d.turno_cancelado = true;
                        let _ = self.gravar(Vec::new());
                    }
                }
                AcaoParada::CancelarSegundoPlanoEmOcioso => {
                    // C12-06.5 + C12-08.3: em Ocioso com comando promovido ativo,
                    // envia session/cancel e aguarda encerramento sob M-74 (sem turno.fim).
                    if let Some(ag) = &self.ag {
                        ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                    }
                    self.parar_segundo_plano.push(r);
                    self.sincronizar_estado_maquina();
                    let _ = self.gravar(Vec::new());
                }
            }
            return;
        }

        match self.turno.as_mut() {
            None => {
                let _ = r.send(Ok(json!({"situacao": "sem_turno", "itens_na_fila": n})));
            }
            Some(t) => {
                t.parar.push(r);
                if !t.cancelado {
                    self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
                }
            }
        }
    }

    /// Cancela o turno (`session/cancel`) e arma o prazo do M-74: se o
    /// agente não parar, o grupo de processos é encerrado.
    fn cancelar_turno(&mut self, codigo_se_matar: CodigoErro) {
        let Some(t) = self.turno.as_mut() else { return };
        t.cancelado = true;
        if let Some(ag) = &self.ag {
            ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
        }
        let mut evs = Vec::new();
        for (pid, p) in self.perms.drain() {
            if let Some(ag) = &self.ag {
                ag.permissao_cancelada(
                    &p.id_rpc,
                    Some(json!({"pedido": pid, "motivo": "turno_cancelado", "quem": "motor"})),
                );
            }
            evs.push((pid, "turno_cancelado"));
        }
        self.encerrar_pedidos(evs, None);
        if self.matar_em.is_none() {
            self.matar_em = Some((
                Instant::now() + self.m.cfg.prazo_parada_apos_cancelar,
                codigo_se_matar,
            ));
        }
        // Se o motor cair antes do prazo, a adoção retoma o cancelamento (M-74).
        if self.em_anfitriao() && !self.d.turno_cancelado {
            self.d.turno_cancelado = true;
            let _ = self.gravar(Vec::new());
        }
    }

    /// Grava o encerramento de pedidos de permissão (sem resposta de pessoa).
    fn encerrar_pedidos(&mut self, lista: Vec<(String, &str)>, opcao: Option<(&str, &str)>) {
        if lista.is_empty() {
            return;
        }
        let qtd_enc = lista.len();
        let turno = self.turno.as_ref().map(|t| t.id.clone());
        let mut evs = Vec::new();
        let mut regs = Vec::new();
        for (pid, motivo) in lista {
            let mut d = json!({"pedido": pid, "motivo": motivo, "quem": "motor"});
            if let Some((o, t)) = opcao {
                d["opcao"] = json!(o);
                d["tipo_opcao"] = json!(t);
            }
            evs.push(EventoNovo::novo(
                "permissao.encerrada",
                Some(&self.d.sessao),
                turno.as_deref(),
                d,
            ));
            if let Ok(Some(mut p)) = self.m.arm.pedido(&pid) {
                p["estado"] = json!(motivo);
                regs.push((pid, p));
            }
        }
        if self.perms.is_empty() && self.d.estado == "esperando_permissao" && self.turno.is_some() {
            evs.extend(self.mudar_estado("rodando"));
        }
        if let Some(ref mut mq) = self.maquina {
            for _ in 0..qtd_enc {
                mq.ao_interacao_encerrada(false, std::time::Instant::now());
            }
            self.sincronizar_estado_maquina();
        }
        let _ = self.gravar_com(evs, |t| {
            for (pid, p) in &regs {
                t.pedido(pid, p)?;
            }
            Ok(())
        });
    }

    async fn fechar(&mut self) -> Resultado {
        let d_antes = self.d.clone();
        let mut evs = Vec::new();
        let mut regs_ped: Vec<(String, Value)> = Vec::new();
        let mut regs_perg: Vec<(String, Value)> = Vec::new();
        let turno_id = self.turno.as_ref().map(|t| t.id.clone());

        for pid in self.perms.keys() {
            evs.push(EventoNovo::novo(
                "permissao.encerrada",
                Some(&self.d.sessao),
                turno_id.as_deref(),
                json!({"pedido": pid, "motivo": "turno_cancelado", "quem": "motor"}),
            ));
            if let Ok(Some(mut p)) = self.m.arm.pedido(pid) {
                p["estado"] = json!("turno_cancelado");
                regs_ped.push((pid.clone(), p));
            }
        }
        for (qid, q) in &self.perguntas {
            evs.push(EventoNovo::novo(
                "pergunta.respondida",
                Some(&self.d.sessao),
                q.turno.as_deref(),
                json!({"pergunta": qid, "motivo": "sessao_fechada", "quem": "motor"}),
            ));
            if let Ok(Some(mut reg)) = self.m.arm.pergunta(qid) {
                reg["estado"] = json!("sessao_fechada");
                regs_perg.push((qid.clone(), reg));
            }
        }
        if let Some(sp) = self.d.segundo_plano.as_mut() {
            sp.ativo = false;
            sp.expira_em = None;
            sp.expira_ms = 0;
        }
        if let Some(sp) = self.d.segundo_plano_interno.as_mut() {
            sp.ativo = false;
            sp.expira_em = None;
            sp.expira_ms = 0;
        }
        self.d.turno_real = EstadoPersistidoTurno::default();
        if let Some(ref tid) = turno_id {
            evs.push(EventoNovo::novo(
                "turno.fim",
                Some(&self.d.sessao),
                Some(tid),
                json!({"turno": tid, "motivo": "cancelado"}),
            ));
        }
        self.d.turno = None;
        self.d.turno_prompt = None;
        self.d.hibernada_em = None;
        self.d.pid = None;
        self.d.host_ns = None;
        self.d.pid_anfitriao = None;
        self.d.ultimo_ev_host = 0;
        evs.extend(self.mudar_estado("fechada"));

        // BF-13/BF-27: persiste de forma durável ANTES de derrubar o agente ou encerrar o ator.
        if let Err(e) = self.gravar_ou_desfazer(evs, |t| {
            for (pid, p) in &regs_ped {
                t.pedido(pid, p)?;
            }
            for (qid, q) in &regs_perg {
                t.pergunta(qid, q)?;
            }
            Ok(())
        }) {
            self.d = d_antes;
            return Err(e);
        }

        if let Some(t) = self.turno.as_mut() {
            t.cancelado = true;
        }
        let perms_drain: Vec<(String, IdPermissao)> =
            self.perms.drain().map(|(k, p)| (k, p.id_rpc)).collect();
        if let Some(ag) = &self.ag {
            for (pid, id_rpc) in perms_drain {
                ag.permissao_cancelada(
                    &id_rpc,
                    Some(json!({"pedido": pid, "motivo": "turno_cancelado", "quem": "motor"})),
                );
            }
        }
        self.perguntas.clear();
        self.segundo_plano_ate = None;
        self.segundo_plano_inicio = None;
        self.m.marcar_segundo_plano(&self.d.sessao, false);
        if let Some(ref mut mq) = self.maquina {
            let _ = mq.ao_agente_morrer();
        }
        for p in self.parar_segundo_plano.drain(..) {
            let _ = p.send(Ok(
                json!({"situacao": "sem_turno", "itens_na_fila": self.d.fila.len()}),
            ));
        }
        if let Some(t) = self.turno.take() {
            for p in t.parar {
                let _ = p.send(Ok(json!({"situacao": "cancelado", "turno": t.id, "itens_na_fila": self.d.fila.len()})));
            }
        }
        self.observada_ate = None;
        self.derrubar_agente().await;
        log_sessao::limpar_log_sessao(&self.m.pastas.dados, &self.d.sessao);
        // Revisão 8: os anexos que a pessoa enviou somem com a sessão.
        crate::anexos::limpar_sessao(Path::new(&self.d.pasta), &self.d.sessao);
        revogar_credenciais(&self.m, &self.d.sessao);
        crate::ponte::parar(&self.m, &self.d.sessao);
        Ok(json!({"situacao": "fechada"}))
    }

    /// Encerra o processo do agente (e o anfitrião, se ativo), toda a árvore
    /// dele, os artefatos do anfitrião e as pastas efêmeras da sessão (M-47).
    async fn derrubar_agente(&mut self) {
        if let Some(ag) = self.ag.take() {
            ag.encerrar_definitivo(&self.m.pastas, &self.d.sessao).await;
            self.m.marcar_viva(&self.d.sessao, false);
        } else {
            anfitriao::limpar_pastas_sem_anfitriao(&self.m.pastas, &self.d.sessao);
        }
        self.d.pid = None;
        self.d.host_ns = None;
        self.d.pid_anfitriao = None;
        self.d.ultimo_ev_host = 0;
        self.zerar_acks();
        self.matar_em = None;
        self.proxima_leitura_uso = None;
    }

    async fn fila_promover(&mut self, d: &Value, chave: Option<String>) -> Resultado {
        let item_id = texto(d, "item")?;
        let interromper = d
            .get("interromper")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let apenas_fila = d
            .get("apenas_fila")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let Some(pos) = self.d.fila.iter().position(|x| x.item == item_id) else {
            return Err(Erro::novo(
                contrato::FILA_ITEM_NAO_ENCONTRADO,
                "Item não está na fila.",
            ));
        };
        let conteudo = chave
            .as_deref()
            .and_then(|k| self.m.arm.comando(k).ok().flatten())
            .map(|x| x.conteudo);

        // Modo `apenas_fila` ("Passar pra 1º"): apenas reordena para a posição 1 sem
        // interromper o turno atual, sem injetar mid-turn e sem soltar fila parada.
        if apenas_fila {
            let d_antes = self.d.clone();
            let mut item = self.d.fila.remove(pos);
            item.prioridade = contrato::PrioridadeEnvio::FurarFila;
            self.d.fila.insert(0, item);
            self.d.furos_consecutivos = 0;
            let mut r = json!({
                "situacao": "na_fila",
                "item": item_id,
                "posicao": 1,
                "prioridade": "furar_fila",
            });
            if let Some(mo) = self.motivo_espera() {
                r["motivo_espera"] = json!(mo);
            }
            let reg = Self::reg_resultado(chave.as_deref(), "fila.promover", conteudo, &r);
            if let Err(e) = self.gravar_ou_desfazer(vec![self.ev_fila()], |t| match &reg {
                Some((k, rg)) => t.comando(k, rg),
                None => Ok(()),
            }) {
                self.d = d_antes;
                return Err(e);
            }
            return Ok(r);
        }

        let turno_ativo = self
            .turno
            .as_ref()
            .filter(|t| !t.cancelado)
            .map(|t| t.id.clone());
        let suporta_mid_turn = self
            .ag
            .as_ref()
            .is_some_and(|ag| ag.modo_injecao_no_turno().is_some());

        // Caso 1: turno ativo com agente que aceita injeção mid-turn (`entrar_ja`).
        if let Some(turno_id) = turno_ativo
            && let Some(ag) = self.ag.as_ref()
            && suporta_mid_turn
            && self.perms.is_empty()
            && self.d.fila[pos].modo.is_none()
            && let Some(sessao_acp) = self.d.sessao_acp.as_deref().filter(|s| !s.is_empty())
        {
            let sessao_acp = sessao_acp.to_owned();
            let item = &self.d.fila[pos];
            let blocos = Self::montar_blocos_item(item);
            let mut meta = acp::meta_do_pedido(&item.origem);
            if let Some(o) = meta.as_object_mut() {
                o.insert("prioridade".into(), json!("entrar_ja"));
            }
            let origem_item = item.origem.clone();
            // Aguarda confirmação do transporte antes de tirar da fila.
            if ag
                .enviar_injetado(&turno_id, &sessao_acp, &blocos, &meta)
                .await?
                == ResultadoInjecao::Injetado
            {
                let item_removido = self.d.fila.remove(pos);
                let r = json!({
                    "situacao": "entregue_agora",
                    "item": item_id,
                    "turno": turno_id,
                    "prioridade": "entrar_ja",
                    "injetado": true,
                });
                let ev_info = self.ev(
                    "sessao.info",
                    json!({
                        "entrar_ja": {
                            "item": item_id,
                            "turno": turno_id,
                            "origem": origem_item,
                            "texto": &item_removido.texto,
                            "anexos": &item_removido.anexos,
                        }
                    }),
                );
                let ev_fila = self.ev_fila();
                let reg = Self::reg_resultado(chave.as_deref(), "fila.promover", conteudo, &r);
                if let Err(e) = self.gravar_ou_desfazer(vec![ev_info, ev_fila], |t| match &reg {
                    Some((k, rg)) => t.comando(k, rg),
                    None => Ok(()),
                }) {
                    self.d.fila.insert(pos, item_removido);
                    return Err(e);
                }
                self.atividade = Instant::now();
                return Ok(r);
            }
        }

        // Caso 2: sessão ociosa/parada com agente vivo, sem permissão pendente nem bloqueio de disco/pareamento.
        let motivo_atual = self.motivo_espera();
        let bloqueio_duro = matches!(motivo_atual, Some("disco_cheio" | "eventos_retidos"))
            || self.m.desparelhado.load(Ordering::SeqCst);
        if !self.em_turno_real() && self.ag.is_some() && self.perms.is_empty() && !bloqueio_duro {
            let d_antes = self.d.clone();
            let aviso_retido_antes = self.aviso_retido;
            let aviso_vaga_antes = self.aviso_vaga;
            let mut item_removido = self.d.fila.remove(pos);
            item_removido.prioridade = contrato::PrioridadeEnvio::EntrarJa;
            self.d.soltar_fila();
            self.d.motivo_espera = None;
            self.aviso_retido = false;
            self.aviso_vaga = false;
            self.d.interrompida = false;
            if self.d.estado == "parada_no_limite" {
                self.d.estado = "livre".into();
            }
            match self
                .iniciar_turno(item_removido.clone(), true, chave.as_deref(), conteudo)
                .await
            {
                Ok(turno) => {
                    return Ok(json!({
                        "situacao": "entregue_agora",
                        "item": item_id,
                        "turno": turno,
                        "prioridade": "entrar_ja",
                    }));
                }
                Err(e) => {
                    if self.ag.is_some() {
                        self.d = d_antes;
                        self.aviso_retido = aviso_retido_antes;
                        self.aviso_vaga = aviso_vaga_antes;
                    } else {
                        self.d
                            .fila
                            .insert(pos.min(self.d.fila.len()), item_removido);
                        let _ = self.gravar(vec![self.ev_fila()]);
                    }
                    return Err(e);
                }
            }
        }

        // Caso 2.5: "Enviar agora" com `interromper: true` durante turno ativo em agente sem
        // injeção mid-turn — coloca o item em 1º, mantém o resto da fila solta e interrompe
        // o turno atual para disparar este item imediatamente.
        if interromper && self.em_turno_real() && !bloqueio_duro {
            let d_antes = self.d.clone();
            let aviso_retido_antes = self.aviso_retido;
            let aviso_vaga_antes = self.aviso_vaga;
            let mut item = self.d.fila.remove(pos);
            item.prioridade = contrato::PrioridadeEnvio::EntrarJa;
            self.d.fila.insert(0, item);
            self.d.furos_consecutivos = 0;
            self.d.soltar_fila();
            self.d.motivo_espera = None;
            self.aviso_retido = false;
            self.aviso_vaga = false;
            self.d.interrompida = false;

            let perg_cancel: Vec<String> = self.perguntas.keys().cloned().collect();
            self.encerrar_perguntas(perg_cancel, "turno_cancelado");

            let mut fechou_imediato = false;
            if let Some(ref mut mq) = self.maquina {
                let agora = std::time::Instant::now();
                match mq.ao_sessao_parar(agora) {
                    AcaoParada::CancelarImediatoSemM74 { tokens } => {
                        if let Some(ag) = &self.ag {
                            ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                        }
                        let lista: Vec<(String, &str)> = self
                            .perms
                            .drain()
                            .map(|(k, _)| (k, "turno_cancelado"))
                            .collect();
                        self.encerrar_pedidos(lista, None);
                        if let Some(t) = self.turno.as_mut() {
                            t.cancelado = true;
                        }
                        self.concluir_turno_real_interno("cancelado", None, tokens, false);
                        fechou_imediato = true;
                    }
                    AcaoParada::CancelarRpcAtivo | AcaoParada::CancelarAguardandoPassos { .. } => {
                        if let Some(t) = self.turno.as_mut() {
                            t.cancelado = true;
                        }
                        if let Some(ag) = &self.ag {
                            ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                        }
                        let mut evs_p = Vec::new();
                        for (pid, p) in self.perms.drain() {
                            if let Some(ag) = &self.ag {
                                ag.permissao_cancelada(
                                    &p.id_rpc,
                                    Some(json!({"pedido": pid, "motivo": "turno_cancelado", "quem": "motor"})),
                                );
                            }
                            evs_p.push((pid, "turno_cancelado"));
                        }
                        self.encerrar_pedidos(evs_p, None);
                        self.sincronizar_estado_maquina();
                        if self.em_anfitriao() && !self.d.turno_cancelado {
                            self.d.turno_cancelado = true;
                        }
                    }
                    AcaoParada::SemTurno | AcaoParada::CancelarSegundoPlanoEmOcioso => {
                        if self.turno.as_ref().is_some_and(|t| !t.cancelado) {
                            self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
                        } else if let Some(ag) = &self.ag {
                            ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                        }
                        self.sincronizar_estado_maquina();
                    }
                }
            } else if self.turno.as_ref().is_some_and(|t| !t.cancelado) {
                self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
            }

            if fechou_imediato && !self.em_turno_real() && self.ag.is_some() && !self.d.fila.is_empty() {
                let item_agora = self.d.fila.remove(0);
                match self
                    .iniciar_turno(item_agora.clone(), true, chave.as_deref(), conteudo)
                    .await
                {
                    Ok(turno) => {
                        return Ok(json!({
                            "situacao": "entregue_agora",
                            "item": item_id,
                            "turno": turno,
                            "prioridade": "entrar_ja",
                            "interrompeu": true,
                        }));
                    }
                    Err(e) => {
                        self.d.fila.insert(0, item_agora);
                        let _ = self.gravar(vec![self.ev_fila()]);
                        return Err(e);
                    }
                }
            }

            let r = json!({
                "situacao": "na_fila",
                "item": item_id,
                "posicao": 1,
                "prioridade": "entrar_ja",
                "interrompeu": true,
            });
            let reg = Self::reg_resultado(chave.as_deref(), "fila.promover", conteudo, &r);
            if let Err(e) = self.gravar_ou_desfazer(vec![self.ev_fila()], |t| match &reg {
                Some((k, rg)) => t.comando(k, rg),
                None => Ok(()),
            }) {
                self.d = d_antes;
                self.aviso_retido = aviso_retido_antes;
                self.aviso_vaga = aviso_vaga_antes;
                return Err(e);
            }
            return Ok(r);
        }

        // Caso 3: fallback `furar_fila` — move para o índice 0 e, se ocioso, destrava fila parada.
        let d_antes = self.d.clone();
        let aviso_retido_antes = self.aviso_retido;
        let aviso_vaga_antes = self.aviso_vaga;
        let mut item = self.d.fila.remove(pos);
        item.prioridade = contrato::PrioridadeEnvio::FurarFila;
        self.d.fila.insert(0, item);
        let mut evs = Vec::new();
        let estava_parada = !self.em_turno_real() && self.d.fila_parada;
        if estava_parada {
            self.d.soltar_fila();
            self.d.motivo_espera = None;
            self.aviso_retido = false;
            self.aviso_vaga = false;
            if self.d.estado == "parada_no_limite" {
                let destino = if self.ag.is_some() {
                    "livre"
                } else {
                    "dormindo"
                };
                self.d.estado = destino.into();
                evs.push(EventoNovo::novo(
                    "sessao.estado",
                    Some(&self.d.sessao),
                    None,
                    json!({"estado": destino, "motivo": "retomada_apos_limite"}),
                ));
            }
        }
        let mut r = json!({
            "situacao": "na_fila",
            "item": item_id,
            "posicao": 1,
            "prioridade": "furar_fila",
            "fallback_de": "entrar_ja",
        });
        if let Some(mo) = self.motivo_espera() {
            r["motivo_espera"] = json!(mo);
        }
        evs.push(self.ev_fila());
        let reg = Self::reg_resultado(chave.as_deref(), "fila.promover", conteudo, &r);
        if let Err(e) = self.gravar_ou_desfazer(evs, |t| match &reg {
            Some((k, rg)) => t.comando(k, rg),
            None => Ok(()),
        }) {
            self.d = d_antes;
            self.aviso_retido = aviso_retido_antes;
            self.aviso_vaga = aviso_vaga_antes;
            return Err(e);
        }
        if !self.em_turno_real() && self.ag.is_none() && self.motivo_espera().is_none() {
            if let Some(guarda_vaga) = self.m.reservar_vaga(&self.d.sessao) {
                let _ = self.acordar_com_vaga(guarda_vaga).await;
            } else {
                self.d.motivo_espera = Some("teto_sessoes".into());
                self.aviso_vaga = true;
                self.m.esperar_vaga(&self.d.sessao);
                let mut evs_vaga: Vec<EventoNovo> =
                    self.mudar_estado("dormindo").into_iter().collect();
                evs_vaga.push(self.ev_fila());
                evs_vaga.push(self.m.aviso(
                    Some(&self.d.sessao),
                    "nao_pode_acordar",
                    "A sessão não pode acordar agora: teto de sessões acordadas.",
                    json!({"posicao": 1, "detalhes": {"motivo": "teto_sessoes"}}),
                ));
                let _ = self.gravar(evs_vaga);
            }
        }
        Ok(r)
    }

    fn fila_editar(&mut self, d: &Value, chave: Option<String>) -> Resultado {
        let item = texto(d, "item")?;
        let novo = texto(d, "texto")?;
        let Some(i) = self.d.fila.iter().position(|x| x.item == item) else {
            return Err(Erro::novo(
                contrato::FILA_ITEM_NAO_ENCONTRADO,
                "Item não está na fila.",
            ));
        };
        let texto_anterior = self.d.fila[i].texto.clone();
        self.d.fila[i].texto = self
            .m
            .mascara
            .texto(novo)
            .unwrap_or_else(|| novo.to_owned());
        let v = serde_json::to_value(&self.d).unwrap_or(Value::Null);
        let it = fila_para_contrato(&v)["itens"][i].clone();
        let r = json!({"item": it});
        let conteudo = chave
            .as_deref()
            .and_then(|k| self.m.arm.comando(k).ok().flatten())
            .map(|x| x.conteudo);
        let reg = Self::reg_resultado(chave.as_deref(), "fila.editar", conteudo, &r);
        let ev = self.ev_fila();
        if let Err(e) = self.gravar_ou_desfazer(vec![ev], |t| match &reg {
            Some((k, rg)) => t.comando(k, rg),
            None => Ok(()),
        }) {
            self.d.fila[i].texto = texto_anterior;
            return Err(e);
        }
        Ok(r)
    }

    fn fila_tirar(&mut self, d: &Value, chave: Option<String>) -> Resultado {
        let item = texto(d, "item")?;
        let Some(i) = self.d.fila.iter().position(|x| x.item == item) else {
            return Err(Erro::novo(
                contrato::FILA_ITEM_NAO_ENCONTRADO,
                "Item não está na fila.",
            ));
        };
        let item_removido = self.d.fila.remove(i);
        let r = json!({"tirado": item});
        let conteudo = chave
            .as_deref()
            .and_then(|k| self.m.arm.comando(k).ok().flatten())
            .map(|x| x.conteudo);
        let reg = Self::reg_resultado(chave.as_deref(), "fila.tirar", conteudo, &r);
        let ev = self.ev_fila();
        if let Err(e) = self.gravar_ou_desfazer(vec![ev], |t| match &reg {
            Some((k, rg)) => t.comando(k, rg),
            None => Ok(()),
        }) {
            self.d.fila.insert(i, item_removido);
            return Err(e);
        }
        Ok(r)
    }

    async fn responder(&mut self, pedido: &str, opcao: &str, quem: Value) -> Resultado {
        let Some(p) = self.perms.remove(pedido) else {
            let motivo = match self
                .m
                .arm
                .pedido(pedido)
                .ok()
                .flatten()
                .and_then(|p| p["estado"].as_str().map(str::to_owned))
                .as_deref()
            {
                Some("vencida") => "vencida",
                Some("turno_cancelado") => "turno_cancelado",
                Some("teto_de_pedidos") => "teto_de_pedidos",
                Some("respondida") => "ja_respondida",
                _ => "sessao_reiniciou",
            };
            return Ok(json!({"situacao": "sem_efeito", "motivo": motivo}));
        };
        let Some(ag) = self.ag.as_ref() else {
            return Ok(json!({"situacao": "sem_efeito", "motivo": "sessao_reiniciou"}));
        };
        let tipo = p.opcoes.iter().find(|o| o.id == opcao).and_then(|o| o.tipo);
        // P-22: "permitir sempre" que persiste fora da sessão é sempre retido;
        // num pedido de escrita (sem persistência entre sessões), vale como
        // troca de modo autorizada por pessoa, conferida com a política de agora.
        let mut destino_sempre = None;
        if tipo == Some(TipoOpcao::PermitirSempre) {
            if self.m.politica().regras.permitir_sempre_proibido
                || ag.entrada.sessao.permitir_sempre_persiste
            {
                self.perms.insert(pedido.to_owned(), p);
                return Ok(json!({"situacao": "sem_efeito", "motivo": "permitir_sempre_proibido"}));
            }
            if p.tipo == "editar" {
                match sempre_em_escrita(&self.m.politica(), &ag.entrada) {
                    Ok(d) => destino_sempre = Some(d),
                    Err(motivo) => {
                        self.perms.insert(pedido.to_owned(), p);
                        return Ok(json!({"situacao": "sem_efeito", "motivo": motivo}));
                    }
                }
            }
        }
        let tipo_nome = tipo.map(TipoOpcao::no_contrato);
        // BF-13/BF-27: aguarda o retorno do anfitrião/transporte ANTES de gravar `respondida`.
        match ag
            .responder_permissao(
                &p.id_rpc,
                opcao,
                Some(json!({"pedido": pedido, "motivo": "respondida", "opcao": opcao, "tipo_opcao": tipo_nome, "quem": quem})),
            )
            .await
        {
            Ok(None) => {}
            Ok(Some(motivo)) => {
                return Ok(json!({"situacao": "sem_efeito", "motivo": motivo}));
            }
            Err(e) => {
                self.perms.insert(pedido.to_owned(), p);
                return Err(e);
            }
        }
        match tipo {
            Some(TipoOpcao::NegarUmaVez) | Some(TipoOpcao::NegarSempre) => {
                self.negadas.insert(p.chamada.clone());
            }
            Some(TipoOpcao::PermitirUmaVez) | Some(TipoOpcao::PermitirSempre)
                if p.tipo == "trocar_modo" =>
            {
                self.troca_autorizada = true;
            }
            _ => {}
        }
        if let Some(d) = destino_sempre {
            self.troca_por_sempre = Some((pedido.to_owned(), d));
        }
        let mut evs = vec![self.ev(
            "permissao.encerrada",
            json!({"pedido": pedido, "motivo": "respondida", "opcao": opcao, "tipo_opcao": tipo_nome, "quem": quem}),
        )];
        if self.perms.is_empty() {
            evs.extend(self.mudar_estado("rodando"));
        }
        let negada = matches!(
            tipo,
            Some(TipoOpcao::NegarUmaVez) | Some(TipoOpcao::NegarSempre)
        );
        let reg = self.m.arm.pedido(pedido).ok().flatten().map(|mut v| {
            v["estado"] = json!("respondida");
            if negada {
                v["negada"] = json!(true);
            }
            v
        });
        self.atividade = Instant::now();
        if let Some(ref mut mq) = self.maquina {
            mq.ao_interacao_encerrada(false, std::time::Instant::now());
            self.sincronizar_estado_maquina();
        }
        self.gravar_com(evs, |t| match &reg {
            Some(v) => t.pedido(pedido, v),
            None => Ok(()),
        })?;
        Ok(json!({"situacao": "aceita"}))
    }

    /// CONV-50: encerra perguntas estruturadas sem resposta de pessoa (timeout,
    /// cancelamento ou fechamento da sessão).
    fn encerrar_perguntas(&mut self, ids: Vec<String>, motivo: &str) {
        if ids.is_empty() {
            return;
        }
        let mut evs = Vec::new();
        let mut regs = Vec::new();
        for id in ids {
            let Some(q) = self.perguntas.remove(&id) else {
                continue;
            };
            evs.push(EventoNovo::novo(
                "pergunta.respondida",
                Some(&self.d.sessao),
                q.turno.as_deref(),
                json!({"pergunta": id, "motivo": motivo, "quem": "motor"}),
            ));
            if let Ok(Some(mut reg)) = self.m.arm.pergunta(&id) {
                reg["estado"] = json!(motivo);
                regs.push((id, reg));
            }
            if let Some(ref mut mq) = self.maquina {
                mq.ao_interacao_encerrada(true, std::time::Instant::now());
            }
        }
        if !evs.is_empty() {
            let _ = self.gravar_com(evs, |t| {
                for (id, reg) in &regs {
                    t.pergunta(id, reg)?;
                }
                Ok(())
            });
        }
    }

    /// CONV-50: registra uma pergunta estruturada de formulário vinda do agente
    /// com ID único anti-replay, validação estrita e timeout.
    fn registrar_pergunta_formulario(&mut self, bruto: &Value) {
        let mut def_val = bruto.clone();
        if let Some(obj) = def_val.as_object_mut() {
            if !obj.contains_key("pergunta") {
                obj.insert("pergunta".into(), json!(uuid::Uuid::new_v4().to_string()));
            }
            if let Some(tp) = obj.get("tipo_pergunta").cloned() {
                obj.insert("tipo".into(), tp);
            }
        }
        let def = match serde_json::from_value::<contrato::PerguntaFormulario>(def_val) {
            Ok(def) => def,
            Err(e) => {
                self.descartar_pergunta(&format!("definição fora do formato: {e}"));
                return;
            }
        };
        if let Err(motivo) = def.validar_definicao() {
            self.descartar_pergunta(&motivo);
            if self.maquina.is_some() {
                let ev = self.m.aviso(
                    Some(&self.d.sessao),
                    "teto_atingido",
                    &format!("Pergunta estruturada descartada: {motivo}."),
                    json!({"detalhes": {"pergunta": def.pergunta, "motivo": motivo}}),
                );
                let _ = self.gravar(vec![ev]);
            }
            return;
        }
        // ID único anti-replay: nunca sobrescreve pergunta já registrada/respondida.
        if self.perguntas.contains_key(&def.pergunta)
            || self.m.arm.pergunta(&def.pergunta).ok().flatten().is_some()
        {
            self.descartar_pergunta("identificador já usado nesta sessão (anti-replay)");
            return;
        }
        // Teto de perguntas pendentes ao mesmo tempo por sessão: a que passa
        // dele não entra, e o servidor fica sabendo por um `aviso`.
        if self.perguntas.len() >= padroes::TETO_PERGUNTAS_PENDENTES {
            self.descartar_pergunta("teto de perguntas pendentes da sessão");
            let ev = self.m.aviso(
                Some(&self.d.sessao),
                "teto_atingido",
                "Pergunta estruturada recusada: a sessão já tem o máximo de perguntas pendentes.",
                json!({"detalhes": {"pergunta": def.pergunta, "teto": padroes::TETO_PERGUNTAS_PENDENTES}}),
            );
            let _ = self.gravar(vec![ev]);
            return;
        }
        let prazo_ms = bruto
            .get("prazo_ms")
            .and_then(Value::as_u64)
            .filter(|ms| *ms >= 50 && *ms <= padroes::PRAZO_PERGUNTA.as_millis() as u64)
            .unwrap_or(padroes::PRAZO_PERGUNTA.as_millis() as u64);
        let prazo = Duration::from_millis(prazo_ms);
        let vence_em = hora_de(time::OffsetDateTime::now_utc() + prazo);
        let turno = self.turno.as_ref().map(|t| t.id.clone());
        let id = def.pergunta.clone();
        let reg = json!({
            "pergunta": id,
            "sessao": self.d.sessao,
            "turno": turno,
            "estado": "pendente",
            "vence_ms": agora_ms().saturating_add(prazo_ms),
            "definicao": def,
        });
        let mut ev_dados = serde_json::to_value(&def).unwrap_or_else(|_| json!({"pergunta": id}));
        if let Some(obj) = ev_dados.as_object_mut() {
            obj.insert("vence_em".into(), json!(vence_em));
        }
        self.perguntas.insert(
            id.clone(),
            PerguntaViva {
                definicao: def,
                turno: turno.clone(),
                vence: Instant::now() + prazo,
            },
        );
        if let Some(ref mut mq) = self.maquina {
            let _ = mq.ao_interacao_aberta(true, std::time::Instant::now());
            self.sincronizar_estado_maquina();
        }
        let ev = EventoNovo::novo(
            "pergunta.pedida",
            Some(&self.d.sessao),
            turno.as_deref(),
            ev_dados,
        );
        let _ = self.gravar_com(vec![ev], |t| t.pergunta(&id, &reg));
    }

    /// CONV-50: pergunta do agente que não entra (formato, validação,
    /// anti-replay ou teto). O motivo vai para o registro do motor, mascarado.
    fn descartar_pergunta(&self, motivo: &str) {
        let m = self
            .m
            .mascara
            .texto(motivo)
            .unwrap_or_else(|| motivo.to_owned());
        eprintln!(
            "motor: [sessão {}] pergunta estruturada descartada: {m}",
            self.d.sessao
        );
    }

    /// CONV-50: trata `pergunta.responder` com validação estrita de opções/texto e anti-replay.
    ///
    /// `opcoes` só aceita lista de textos e `texto` só aceita texto (ou nada):
    /// tipo errado é recusado, não ignorado. O texto livre é validado como
    /// veio e gravado mascarado. Se a gravação falhar, a pergunta continua
    /// pendente e pode ser respondida de novo.
    fn responder_pergunta(&mut self, d: &Value) -> Resultado {
        if self.d.estado == "fechada" {
            return Err(Erro::novo(
                contrato::SESSAO_FECHADA,
                "A sessão está fechada.",
            ));
        }
        let id = texto(d, "pergunta")?;
        let quem = d
            .get("quem")
            .filter(|q| q["pessoa"].is_string())
            .ok_or_else(|| campo("/quem"))?
            .clone();
        let opcoes: Vec<String> = match d.get("opcoes") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => {
                if a.len() > contrato::TETO_OPCOES_PERGUNTA {
                    return Err(Erro::novo(
                        contrato::PERGUNTA_INVALIDA,
                        format!(
                            "Resposta inválida: mais de {} opções.",
                            contrato::TETO_OPCOES_PERGUNTA
                        ),
                    ));
                }
                let mut v = Vec::with_capacity(a.len());
                for x in a {
                    let Some(t) = x.as_str() else {
                        return Err(campo("/opcoes"));
                    };
                    v.push(t.to_owned());
                }
                v
            }
            Some(_) => return Err(campo("/opcoes")),
        };
        let texto_resp = match d.get("texto") {
            None | Some(Value::Null) => None,
            Some(Value::String(t)) => Some(t.clone()),
            Some(_) => return Err(campo("/texto")),
        };
        let Some(mut reg) = self.m.arm.pergunta(id).map_err(|e| e.para_contrato())? else {
            return Err(Erro::novo(
                contrato::PERGUNTA_NAO_ENCONTRADA,
                "Pergunta estruturada não encontrada.",
            ));
        };
        if reg["sessao"] != self.d.sessao.as_str() {
            return Err(Erro::novo(
                contrato::PERGUNTA_NAO_ENCONTRADA,
                "Pergunta pertence a outra sessão.",
            ));
        }
        if reg["estado"] != "pendente" {
            return Err(Erro::novo(
                contrato::PERGUNTA_INVALIDA,
                format!(
                    "Pergunta já encerrada ({}).",
                    reg["estado"].as_str().unwrap_or("encerrada")
                ),
            ));
        }
        if reg["vence_ms"].as_u64().is_some_and(|v| v <= agora_ms()) {
            self.encerrar_perguntas(vec![id.to_owned()], "vencida");
            return Err(Erro::novo(
                contrato::PERGUNTA_INVALIDA,
                "Pergunta estruturada vencida.",
            ));
        }
        let Some(q) = self.perguntas.get(id) else {
            return Err(Erro::novo(
                contrato::PERGUNTA_INVALIDA,
                "Pergunta não está mais ativa.",
            ));
        };
        let resp = contrato::RespostaPergunta {
            opcoes,
            texto: texto_resp,
        };
        if let Err(motivo) = resp.validar(&q.definicao) {
            return Err(Erro::novo(
                contrato::PERGUNTA_INVALIDA,
                format!("Resposta inválida: {motivo}."),
            ));
        }
        // O que fica gravado e sai no evento passa pela máscara (M-73, M-43).
        let gravada = contrato::RespostaPergunta {
            opcoes: resp.opcoes,
            texto: resp.texto.map(|t| self.m.mascara.texto(&t).unwrap_or(t)),
        };
        let Some(viva) = self.perguntas.remove(id) else {
            return Err(Erro::novo(
                contrato::PERGUNTA_INVALIDA,
                "Pergunta não está mais ativa.",
            ));
        };
        if let Some(ref mut mq) = self.maquina {
            mq.ao_interacao_encerrada(true, std::time::Instant::now());
            self.sincronizar_estado_maquina();
        }
        let turno = viva.turno.clone();
        reg["estado"] = json!("respondida");
        reg["resposta"] = serde_json::to_value(&gravada).unwrap_or(Value::Null);
        reg["quem"] = quem.clone();

        let mut ev_dados = json!({
            "pergunta": id,
            "motivo": "respondida",
            "quem": quem,
        });
        if !gravada.opcoes.is_empty() {
            ev_dados["opcoes"] = json!(gravada.opcoes);
        }
        if let Some(txt) = &gravada.texto {
            ev_dados["texto"] = json!(txt);
        }
        let ev = EventoNovo::novo(
            "pergunta.respondida",
            Some(&self.d.sessao),
            turno.as_deref(),
            ev_dados,
        );
        self.atividade = Instant::now();
        if let Err(e) = self.gravar_ou_desfazer(vec![ev], |t| t.pergunta(id, &reg)) {
            // Nada foi gravado: a pergunta segue pendente, com o mesmo prazo.
            self.perguntas.insert(id.to_owned(), viva);
            return Err(e);
        }
        Ok(json!({"situacao": "aceita", "pergunta": id}))
    }

    // ---- entradas do agente ----

    async fn tratar_entrada(&mut self, e: EntradaAcp) {
        self.atividade = Instant::now();
        match e {
            EntradaAcp::Fechou => self.agente_caiu(None).await,
            EntradaAcp::Permissao { id, pedido } => {
                self.nova_permissao(IdPermissao::Direto(id), pedido).await
            }
            EntradaAcp::Atualizacao { atualizacao, .. } => self.atualizacao(atualizacao).await,
            EntradaAcp::LinhaInvalida(m) => eprintln!(
                "motor: [sessão {}] linha inválida do agente: {m}",
                self.d.sessao
            ),
            EntradaAcp::PedidoNaoAtendido { metodo } => eprintln!(
                "motor: [sessão {}] pedido não atendido: {metodo}",
                self.d.sessao
            ),
        }
    }

    async fn tratar_entrada_interna(&mut self, e: EntradaInterna) {
        self.atividade = Instant::now();
        match e {
            EntradaInterna::Fechou => self.agente_caiu(None).await,
            EntradaInterna::Permissao { id, pedido } => {
                self.nova_permissao(
                    IdPermissao::DiretoInterno(id),
                    permissao_interna_para_acp(pedido),
                )
                .await
            }
            EntradaInterna::Atualizacao { atualizacao, .. } => {
                self.atualizacao(atualizacao_interna_para_acp(atualizacao))
                    .await
            }
            EntradaInterna::LinhaInvalida(m) => eprintln!(
                "motor: [sessão {}] linha inválida do agente (interno): {m}",
                self.d.sessao
            ),
            EntradaInterna::PedidoNaoAtendido { metodo } => eprintln!(
                "motor: [sessão {}] pedido não atendido (interno): {metodo}",
                self.d.sessao
            ),
        }
    }

    /// C12-09.1 / EP12-01: abre atomicamente um turno espontâneo antes de gravar o
    /// evento causador (`origem = "aplicativo"`, `espontaneo = true`, `motivo_inicio = "atividade_espontanea"`).
    fn abrir_turno_espontaneo(&mut self) {
        let tid = uuid::Uuid::new_v4().to_string();
        self.d.turno = Some(tid.clone());
        self.d.turno_prompt = None;
        self.d.turno_cancelado = false;
        self.d.motivo_espera = None;
        self.d.interrompida = false;
        self.d.estado = "rodando".into();
        if let Some(log) = self.ag.as_mut().and_then(|a| a.log_sessao.as_mut()) {
            let _ = log.marcar_inicio_turno();
        }
        self.ultimo_check_log = None;
        self.modelo_efetivo_turno = self.d.modelo.clone().or_else(|| {
            self.ag
                .as_ref()
                .and_then(|a| acp::opcao_da_categoria(&a.opcoes, "model"))
                .and_then(|o| o.atual)
        });
        self.texto_turno_buf.clear();
        self.texto_pos_ferramenta_buf.clear();
        self.ferramentas_concluidas_turno = 0;
        self.bloqueio_classificado_turno = false;
        self.sincronizar_estado_maquina();
        self.turno = Some(TurnoVivo {
            id: tid.clone(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        let evs = vec![
            EventoNovo::novo(
                "sessao.estado",
                Some(&self.d.sessao),
                None,
                json!({"estado": "rodando", "motivo": "atividade_espontanea"}),
            ),
            EventoNovo::novo(
                "turno.inicio",
                Some(&self.d.sessao),
                Some(&tid),
                json!({
                    "turno": tid,
                    "origem": "aplicativo",
                    "pedido": {"texto": "", "anexos": [], "origem": "aplicativo"},
                    "espontaneo": true,
                    "motivo_inicio": "atividade_espontanea",
                }),
            ),
        ];
        let _ = self.gravar(evs);
        self.sinalizar_trabalho_ativo();
    }

    /// Trata os efeitos da máquina de fim de turno real (`C12-06`..`C12-09`).
    /// Retorna `true` se o evento causador deve ser descartado (replay ou teto anti-laço).
    async fn tratar_efeito_maquina(&mut self, ef: EfeitoEvento) -> bool {
        match ef {
            EfeitoEvento::Nenhum | EfeitoEvento::AtualizacaoSegundoPlanoTerminal { .. } => {
                self.sincronizar_estado_maquina();
                false
            }
            EfeitoEvento::IgnorarReplay => true,
            EfeitoEvento::AbrirTurnoEspontaneo => {
                self.abrir_turno_espontaneo();
                false
            }
            EfeitoEvento::TetoEspontaneosAtingido { teto } => {
                // C12-09.4 / TC12-09: pausa a fila, envia aviso `teto_atingido` e cancela.
                // P-2: freio contra laço, não queda: mensagem nova não a solta.
                self.d.parar_fila(parada::LACO);
                if let Some(ag) = &self.ag {
                    ag.cancelar(self.d.sessao_acp.as_deref().unwrap_or_default());
                }
                let evs = vec![
                    self.m.aviso(
                        Some(&self.d.sessao),
                        "teto_atingido",
                        "Teto de turnos espontâneos consecutivos atingido; fila pausada e trabalho cancelado.",
                        json!({"detalhes": {"motivo": "turnos_espontaneos", "teto": teto}}),
                    ),
                    self.ev_fila(),
                ];
                self.sincronizar_estado_maquina();
                let _ = self.gravar(evs);
                if self.matar_em.is_none() {
                    self.matar_em = Some((
                        Instant::now() + self.m.cfg.prazo_parada_apos_cancelar,
                        contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA,
                    ));
                }
                true
            }
            EfeitoEvento::FecharPorBloqueio {
                motivo_fim,
                motivo_parada,
                tokens,
            } => {
                self.concluir_turno_real_interno(motivo_fim, Some(&motivo_parada), tokens, false);
                false
            }
            EfeitoEvento::ParadaConcluida {
                emitir_turno_fim,
                tokens,
            } => {
                if emitir_turno_fim {
                    self.concluir_turno_real_interno("cancelado", None, tokens, false);
                } else {
                    self.sincronizar_estado_maquina();
                    self.sinalizar_trabalho_ativo();
                    let _ = self.gravar(Vec::new());
                    let n = self.d.fila.len();
                    for p in self.parar_segundo_plano.drain(..) {
                        let _ = p.send(Ok(json!({"situacao": "sem_turno", "itens_na_fila": n})));
                    }
                }
                false
            }
        }
    }

    /// C12-13..C12-17: classifica bloqueio de cota, modelo único, crédito à parte,
    /// verificação pendente ou falta de login e emite o evento canônico correspondente
    /// (`limite` com `fonte = "erro_turno"` ou `conta.estado`), respeitando a separação
    /// estrita com o `servico` e a validação `C10-14` da URL volátil de verificação.
    /// Retorna `Some((motivo_parada_limite, motivo_fim))` se o turno deve entrar em `parada_no_limite`.
    fn classificar_e_emitir_bloqueio_no_turno(
        &mut self,
        tid: &str,
        erro_rpc: Option<&ErroTurnoRpc>,
    ) -> Option<(&'static str, &'static str)> {
        if self.maquina.is_none() || self.bloqueio_classificado_turno {
            return None;
        }
        let entrada = self.ag.as_ref()?.entrada.clone();
        let em_replay = self.maquina.as_ref().is_some_and(|mq| mq.em_replay());
        let fatia_log = self
            .ag
            .as_ref()
            .and_then(|a| a.log_sessao.as_ref())
            .and_then(|l| l.ler_fatia_turno().ok())
            .unwrap_or_default();
        let texto_para_classificar = if self.ferramentas_concluidas_turno > 0 {
            self.texto_pos_ferramenta_buf.as_str()
        } else {
            self.texto_turno_buf.as_str()
        };
        let mut classif = classificador::classificar(&EntradaClassificacao {
            em_replay,
            erro_rpc_codigo: erro_rpc.map(|e| e.codigo),
            erro_rpc_mensagem: erro_rpc.map(|e| e.mensagem.as_str()),
            erro_rpc_dados: erro_rpc.and_then(|e| e.dados.as_ref()),
            texto_turno: texto_para_classificar,
            fatia_log_turno: &fatia_log,
            ferramentas_concluidas_turno: self.ferramentas_concluidas_turno,
        });
        if matches!(classif, ClassificacaoTurno::Nenhuma) && !em_replay {
            let rpc_fallback = if let Some(err) = erro_rpc {
                classificar_erro_rpc_acp(err)
            } else if mensagem_aviso_erro_turno_isolada(texto_para_classificar) {
                let sint = ErroTurnoRpc {
                    codigo: -32603,
                    mensagem: texto_para_classificar.trim().to_owned(),
                    dados: None,
                };
                classificar_erro_rpc_acp(&sint)
            } else {
                None
            };
            if let Some(c_acp) = rpc_fallback {
                let texto_erro_volta = erro_rpc
                    .map(|e| e.mensagem.as_str())
                    .unwrap_or(texto_para_classificar.trim());
                let volta_em =
                    parsear_volta_reset_texto(texto_erro_volta, time::OffsetDateTime::now_utc());
                classif = match c_acp {
                    ClassificacaoErroRpcAcp::FaltaLogin => ClassificacaoTurno::FaltaLogin,
                    ClassificacaoErroRpcAcp::LimitePlano {
                        tipo: "limitado_modelo",
                        ..
                    } => ClassificacaoTurno::LimiteModelo {
                        modelo: None,
                        volta_em,
                        grupo_nativo: None,
                    },
                    ClassificacaoErroRpcAcp::LimitePlano { tipo, .. } => {
                        ClassificacaoTurno::LimiteGrupo {
                            tipo,
                            janela: None,
                            volta_em,
                            modelo_do_erro: None,
                            grupo_nativo: None,
                        }
                    }
                };
            }
        }
        let perfil = self.d.perfil.clone();
        match classif {
            ClassificacaoTurno::Nenhuma => None,
            ClassificacaoTurno::LimiteGrupo {
                tipo,
                janela,
                volta_em,
                modelo_do_erro,
                grupo_nativo,
            } => {
                let modelo_ef = modelo_do_erro
                    .or_else(|| self.modelo_efetivo_turno.clone())
                    .or_else(|| self.d.modelo.clone());
                let res_g = entrada.grupos_cota.resolver(
                    modelo_ef.as_deref().unwrap_or_default(),
                    grupo_nativo.as_deref(),
                );
                let mut evs = Vec::new();
                if res_g.desconhecido
                    && let Some(ref m_id) = modelo_ef
                {
                    evs.push(self.m.aviso(
                        Some(&self.d.sessao),
                        "agente",
                        &format!(
                            "Modelo '{m_id}' sem grupo_cota conhecido na tabela; isolado em '{}'.",
                            res_g.grupo
                        ),
                        json!({"detalhes": {"motivo": "modelo_sem_grupo_cota", "modelo": m_id}}),
                    ));
                }
                let mut d_lim = json!({
                    "perfil": perfil,
                    "tipo": tipo,
                    "grupo_cota": res_g.grupo,
                    "uso_pct": 100.0,
                    "fonte": "erro_turno",
                });
                if let Some(j) = janela {
                    d_lim["janela"] = json!(j);
                }
                if let Some(ve) = volta_em {
                    d_lim["volta_em"] = json!(ve);
                }
                if let Some(m_id) = modelo_ef {
                    d_lim["modelo"] = json!(m_id);
                }
                evs.push(EventoNovo::novo(
                    "limite",
                    Some(&self.d.sessao),
                    Some(tid),
                    d_lim,
                ));
                let _ = self.gravar(evs);
                self.bloqueio_classificado_turno = true;
                Some(("limite_grupo", "recusa"))
            }
            ClassificacaoTurno::LimiteModelo {
                modelo,
                volta_em,
                grupo_nativo,
            } => {
                let modelo_ef = modelo
                    .or_else(|| self.modelo_efetivo_turno.clone())
                    .or_else(|| self.d.modelo.clone())
                    .unwrap_or_else(|| "desconhecido".into());
                let res_g = entrada
                    .grupos_cota
                    .resolver(&modelo_ef, grupo_nativo.as_deref());
                let mut d_lim = json!({
                    "perfil": perfil,
                    "tipo": "limitado_modelo",
                    "grupo_cota": res_g.grupo,
                    "modelo": modelo_ef,
                    "fonte": "erro_turno",
                });
                if let Some(ve) = volta_em {
                    d_lim["volta_em"] = json!(ve);
                }
                let ev = EventoNovo::novo("limite", Some(&self.d.sessao), Some(tid), d_lim);
                let _ = self.gravar(vec![ev]);
                self.bloqueio_classificado_turno = true;
                Some(("limitado_modelo", "recusa"))
            }
            ClassificacaoTurno::CreditoAparte {
                modelo,
                grupo_nativo,
            } => {
                let modelo_ef = modelo
                    .or_else(|| self.modelo_efetivo_turno.clone())
                    .or_else(|| self.d.modelo.clone())
                    .unwrap_or_else(|| "desconhecido".into());
                let res_g = entrada
                    .grupos_cota
                    .resolver(&modelo_ef, grupo_nativo.as_deref());
                let d_lim = json!({
                    "perfil": perfil,
                    "tipo": "credito_aparte",
                    "grupo_cota": res_g.grupo,
                    "modelo": modelo_ef,
                    "fonte": "erro_turno",
                });
                let ev_lim = EventoNovo::novo("limite", Some(&self.d.sessao), Some(tid), d_lim);
                let ev_av = self.m.aviso(
                    Some(&self.d.sessao),
                    "agente",
                    "Este modelo exige créditos extras à parte; troque o modelo para continuar sem consumo de créditos pagos.",
                    json!({"detalhes": {
                        "motivo": "credito_aparte",
                        "modelo": modelo_ef,
                        "grupo_cota": res_g.grupo,
                    }}),
                );
                let _ = self.gravar(vec![ev_lim, ev_av]);
                self.bloqueio_classificado_turno = true;
                Some(("credito_aparte", "recusa"))
            }
            ClassificacaoTurno::VerificacaoPendente { url_candidata } => {
                let mut evs = Vec::new();
                let mut host_verif: Option<String> = None;
                let mut url_validada: Option<String> = None;
                if let Some(cand) = url_candidata {
                    match crate::url_login::validar_url_login(
                        &cand,
                        &entrada.credenciais.login_dominios,
                        &entrada.credenciais.login_retornos,
                    ) {
                        Ok(val) => {
                            host_verif = Some(val.host);
                            url_validada = Some(val.url);
                        }
                        Err(err_u) => {
                            let mut det = json!({
                                "motivo": "endereco_verificacao_recusado",
                                "causa": err_u.motivo,
                            });
                            if let Some(h) = err_u.host {
                                det["host"] = json!(h);
                            }
                            if let Some(hr) = err_u.host_retorno {
                                det["host_retorno"] = json!(hr);
                            }
                            evs.push(self.m.aviso(
                                Some(&self.d.sessao),
                                "agente",
                                "Endereço de verificação informado pelo agente foi recusado pela validação de segurança.",
                                json!({"detalhes": det}),
                            ));
                        }
                    }
                }
                self.m.cache_verificacao.registrar_pendente(
                    &perfil,
                    host_verif.clone(),
                    url_validada,
                    std::time::Instant::now(),
                );
                let mut d_conta = json!({
                    "perfil": perfil,
                    "autenticado": false,
                    "falta_login": false,
                    "verificacao_pendente": true,
                    "motivo": "validation_required",
                });
                if let Some(h) = host_verif {
                    d_conta["host_verificacao"] = json!(h);
                }
                evs.push(EventoNovo::novo("conta.estado", None, None, d_conta));
                let _ = self.gravar(evs);
                self.bloqueio_classificado_turno = true;
                Some(("verificacao_pendente", "recusa"))
            }
            ClassificacaoTurno::FaltaLogin => {
                let ev = EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": perfil,
                        "autenticado": false,
                        "falta_login": true,
                    }),
                );
                let _ = self.gravar(vec![ev]);
                self.bloqueio_classificado_turno = true;
                Some(("falta_login", "recusa"))
            }
            // Orquestrador (13/12/2026): conta sem licença do produto (provedor do).
            // Marca a conta inteira (`conta.estado` com `sem_licenca`: o serviço põe o perfil em
            // `erro`/`sem_licenca` e a conta fica indisponível) e manda um `limite` pro grupo do
            // modelo, que é o que troca a conversa pra outra conta (`aplicar_failover_ou_espera`).
            ClassificacaoTurno::SemLicenca => {
                let modelo_ef = self
                    .modelo_efetivo_turno
                    .clone()
                    .or_else(|| self.d.modelo.clone());
                let res_g = entrada
                    .grupos_cota
                    .resolver(modelo_ef.as_deref().unwrap_or_default(), None);
                let volta_em = (time::OffsetDateTime::now_utc()
                    + Duration::from_secs(SEM_LICENCA_VOLTA_S))
                .unix_timestamp();
                let ev_conta = EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": perfil,
                        "sem_licenca": true,
                        "motivo": "sem_licenca",
                    }),
                );
                let mut d_lim = json!({
                    "perfil": perfil,
                    "tipo": "limitado",
                    "grupo_cota": res_g.grupo,
                    "uso_pct": 100.0,
                    "volta_em": volta_em,
                    "fonte": "erro_turno",
                });
                if let Some(m_id) = modelo_ef {
                    d_lim["modelo"] = json!(m_id);
                }
                let ev_lim = EventoNovo::novo("limite", Some(&self.d.sessao), Some(tid), d_lim);
                let _ = self.gravar(vec![ev_conta, ev_lim]);
                self.bloqueio_classificado_turno = true;
                Some(("sem_licenca", "recusa"))
            }
        }
    }

    /// Conclui o turno real (usado pelo caminho `adaptador_interno`), gravando
    /// `turno.fim`, `sessao.estado` (`livre` ou `parada_no_limite`), atualizando
    /// `TrabalhoAtivo` e truncando o log privado em `Ocioso` (`C12-05.2`, `C12-06.4`).
    fn concluir_turno_real_interno(
        &mut self,
        motivo_fim: &str,
        motivo_parada_limite: Option<&str>,
        tokens: Value,
        avisar_erro_mensagem: bool,
    ) {
        let mut motivo_fim_eff = motivo_fim;
        let mut motivo_parada_eff = motivo_parada_limite.map(str::to_owned);
        if motivo_parada_eff.is_none()
            && motivo_fim_eff == "fim"
            && let Some(tid) = self.turno.as_ref().map(|t| t.id.clone())
            && let Some((mp, mf)) = self.classificar_e_emitir_bloqueio_no_turno(&tid, None)
        {
            motivo_parada_eff = Some(mp.to_owned());
            motivo_fim_eff = mf;
        }
        let Some(t) = self.turno.take() else {
            self.sincronizar_estado_maquina();
            self.sinalizar_trabalho_ativo();
            return;
        };
        let _ = avisar_erro_mensagem;
        let lista: Vec<(String, &str)> = self
            .perms
            .drain()
            .map(|(k, _)| (k, "turno_cancelado"))
            .collect();
        self.turno = Some(TurnoVivo {
            parar: Vec::new(),
            ..t
        });
        self.segurar_ev_host();
        self.encerrar_pedidos(lista, None);
        let Some(t2) = self.turno.take() else {
            return;
        };
        self.matar_em = None;
        let mut d_fim = json!({"turno": t2.id, "motivo": motivo_fim_eff});
        if !tokens.is_null() {
            d_fim["tokens"] = tokens;
        }
        let mut evs = vec![EventoNovo::novo(
            "turno.fim",
            Some(&self.d.sessao),
            Some(&t2.id),
            d_fim,
        )];
        self.d.turno = None;
        self.d.turno_prompt = None;
        self.d.turno_cancelado = false;
        self.negadas.clear();
        self.troca_autorizada = false;
        self.troca_por_sempre = None;
        if let Some(ref mot_lim) = motivo_parada_eff {
            self.d.estado = "parada_no_limite".into();
            evs.push(EventoNovo::novo(
                "sessao.estado",
                Some(&self.d.sessao),
                None,
                json!({"estado": "parada_no_limite", "motivo": mot_lim}),
            ));
        } else {
            evs.extend(self.mudar_estado("livre"));
            // C12-17.3: turno real concluído com `motivo: "fim"` sem `VALIDATION_REQUIRED`
            // desbloqueia o perfil em `verificacao_pendente` e limpa a URL volátil.
            if motivo_fim_eff == "fim" && self.m.cache_verificacao.esta_pendente(&self.d.perfil) {
                self.m.cache_verificacao.desbloquear(&self.d.perfil);
                evs.push(EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": self.d.perfil,
                        "autenticado": true,
                        "verificacao_pendente": false,
                    }),
                ));
            }
        }
        self.sincronizar_estado_maquina();
        self.soltar_ev_host();
        let _ = self.gravar(evs);
        self.sinalizar_trabalho_ativo();
        // C12-05.2: trunca `acp.log` exclusivamente em `Ocioso` quando `O_APPEND` confirmado.
        if let Some(log) = self.ag.as_mut().and_then(|a| a.log_sessao.as_mut()) {
            let _ = log.truncar_em_ocioso();
        }
        self.modelo_efetivo_turno = None;
        self.texto_turno_buf.clear();
        self.texto_pos_ferramenta_buf.clear();
        self.ferramentas_concluidas_turno = 0;
        self.bloqueio_classificado_turno = false;
        // C12-14.2: leitura pós-turno `/usage` quando habilitada na tabela (respeita taxa 1/30 s).
        if motivo_fim_eff == "fim"
            && motivo_parada_eff.is_none()
            && let Some(ag) = self.ag.as_ref()
            && ag.entrada.capacidades.uso_programatico_habilitado
            && ag.entrada.sessao.comando_uso.is_some()
        {
            self.proxima_leitura_uso = Some(Instant::now() + uso::INTERVALO_LEITURA_USO);
            disparar_leitura_uso(self.m.clone(), ag.entrada.clone(), self.d.perfil.clone());
        }
        let n = self.d.fila.len();
        for p in t.parar {
            let _ = p.send(Ok(
                json!({"situacao": "cancelado", "turno": t2.id, "itens_na_fila": n}),
            ));
        }
        self.atividade = Instant::now();
    }

    /// C12-05.2: verifica teto físico (`4 MiB` normal / `16 MiB` duro) durante turno ativo.
    fn verificar_teto_log_turno(&mut self) {
        if self
            .ag
            .as_ref()
            .and_then(|a| a.log_sessao.as_ref())
            .is_none()
        {
            return;
        }
        let agora = Instant::now();
        if self
            .ultimo_check_log
            .is_some_and(|t| agora.saturating_duration_since(t) < Duration::from_millis(250))
        {
            return;
        }
        self.ultimo_check_log = Some(agora);
        let estado = match self.ag.as_mut().and_then(|a| a.log_sessao.as_mut()) {
            Some(log) => log.verificar_teto_durante_turno(),
            None => EstadoTetoLog::Normal,
        };
        match estado {
            EstadoTetoLog::Normal => {}
            EstadoTetoLog::Ultrapassou4MiB => {
                let ev = self.m.aviso(
                    Some(&self.d.sessao),
                    "teto_atingido",
                    "O log privado desta sessão passou de 4 MiB durante o turno; será truncado ao encerrar o turno.",
                    json!({"detalhes": {"motivo": "log_sessao_teto"}}),
                );
                let _ = self.gravar(vec![ev]);
            }
            EstadoTetoLog::Ultrapassou16MiB => {
                self.encerrar_por_log_16mib = true;
            }
        }
    }

    async fn prazos_maquina(&mut self, agora_tokio: Instant) {
        let evs_tempo = match self.maquina.as_mut() {
            Some(mq) => mq.avancar_tempo(agora_tokio.into_std(), &hora_agora()),
            None => return,
        };
        if evs_tempo.is_empty() {
            return;
        }
        for ev_t in evs_tempo {
            match ev_t {
                EventoTemporizador::PromoverSegundoPlano {
                    chamada,
                    decorrido_s,
                    primeira_promocao,
                } => {
                    let mut evs = Vec::new();
                    if primeira_promocao || !self.segundo_plano_interno_ativo() {
                        let agora_m = agora_ms();
                        let ini_em = hora_agora();
                        let teto_s = contrato::TETO_SEGUNDO_PLANO_SEGS;
                        let exp_em =
                            hora_de(time::OffsetDateTime::now_utc() + Duration::from_secs(teto_s));
                        self.d.segundo_plano_interno = Some(contrato::EstadoSegundoPlano {
                            ativo: true,
                            iniciado_em: Some(ini_em.clone()),
                            expira_em: Some(exp_em.clone()),
                            iniciado_ms: agora_m,
                            expira_ms: agora_m.saturating_add(teto_s.saturating_mul(1000)),
                            teto_s,
                            motivo: Some("comando_longo_em_fundo".into()),
                            origem: Some("motor".into()),
                        });
                        self.m.marcar_segundo_plano(&self.d.sessao, true);
                        evs.push(self.ev(
                            "sessao.segundo_plano",
                            json!({
                                "ativo": true,
                                "iniciado_em": ini_em,
                                "expira_em": exp_em,
                                "teto_s": teto_s,
                                "motivo": "comando_longo_em_fundo",
                                "origem": "motor",
                            }),
                        ));
                    }
                    evs.push(self.m.aviso(
                        Some(&self.d.sessao),
                        "agente",
                        "Comando em segundo plano excedeu o prazo do turno e foi promovido para trabalho em 2º plano.",
                        json!({"detalhes": {
                            "motivo": "comando_promovido_segundo_plano",
                            "evento": "comando_promovido_segundo_plano",
                            "chamada": chamada,
                            "decorrido_s": decorrido_s,
                        }}),
                    ));
                    self.sincronizar_estado_maquina();
                    let _ = self.gravar(evs);
                    self.sinalizar_trabalho_ativo();
                }
                EventoTemporizador::FecharTurnoFim { tokens } => {
                    self.concluir_turno_real_interno("fim", None, tokens, false);
                    if self.encerrar_por_log_16mib {
                        self.encerrar_por_log_16mib = false;
                        self.agente_caiu(Some((
                            contrato::AGENTE_MORREU,
                            "Log privado da sessão excedeu o teto duro de 16 MiB; processo encerrado após o turno.",
                        )))
                        .await;
                        return;
                    }
                    if self.modo_incerto {
                        self.modo_incerto = false;
                        self.agente_caiu(Some((
                            contrato::SESSAO_MODO_NAO_REVERTIDO,
                            "O agente terminou o turno fora do modo da sessão: os processos foram encerrados.",
                        )))
                        .await;
                        return;
                    }
                }
                EventoTemporizador::FecharPorBloqueio {
                    motivo_fim,
                    motivo_parada,
                    tokens,
                } => {
                    self.concluir_turno_real_interno(
                        motivo_fim,
                        Some(&motivo_parada),
                        tokens,
                        false,
                    );
                }
                EventoTemporizador::ParadaConcluida {
                    emitir_turno_fim,
                    tokens,
                } => {
                    if emitir_turno_fim {
                        self.concluir_turno_real_interno("cancelado", None, tokens, false);
                    } else {
                        self.sincronizar_estado_maquina();
                        self.sinalizar_trabalho_ativo();
                        let _ = self.gravar(Vec::new());
                        let n = self.d.fila.len();
                        for p in self.parar_segundo_plano.drain(..) {
                            let _ =
                                p.send(Ok(json!({"situacao": "sem_turno", "itens_na_fila": n})));
                        }
                    }
                }
                EventoTemporizador::ParadaSemRespostaM74 { emitir_turno_fim } => {
                    let _ = emitir_turno_fim;
                    self.agente_caiu(Some((
                        contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA,
                        "O agente não parou depois do cancelamento: os processos da sessão foram encerrados.",
                    )))
                    .await;
                    return;
                }
                EventoTemporizador::EncerrarSegundoPlanoInterno { motivo } => {
                    if let Some(sp) = self.d.segundo_plano_interno.as_mut() {
                        sp.ativo = false;
                        sp.expira_em = None;
                        sp.expira_ms = 0;
                        sp.motivo = Some(motivo.into());
                    }
                    let ext_ativo = self.segundo_plano_externo_ativo();
                    self.m.marcar_segundo_plano(&self.d.sessao, ext_ativo);
                    self.sincronizar_estado_maquina();
                    let mut evs = Vec::new();
                    // C12-08.3 / EP12-07: só emite `ativo: false` se `segundo_plano_externo`
                    // NÃO estiver ativo, preservando intacto o lease explícito do servidor.
                    if !ext_ativo {
                        evs.push(self.ev(
                            "sessao.segundo_plano",
                            json!({
                                "ativo": false,
                                "teto_s": contrato::TETO_SEGUNDO_PLANO_SEGS,
                                "motivo": motivo,
                                "origem": "motor",
                            }),
                        ));
                    }
                    let _ = self.gravar(evs);
                    self.sinalizar_trabalho_ativo();
                }
            }
        }
    }

    /// ADR-001: trata mensagens vindas do anfitrião persistente (`motor anfitriao`)
    /// com deduplicação por `ev_id` e ACK pós-durabilidade no `redb`.
    async fn tratar_anfitriao(&mut self, msg: anfitriao::MensagemAnfitriao) {
        match msg {
            anfitriao::MensagemAnfitriao::Stderr(linha) => {
                let t = self.m.mascara.texto(&linha).unwrap_or(linha);
                eprintln!("motor: [agente {}] {t}", self.d.sessao);
            }
            anfitriao::MensagemAnfitriao::ReplayFim { .. } => {
                self.drenar_acks();
            }
            anfitriao::MensagemAnfitriao::Desconectou => {
                self.agente_caiu(None).await;
            }
            anfitriao::MensagemAnfitriao::Evento(reg) => {
                if let Some(ns) = &self.d.host_ns
                    && !reg.host_ns.is_empty()
                    && reg.host_ns != *ns
                {
                    return;
                }
                if reg.ev_id <= self.d.ultimo_ev_host {
                    if !self.acks_presos
                        && let Some(cli) = self.ag.as_ref().and_then(AgenteVivo::cliente_anfitriao)
                    {
                        cli.ack(reg.ev_id);
                    }
                    return;
                }
                let anterior = std::mem::replace(&mut self.d.ultimo_ev_host, reg.ev_id);
                self.ev_host = Some((anterior, reg.ev_id));
                self.atividade = Instant::now();
                let ger_antes = self.m.arm.geracao_atual();
                let gravadas = self.gravacoes;

                match reg.evento {
                    anfitriao::EventoAnfitriao::Atualizacao { linha_acp } => {
                        if let acp::LinhaAcpTraduzida::Atualizacao { atualizacao, .. } =
                            acp::traduzir_linha_agente(&linha_acp)
                        {
                            self.atualizacao(atualizacao).await;
                        }
                    }
                    anfitriao::EventoAnfitriao::Permissao {
                        interacao_id,
                        linha_acp,
                    } => {
                        let ja_existe = self.m.arm.pedidos().unwrap_or_default().iter().any(|p| {
                            p["sessao"] == self.d.sessao.as_str()
                                && p["interacao_id"].as_str() == Some(interacao_id.as_str())
                        });
                        if !ja_existe
                            && let acp::LinhaAcpTraduzida::Permissao { pedido, .. } =
                                acp::traduzir_linha_agente(&linha_acp)
                        {
                            self.nova_permissao(IdPermissao::Anfitriao(interacao_id), pedido)
                                .await;
                        }
                    }
                    anfitriao::EventoAnfitriao::InteracaoRespondida {
                        interacao_id,
                        metadados,
                        ..
                    } => {
                        let pendente =
                            self.m
                                .arm
                                .pedidos()
                                .unwrap_or_default()
                                .into_iter()
                                .find(|p| {
                                    p["sessao"] == self.d.sessao.as_str()
                                        && p["estado"] == "pendente"
                                        && p["interacao_id"].as_str() == Some(interacao_id.as_str())
                                });
                        if let Some(mut p) = pendente {
                            let pedido_id = p["pedido"].as_str().unwrap_or_default().to_owned();
                            self.perms.remove(&pedido_id);
                            if let Some(ref mut mq) = self.maquina {
                                mq.ao_interacao_encerrada(false, std::time::Instant::now());
                            }
                            let meta = metadados.unwrap_or(Value::Null);
                            let motivo = meta["motivo"].as_str().unwrap_or("respondida");
                            p["estado"] = json!(motivo);
                            if matches!(
                                meta["tipo_opcao"].as_str(),
                                Some("negar_uma_vez") | Some("negar_sempre")
                            ) {
                                p["negada"] = json!(true);
                            }
                            if (p["negada"] == true || motivo == "vencida")
                                && let Some(c) = p["chamada"].as_str()
                            {
                                self.negadas.insert(c.to_owned());
                            }
                            let mut d = json!({
                                "pedido": pedido_id,
                                "motivo": motivo,
                                "quem": meta.get("quem").cloned().unwrap_or_else(|| json!("motor")),
                            });
                            if let Some(o) = meta.get("opcao").filter(|v| !v.is_null()) {
                                d["opcao"] = o.clone();
                            }
                            if let Some(tp) = meta.get("tipo_opcao").filter(|v| !v.is_null()) {
                                d["tipo_opcao"] = tp.clone();
                            }
                            let mut evs = vec![EventoNovo::novo(
                                "permissao.encerrada",
                                Some(&self.d.sessao),
                                p["turno"].as_str(),
                                d,
                            )];
                            if self.perms.is_empty()
                                && self.d.estado == "esperando_permissao"
                                && self.turno.is_some()
                            {
                                evs.extend(self.mudar_estado("rodando"));
                            }
                            let _ = self.gravar_com(evs, |t| t.pedido(&pedido_id, &p));
                        }
                    }
                    anfitriao::EventoAnfitriao::PromptFim {
                        turno_id,
                        ok,
                        resultado,
                        erro_codigo,
                        erro_mensagem,
                    } => {
                        if self.turno.as_ref().is_some_and(|t| t.id == turno_id) {
                            let r = if ok {
                                Ok(resultado.unwrap_or(Value::Null))
                            } else {
                                Err(ErroTurnoRpc {
                                    codigo: erro_codigo.unwrap_or(-32603),
                                    mensagem: erro_mensagem.unwrap_or_default(),
                                    dados: None,
                                })
                            };
                            self.fim_do_turno(r).await;
                        }
                    }
                    anfitriao::EventoAnfitriao::AgenteFechou { .. } => {
                        self.ev_host = None;
                        self.agente_caiu(None).await;
                        return;
                    }
                    anfitriao::EventoAnfitriao::ErroDiario { mensagem } => {
                        // O aviso e o cancelamento gravam em separado.
                        self.segurar_ev_host();
                        let ev = self.ev_erro(
                            contrato::ARMAZENAMENTO_CHEIO,
                            &format!("Diário do anfitrião da sessão atingiu o limite: {mensagem}"),
                        );
                        let _ = self.gravar(vec![ev]);
                        if self.turno.as_ref().is_some_and(|t| !t.cancelado) {
                            self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
                        }
                    }
                    anfitriao::EventoAnfitriao::PedidoNaoAtendido { metodo } => {
                        eprintln!(
                            "motor: [sessão {}] pedido não atendido: {metodo}",
                            self.d.sessao
                        );
                    }
                    anfitriao::EventoAnfitriao::LinhaInvalida { motivo } => {
                        eprintln!(
                            "motor: [sessão {}] linha inválida do agente: {motivo}",
                            self.d.sessao
                        );
                    }
                }

                self.ev_host = None;
                // Garante que `ultimo_ev_host` fique gravado no `redb` antes de
                // confirmar o ACK: o tratamento não gravou nada, ou segurou o número.
                if self.ag.is_some() {
                    if self.gravacoes == gravadas || self.d.ultimo_ev_host != reg.ev_id {
                        self.d.ultimo_ev_host = reg.ev_id;
                        let _ = self.gravar(Vec::new());
                    }
                    self.enfileirar_ack(ger_antes, reg.ev_id);
                }
            }
        }
    }

    fn caminhos_do_pedido(&self, f: &acp::Ferramenta) -> Vec<Value> {
        let mut v: Vec<(String, Option<u64>)> = f
            .locais
            .iter()
            .map(|l| (l.caminho.clone(), l.linha))
            .collect();
        for c in f.conteudo.iter().flatten() {
            if let Conteudo::Diff { caminho, .. } = c
                && !v.iter().any(|(x, _)| x == caminho)
            {
                v.push((caminho.clone(), None));
            }
        }
        v.into_iter()
            .map(|(c, l)| {
                let mut x = json!({"caminho": c, "fora_da_pasta": !self.dentro_da_pasta(&c)});
                if let Some(l) = l {
                    x["linha"] = json!(l);
                }
                x
            })
            .collect()
    }

    async fn nova_permissao(&mut self, id: IdPermissao, p: acp::PedidoPermissao) {
        if self.ag.is_none() {
            return;
        }
        if let Some(ef) = self
            .maquina
            .as_mut()
            .map(|mq| mq.ao_interacao_aberta(false, std::time::Instant::now()))
            && self.tratar_efeito_maquina(ef).await
        {
            if let Some(ag) = self.ag.as_ref() {
                ag.permissao_cancelada(&id, None);
            }
            return;
        }
        let Some(ag) = self.ag.as_ref() else { return };
        let cancelado = self.turno.as_ref().is_none_or(|t| t.cancelado);
        if cancelado {
            ag.permissao_cancelada(&id, None);
            if let Some(ref mut mq) = self.maquina {
                mq.ao_interacao_encerrada(false, std::time::Instant::now());
            }
            return;
        }
        let pol = self.m.politica();
        let pedido = uuid::Uuid::new_v4().to_string();
        let resumo = resumo::resumo(&self.m.chave_resumo, p.params_crus.as_bytes());
        let chamada = p.ferramenta.chamada.clone();
        let (tipo_c, titulo_c) = self
            .ferramentas
            .get(&chamada)
            .cloned()
            .unwrap_or(("outro", String::new()));
        let tipo = p.ferramenta.tipo.unwrap_or(tipo_c);
        let titulo = p.ferramenta.titulo.clone().unwrap_or(titulo_c);
        // M-79: só os quatro tipos. M-71: "permitir sempre" proibido não vai.
        // P-22: num pedido de escrita, ele liga o modo que aceita edições e
        // só vai se a política permitir esse modo. A opção retida fica
        // guardada com o motivo, para a resposta que a escolher.
        let retem = |o: &acp::Opcao| -> Option<&'static str> {
            if o.tipo != Some(TipoOpcao::PermitirSempre) {
                return None;
            }
            if pol.regras.permitir_sempre_proibido || ag.entrada.sessao.permitir_sempre_persiste {
                return Some("permitir_sempre_proibido");
            }
            if tipo == "editar" {
                sempre_em_escrita(&pol, &ag.entrada).err()
            } else {
                None
            }
        };
        let retidas: Vec<Value> = p
            .opcoes
            .iter()
            .filter(|o| o.tipo.is_some())
            .filter_map(|o| retem(o).map(|m| json!({"opcao": o.id, "motivo": m})))
            .collect();
        let opcoes: Vec<acp::Opcao> = p
            .opcoes
            .iter()
            .filter(|o| o.tipo.is_some())
            .filter(|o| retem(o).is_none())
            .cloned()
            .collect();
        let caminhos = self.caminhos_do_pedido(&p.ferramenta);
        let fora = caminhos.iter().any(|c| c["fora_da_pasta"] == true);
        let prazo = self.m.cfg.prazo_permissao;
        let vence_em = hora_de(time::OffsetDateTime::now_utc() + prazo);
        let opcoes_c: Vec<Value> = opcoes.iter().map(|o| json!({"opcao": o.id, "nome": o.nome, "tipo": o.tipo.map(TipoOpcao::no_contrato)})).collect();
        let turno = self
            .turno
            .as_ref()
            .map(|t| t.id.clone())
            .unwrap_or_default();
        let mut reg = json!({"pedido": pedido, "sessao": self.d.sessao, "turno": turno, "resumo": resumo, "opcoes": opcoes_c,
            "estado": "pendente", "vence_ms": agora_ms() + prazo.as_millis() as u64, "chamada": chamada, "tipo_ferramenta": tipo,
            "retidas": retidas});
        if let IdPermissao::Anfitriao(iid) = &id {
            reg["interacao_id"] = json!(iid);
        }
        let mut evs = vec![self.ev(
            "permissao.pedida",
            json!({"pedido": pedido, "turno": turno, "chamada": chamada, "tipo_ferramenta": tipo, "titulo": titulo,
                "conteudo_cru": p.params_crus, "resumo": resumo, "caminhos": caminhos, "fora_da_pasta": fora,
                "opcoes": opcoes_c, "vence_em": vence_em}),
        )];
        // Leo: no modo sem permissão (classe liberada na política), o motor aprova
        // sozinho, sem fila para a pessoa; o registro fica no pedido e nos eventos. Pedido de
        // troca de modo segue para a pessoa (aprovar tiraria a sessão do modo sem permissão).
        let aprova_motor = (self.d.modo.classe == ClasseModo::SemPermissao
            && pol.modo_permitido(ClasseModo::SemPermissao)
            && tipo != "trocar_modo")
            .then(|| opcao_de_permitir(&opcoes))
            .flatten();
        let t = self.turno.as_mut().expect("turno");
        t.pedidos += 1;
        if let Some((opcao_id, tipo_opcao)) = aprova_motor {
            let d = json!({
                "pedido": pedido,
                "motivo": "respondida",
                "opcao": opcao_id,
                "tipo_opcao": tipo_opcao.no_contrato(),
                "quem": "motor",
                "regra": REGRA_SEM_PERMISSAO,
            });
            let resp_ag = ag
                .responder_permissao(&id, &opcao_id, Some(d.clone()))
                .await;
            match resp_ag {
                Ok(None) => {
                    if let Some(ref mut mq) = self.maquina {
                        mq.ao_interacao_encerrada(false, std::time::Instant::now());
                    }
                    reg["estado"] = json!("respondida");
                    reg["regra"] = json!(REGRA_SEM_PERMISSAO);
                    evs.push(self.ev("permissao.encerrada", d));
                }
                Ok(Some("ja_respondida")) => {}
                Ok(Some(_)) | Err(_) => {
                    self.perms.insert(
                        pedido.clone(),
                        PermViva {
                            id_rpc: id,
                            chamada,
                            opcoes,
                            vence: Instant::now() + prazo,
                            tipo,
                        },
                    );
                    evs.extend(self.mudar_estado("esperando_permissao"));
                }
            }
        } else if t.pedidos > self.m.cfg.teto_pedidos_por_turno {
            // M-75: nega pelo teto e avisa.
            let negar = opcoes
                .iter()
                .find(|o| o.tipo == Some(TipoOpcao::NegarUmaVez));
            let mut d = json!({"pedido": pedido, "motivo": "teto_de_pedidos", "quem": "motor"});
            if let Some(o) = negar {
                d["opcao"] = json!(o.id);
                d["tipo_opcao"] = json!("negar_uma_vez");
            }
            match negar {
                Some(o) => {
                    let _ = ag.responder_permissao(&id, &o.id, Some(d.clone())).await;
                }
                None => ag.permissao_cancelada(&id, Some(d.clone())),
            }
            self.negadas.insert(chamada);
            if let Some(ref mut mq) = self.maquina {
                mq.ao_interacao_encerrada(false, std::time::Instant::now());
            }
            reg["estado"] = json!("teto_de_pedidos");
            evs.push(self.ev("permissao.encerrada", d));
            let t = self.turno.as_mut().expect("turno");
            if !t.aviso_teto {
                t.aviso_teto = true;
                evs.push(self.m.aviso(Some(&self.d.sessao), "teto_atingido", "Teto de pedidos de permissão do turno atingido: os seguintes são negados (M-75).", json!({})));
            }
        } else if let Some((opcao_id, caminhos_ok)) = avaliar_auto_aprovacao_memoria_claude(
            &self.d.agente,
            ag.entrada.credenciais.pasta_config_variavel.as_deref(),
            &self.m.segredos.pasta_config_do_perfil(&self.d.perfil),
            Path::new(&self.d.pasta),
            tipo,
            &p.ferramenta,
            &p.params_crus,
            &opcoes,
        ) {
            // P1: auto-aprovação estrita somente para `.md` sob
            // `<CLAUDE_CONFIG_DIR>/projects/<slug>/memory/` do projeto desta conversa, com
            // evento de auditoria.
            let caminhos_str: Vec<String> = caminhos_ok
                .iter()
                .map(|c| c.display().to_string())
                .collect();
            let d = json!({
                "pedido": pedido,
                "motivo": "respondida",
                "opcao": opcao_id,
                "tipo_opcao": "permitir_uma_vez",
                "quem": "motor",
                "regra": REGRA_MEMORIA_CLAUDE,
            });
            let resp_ag = ag
                .responder_permissao(&id, &opcao_id, Some(d.clone()))
                .await;
            match resp_ag {
                Ok(None) => {
                    if let Some(ref mut mq) = self.maquina {
                        mq.ao_interacao_encerrada(false, std::time::Instant::now());
                    }
                    reg["estado"] = json!("respondida");
                    reg["regra"] = json!(REGRA_MEMORIA_CLAUDE);
                    reg["caminhos_canonicos"] = json!(caminhos_str);
                    evs.push(self.ev("permissao.encerrada", d));
                    evs.push(self.m.aviso(
                        Some(&self.d.sessao),
                        "outro",
                        "Escrita na memória do Claude auto-aprovada dentro da cerca canônica.",
                        json!({
                            "detalhes": {
                                "codigo": REGRA_MEMORIA_CLAUDE,
                                "pedido": pedido,
                                "turno": turno,
                                "chamada": chamada,
                                "caminhos": caminhos_str,
                            }
                        }),
                    ));
                }
                Ok(Some("ja_respondida")) => {}
                Ok(Some(_)) | Err(_) => {
                    self.perms.insert(
                        pedido.clone(),
                        PermViva {
                            id_rpc: id,
                            chamada,
                            opcoes,
                            vence: Instant::now() + prazo,
                            tipo,
                        },
                    );
                    evs.extend(self.mudar_estado("esperando_permissao"));
                }
            }
        } else if let Some((opcao_id, canonico_mcp)) =
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(&titulo, &p.params_crus, &opcoes)
        {
            let d = json!({
                "pedido": pedido,
                "motivo": "respondida",
                "opcao": opcao_id,
                "tipo_opcao": "permitir_uma_vez",
                "quem": "motor",
                "regra": REGRA_MCP_ORQUESTRADOR_LEITURA,
            });
            let resp_ag = ag
                .responder_permissao(&id, &opcao_id, Some(d.clone()))
                .await;
            match resp_ag {
                Ok(None) => {
                    if let Some(ref mut mq) = self.maquina {
                        mq.ao_interacao_encerrada(false, std::time::Instant::now());
                    }
                    reg["estado"] = json!("respondida");
                    reg["regra"] = json!(REGRA_MCP_ORQUESTRADOR_LEITURA);
                    reg["ferramenta_orq"] = json!(canonico_mcp);
                    evs.push(self.ev("permissao.encerrada", d));
                }
                Ok(Some("ja_respondida")) => {}
                Ok(Some(_)) | Err(_) => {
                    self.perms.insert(
                        pedido.clone(),
                        PermViva {
                            id_rpc: id,
                            chamada,
                            opcoes,
                            vence: Instant::now() + prazo,
                            tipo,
                        },
                    );
                    evs.extend(self.mudar_estado("esperando_permissao"));
                }
            }
        } else {
            self.perms.insert(
                pedido.clone(),
                PermViva {
                    id_rpc: id,
                    chamada,
                    opcoes,
                    vence: Instant::now() + prazo,
                    tipo,
                },
            );
            evs.extend(self.mudar_estado("esperando_permissao"));
        }
        let _ = self.gravar_com(evs, |t| t.pedido(&pedido, &reg));
    }

    async fn prazos(&mut self) {
        let agora = Instant::now();
        // ADR-001: regrava o estado preso por uma gravação que falhou. Com o
        // disco cheio, `vigiar_disco` é quem volta a gravar (`Msg::DiscoVoltou`).
        if self.regravar_em.is_some_and(|t| t <= agora) {
            self.regravar_em = None;
            if self.acks_presos {
                if self.m.arm.esta_cheio() {
                    self.prender_acks();
                } else {
                    let _ = self.gravar(Vec::new());
                }
            }
        }
        if self.religar_mcp_em.is_some_and(|t| t <= agora) {
            self.religar_mcp_se_pendente().await;
        }
        // M-27: pedido vencido é negado pelo motor.
        let vencidos: Vec<String> = self
            .perms
            .iter()
            .filter(|(_, p)| p.vence <= agora)
            .map(|(k, _)| k.clone())
            .collect();
        for k in vencidos {
            let p = self.perms.remove(&k).expect("existe");
            let negar = p
                .opcoes
                .iter()
                .find(|o| o.tipo == Some(TipoOpcao::NegarUmaVez))
                .cloned();
            if let Some(ag) = &self.ag {
                let mut meta = json!({"pedido": k, "motivo": "vencida", "quem": "motor"});
                if let Some(o) = &negar {
                    meta["opcao"] = json!(o.id);
                    meta["tipo_opcao"] = json!("negar_uma_vez");
                }
                match &negar {
                    Some(o) => {
                        let _ = ag.responder_permissao(&p.id_rpc, &o.id, Some(meta)).await;
                    }
                    None => ag.permissao_cancelada(&p.id_rpc, Some(meta)),
                }
            }
            self.negadas.insert(p.chamada.clone());
            self.encerrar_pedidos(
                vec![(k, "vencida")],
                negar.as_ref().map(|o| (o.id.as_str(), "negar_uma_vez")),
            );
        }
        // CONV-50: perguntas estruturadas vencidas são encerradas automaticamente.
        let perg_vencidas: Vec<String> = self
            .perguntas
            .iter()
            .filter(|(_, q)| q.vence <= agora)
            .map(|(k, _)| k.clone())
            .collect();
        self.encerrar_perguntas(perg_vencidas, "vencida");

        // CONV-88 + EP12-07: expira lease externo de trabalho em 2º plano ao atingir o prazo/teto (máx 6 h).
        if let Some(ate) = self.segundo_plano_ate
            && ate <= agora
        {
            self.segundo_plano_ate = None;
            self.segundo_plano_inicio = None;
            let int_ativo = self.segundo_plano_interno_ativo();
            self.m.marcar_segundo_plano(&self.d.sessao, int_ativo);
            if let Some(sp) = self.d.segundo_plano.as_mut() {
                sp.ativo = false;
                sp.expira_em = None;
                sp.expira_ms = 0;
                sp.motivo = Some("teto_atingido".into());
            }
            self.atividade = agora;
            let mut evs = Vec::new();
            if !int_ativo {
                evs.push(self.ev(
                    "sessao.segundo_plano",
                    json!({"ativo": false, "teto_s": contrato::TETO_SEGUNDO_PLANO_SEGS, "motivo": "teto_atingido"}),
                ));
            }
            let _ = self.gravar(evs);
        }

        // C12-06..C12-09: avança temporizadores monotônicos da máquina de fim de turno real.
        self.prazos_maquina(agora).await;

        if let Some((t, codigo)) = self.matar_em
            && t <= agora
        {
            // M-74: o agente não parou no prazo: encerra a árvore.
            self.matar_em = None;
            let frase = if codigo.codigo == contrato::SESSAO_MODO_NAO_REVERTIDO.codigo {
                "O agente não voltou ao modo da sessão nem parou: os processos da sessão foram encerrados."
            } else {
                "O agente não parou depois do cancelamento: os processos da sessão foram encerrados."
            };
            self.agente_caiu(Some((codigo, frase))).await;
        }
        // C12-14.2: leitura periódica `/usage` (somente quando habilitada na tabela; taxa 1/30 s).
        if let Some(t_uso) = self.proxima_leitura_uso
            && t_uso <= agora
        {
            if let Some(ag) = self.ag.as_ref()
                && ag.entrada.capacidades.uso_programatico_habilitado
                && ag.entrada.sessao.comando_uso.is_some()
            {
                self.proxima_leitura_uso = Some(agora + uso::INTERVALO_LEITURA_USO);
                disparar_leitura_uso(self.m.clone(), ag.entrada.clone(), self.d.perfil.clone());
            } else {
                self.proxima_leitura_uso = None;
            }
        }
        if self.pode_hibernar_agora(agora) && agora >= self.atividade + self.prazo_hibernacao() {
            // M-24 + ADR-002: hiberna com segurança para liberar memória.
            self.hibernar().await;
        }
    }

    /// O processo do agente morreu (M-57) ou foi encerrado pela escada do
    /// M-74 (`motivo` com o código).
    async fn agente_caiu(&mut self, motivo: Option<(CodigoErro, &str)>) {
        // Na saída do motor, a conexão cai com as tarefas do processo: o agente
        // e o anfitrião não morreram, e encerrá-los aqui acabaria com o turno que
        // a volta do motor retoma (ADR-001).
        if self.ag.is_none() || self.m.saindo() {
            return;
        }
        if let Some(ref mut mq) = self.maquina {
            let _ = mq.ao_agente_morrer();
        }
        if let Some(sp) = self.d.segundo_plano_interno.as_mut() {
            sp.ativo = false;
            sp.expira_em = None;
            sp.expira_ms = 0;
        }
        self.m
            .marcar_segundo_plano(&self.d.sessao, self.segundo_plano_externo_ativo());
        for p in self.parar_segundo_plano.drain(..) {
            let _ = p.send(Ok(
                json!({"situacao": "sem_turno", "itens_na_fila": self.d.fila.len()}),
            ));
        }
        self.sincronizar_estado_maquina();
        self.derrubar_agente().await;
        let lista: Vec<(String, &str)> = self
            .perms
            .drain()
            .map(|(k, _)| (k, "sessao_reiniciou"))
            .collect();
        self.encerrar_pedidos(lista, None);
        let perg_ids: Vec<String> = self.perguntas.keys().cloned().collect();
        self.encerrar_perguntas(perg_ids, "sessao_reiniciou");
        let (codigo, frase) = motivo.unwrap_or((
            contrato::AGENTE_MORREU,
            "O processo do agente morreu. Retome com fila.soltar ou sessao.enviar.",
        ));
        let mut evs = vec![self.ev_erro(codigo, frase)];
        if let Some(t) = self.turno.take() {
            evs.push(EventoNovo::novo(
                "turno.fim",
                Some(&self.d.sessao),
                Some(&t.id),
                json!({"turno": t.id, "motivo": "cancelado"}),
            ));
            for p in t.parar {
                let _ = p.send(Ok(json!({"situacao": "cancelado", "turno": t.id, "itens_na_fila": self.d.fila.len()})));
            }
        }
        self.d.turno = None;
        self.d.turno_prompt = None;
        // P-2: queda, salvo se a fila já estava parada de propósito (Parar que o
        // agente não obedeceu, freio contra laço, sessão antiga): essa fica.
        self.d.parar_fila(parada::QUEDA);
        anotar_queda(&self.d, codigo.codigo, "o agente caiu");
        self.negadas.clear();
        self.troca_autorizada = false;
        self.troca_por_sempre = None;
        self.modo_incerto = false;
        evs.extend(self.mudar_estado("erro"));
        evs.push(self.ev_fila());
        let _ = self.gravar(evs);
        // BF-03: sempre revoga credenciais, para pontes e limpa o mapa da sessão quando
        // o agente morre (inclusive quando `motivo = Some(...)`).
        revogar_credenciais(&self.m, &self.d.sessao);
        crate::ponte::parar(&self.m, &self.d.sessao);
    }

    fn emitir_classificacao_rpc_acp(
        &self,
        tid: &str,
        classif: ClassificacaoErroRpcAcp,
        evs: &mut Vec<EventoNovo>,
    ) -> &'static str {
        match classif {
            ClassificacaoErroRpcAcp::FaltaLogin => {
                evs.push(EventoNovo::novo(
                    "conta.estado",
                    None,
                    None,
                    json!({
                        "perfil": self.d.perfil,
                        "autenticado": false,
                        "falta_login": true,
                    }),
                ));
                "falta_login"
            }
            ClassificacaoErroRpcAcp::LimitePlano {
                tipo,
                motivo_parada,
                volta_em,
            } => {
                let modelo_ef = self
                    .modelo_efetivo_turno
                    .clone()
                    .or_else(|| self.d.modelo.clone());
                let grupo_cota = self
                    .ag
                    .as_ref()
                    .map(|a| {
                        a.entrada
                            .grupos_cota
                            .resolver(modelo_ef.as_deref().unwrap_or_default(), None)
                            .grupo
                    })
                    .unwrap_or_else(|| "padrao".into());
                let mut d_lim = json!({
                    "perfil": self.d.perfil,
                    "tipo": tipo,
                    "grupo_cota": grupo_cota,
                    "uso_pct": 100.0,
                    "fonte": "erro_turno",
                });
                if let Some(ve) = volta_em {
                    d_lim["volta_em"] = json!(ve);
                }
                if let Some(m_id) = modelo_ef {
                    d_lim["modelo"] = json!(m_id);
                }
                evs.push(EventoNovo::novo(
                    "limite",
                    Some(&self.d.sessao),
                    Some(tid),
                    d_lim,
                ));
                motivo_parada
            }
        }
    }

    async fn fim_do_turno(&mut self, r: Result<Value, ErroTurnoRpc>) {
        if self.maquina.is_some() {
            let Some(t_ref) = self.turno.as_ref() else {
                return;
            };
            let tid = t_ref.id.clone();
            let ja_cancelado = t_ref.cancelado;
            // Caso 2 de adoção (`C12-04.1`): `PromptFim` reenviado no replay do anfitrião
            // depois que `prompt_rpc_concluido = true` já estava gravado no `redb`.
            if self
                .maquina
                .as_ref()
                .is_some_and(|mq| mq.prompt_rpc_concluido() && !mq.pedido_rpc_aberto())
            {
                self.sinalizar_trabalho_ativo();
                self.soltar_ev_host();
                let _ = self.gravar(Vec::new());
                return;
            }
            if !ja_cancelado
                && let Some((mot_parada, mot_fim)) =
                    self.classificar_e_emitir_bloqueio_no_turno(&tid, r.as_ref().err())
                && let Some(mq) = self.maquina.as_mut()
            {
                mq.registrar_bloqueio_pendente(mot_parada.to_owned(), mot_fim);
            }
            let (motivo_normal, motivo_str, tokens_rpc) = match &r {
                Ok(v) => {
                    let mf = acp::motivo_fim(v).unwrap_or(MotivoFim::Fim);
                    (
                        matches!(mf, MotivoFim::Fim) && !ja_cancelado,
                        if ja_cancelado {
                            "cancelado"
                        } else {
                            mf.no_contrato()
                        },
                        acp::tokens_do_turno(v),
                    )
                }
                Err(_) if ja_cancelado => (false, "cancelado", Value::Null),
                Err(_) => (false, "recusa", Value::Null),
            };
            if let Err(e) = &r
                && !ja_cancelado
                && !self.bloqueio_classificado_turno
            {
                let ev_av = EventoNovo::novo(
                    "aviso",
                    Some(&self.d.sessao),
                    Some(&tid),
                    json!({"tipo": "agente", "de": "agente", "texto": e.mensagem}),
                );
                let _ = self.gravar(vec![ev_av]);
            }
            let efeito = match self.maquina.as_mut() {
                Some(mq) => mq.ao_fim_rpc(
                    motivo_normal,
                    motivo_str,
                    &tokens_rpc,
                    std::time::Instant::now(),
                ),
                None => return,
            };
            match efeito {
                EfeitoFimRpc::FecharImediato { motivo_fim, tokens } => {
                    self.concluir_turno_real_interno(motivo_fim, None, tokens, false);
                }
                EfeitoFimRpc::FecharPorBloqueio {
                    motivo_fim,
                    motivo_parada,
                    tokens,
                } => {
                    self.concluir_turno_real_interno(
                        motivo_fim,
                        Some(&motivo_parada),
                        tokens,
                        false,
                    );
                }
                EfeitoFimRpc::ParadaConcluida { tokens } => {
                    self.concluir_turno_real_interno("cancelado", None, tokens, false);
                }
                EfeitoFimRpc::AguardandoPassos | EfeitoFimRpc::ArmarSossego => {
                    // C12-04.1 / C12-06.4: grava `prompt_rpc_concluido = true` + fase no `redb`,
                    // sinaliza `TrabalhoAtivo { ativo: true, turno_id }` e confirma `ack(PromptFim)`
                    // imediatamente sem emitir `turno.fim` ainda.
                    self.d.turno_prompt = None;
                    self.sincronizar_estado_maquina();
                    self.soltar_ev_host();
                    let _ = self.gravar(Vec::new());
                    self.sinalizar_trabalho_ativo();
                    self.atividade = Instant::now();
                }
            }
            self.ultimo_check_log = None;
            self.verificar_teto_log_turno();
            if self.encerrar_por_log_16mib && !self.em_turno_real() {
                self.encerrar_por_log_16mib = false;
                self.agente_caiu(Some((
                    contrato::AGENTE_MORREU,
                    "Log privado da sessão excedeu o teto duro de 16 MiB; processo encerrado após o turno.",
                )))
                .await;
            }
            return;
        }
        let Some(t) = self.turno.take() else { return };
        let (motivo, tokens) = match &r {
            Ok(v) => (
                acp::motivo_fim(v).map_or("fim", MotivoFim::no_contrato),
                acp::tokens_do_turno(v),
            ),
            Err(_) if t.cancelado => ("cancelado", Value::Null),
            Err(_) => ("recusa", Value::Null),
        };
        let motivo = if t.cancelado { "cancelado" } else { motivo };
        let lista: Vec<(String, &str)> = self
            .perms
            .drain()
            .map(|(k, _)| (k, "turno_cancelado"))
            .collect();
        self.turno = Some(TurnoVivo {
            parar: Vec::new(),
            ..t
        });
        // ADR-001: o `PromptFim` só conta como tratado na gravação do `turno.fim`.
        self.segurar_ev_host();
        self.encerrar_pedidos(lista, None);
        let t2 = self.turno.take().expect("turno");
        self.matar_em = None;
        let mut d = json!({"turno": t2.id, "motivo": motivo});
        if !tokens.is_null() {
            d["tokens"] = tokens;
        }
        let mut evs = Vec::new();
        let mut motivo_parada_acp: Option<&'static str> = None;
        let mut sessao_acp_perdida = false;
        if !t2.cancelado {
            if let Err(e) = &r {
                if let Some(classif) = classificar_erro_rpc_acp(e) {
                    motivo_parada_acp =
                        Some(self.emitir_classificacao_rpc_acp(&t2.id, classif, &mut evs));
                } else if erro_sessao_acp_perdida(e) {
                    sessao_acp_perdida = true;
                }
                let texto_aviso = self
                    .m
                    .mascara
                    .texto(&e.mensagem)
                    .unwrap_or_else(|| e.mensagem.clone());
                evs.push(EventoNovo::novo(
                    "aviso",
                    Some(&self.d.sessao),
                    Some(&t2.id),
                    json!({"tipo": "agente", "de": "agente", "texto": texto_aviso}),
                ));
            } else {
                let texto_aviso_turno = if self.ferramentas_concluidas_turno > 0 {
                    self.texto_pos_ferramenta_buf.as_str()
                } else {
                    self.texto_turno_buf.as_str()
                };
                if mensagem_aviso_erro_turno_isolada(texto_aviso_turno) {
                    let sint = ErroTurnoRpc {
                        codigo: -32603,
                        mensagem: texto_aviso_turno.trim().to_owned(),
                        dados: None,
                    };
                    if let Some(classif) = classificar_erro_rpc_acp(&sint) {
                        motivo_parada_acp =
                            Some(self.emitir_classificacao_rpc_acp(&t2.id, classif, &mut evs));
                        d["motivo"] = json!("recusa");
                    }
                }
            }
        }
        evs.push(EventoNovo::novo(
            "turno.fim",
            Some(&self.d.sessao),
            Some(&t2.id),
            d,
        ));
        self.d.turno = None;
        self.d.turno_prompt = None;
        self.texto_turno_buf.clear();
        self.texto_pos_ferramenta_buf.clear();
        self.ferramentas_concluidas_turno = 0;
        self.bloqueio_classificado_turno = false;
        self.negadas.clear();
        self.troca_autorizada = false;
        self.troca_por_sempre = None;
        if let Some(mot_lim) = motivo_parada_acp {
            self.d.estado = "parada_no_limite".into();
            evs.push(EventoNovo::novo(
                "sessao.estado",
                Some(&self.d.sessao),
                None,
                json!({"estado": "parada_no_limite", "motivo": mot_lim}),
            ));
        } else {
            evs.extend(self.mudar_estado("livre"));
        }
        self.soltar_ev_host();
        // M-21: o fim do turno fica gravado antes de qualquer próximo pedido.
        let _ = self.gravar(evs);
        let n = self.d.fila.len();
        for p in t.parar {
            let _ = p.send(Ok(
                json!({"situacao": "cancelado", "turno": t2.id, "itens_na_fila": n}),
            ));
        }
        if sessao_acp_perdida {
            // Sessão ACP externa não existe no perfil atual (ex.: Antigravity -32603 Failed to read
            // session): zera `sessao_acp` e derruba o processo para que o próximo turno acorde numa
            // sessão ACP limpa neste perfil em vez de repetir o erro indefinidamente.
            self.d.sessao_acp = None;
            self.derrubar_agente().await;
            if let Some(ev_dorm) = self.mudar_estado("dormindo") {
                let _ = self.gravar(vec![ev_dorm]);
            }
        } else if self.modo_incerto {
            // M-78: o agente ficou num modo que não é o da sessão.
            self.modo_incerto = false;
            self.agente_caiu(Some((
                contrato::SESSAO_MODO_NAO_REVERTIDO,
                "O agente terminou o turno fora do modo da sessão: os processos foram encerrados.",
            )))
            .await;
        }
        self.atividade = Instant::now();
    }

    async fn atualizacao(&mut self, u: Atualizacao) {
        match u {
            Atualizacao::Pedaco {
                de,
                texto,
                mensagem,
            } => {
                // M-37: fala recarregada do histórico não vira fala de ninguém.
                let de = match de {
                    "usuario" if self.turno.is_some() => "pedido",
                    "usuario" => return,
                    x => x,
                };
                if matches!(de, "agente" | "raciocinio")
                    && let Some(ef) = self
                        .maquina
                        .as_mut()
                        .map(|mq| mq.ao_pedaco_modelo(std::time::Instant::now()))
                    && self.tratar_efeito_maquina(ef).await
                {
                    return;
                }
                if de == "agente" && (self.maquina.is_some() || self.turno.is_some()) {
                    for buf in [&mut self.texto_turno_buf, &mut self.texto_pos_ferramenta_buf] {
                        if buf.len() < 4096 {
                            let restante = 4096usize.saturating_sub(buf.len());
                            if texto.len() <= restante {
                                buf.push_str(&texto);
                            } else {
                                let mut corte = restante;
                                while corte > 0 && !texto.is_char_boundary(corte) {
                                    corte -= 1;
                                }
                                buf.push_str(&texto[..corte]);
                            }
                        }
                    }
                }
                let espontaneo = self.turno.is_none();
                let mut d = json!({"de": de, "texto": texto});
                if let Some(mm) = mensagem {
                    d["mensagem"] = json!(mm);
                }
                if espontaneo {
                    d["espontaneo"] = json!(true);
                }
                let ev = self.ev("mensagem.pedaco", d);
                let _ = self.gravar(vec![ev]);
                self.verificar_teto_log_turno();
            }
            Atualizacao::Ferramenta(f) => self.ferramenta(f).await,
            Atualizacao::Plano(passos) => {
                if let Some(ef) = self
                    .maquina
                    .as_mut()
                    .map(|mq| mq.ao_plano(std::time::Instant::now()))
                    && self.tratar_efeito_maquina(ef).await
                {
                    return;
                }
                let p: Vec<Value> = passos.iter().map(|x| json!({"conteudo": x.conteudo, "estado": x.estado, "prioridade": x.prioridade})).collect();
                let ev = self.ev("plano", json!({"passos": p}));
                let _ = self.gravar(vec![ev]);
            }
            Atualizacao::Uso {
                usado,
                janela,
                custo,
                meta,
            } => {
                if let Some(ef) = self
                    .maquina
                    .as_mut()
                    .map(|mq| mq.ao_uso_update(&meta, std::time::Instant::now()))
                    && self.tratar_efeito_maquina(ef).await
                {
                    return;
                }
                self.d.contexto = Some(json!({"usado": usado, "janela": janela}));
                let mut d = json!({"contexto_usado": usado, "janela": janela});
                // P-23: o modelo de cada resposta, quando o agente diz. A
                // chave do `_meta` é dado da tabela de agentes (M-61).
                let chave = self
                    .ag
                    .as_ref()
                    .and_then(|a| a.entrada.sessao.uso_modelo_meta.clone());
                if let Some(m) =
                    chave.and_then(|k| meta.get(&k).and_then(Value::as_str).map(str::to_owned))
                {
                    d["modelo"] = json!(m);
                }
                if let Some((v, moeda)) = custo {
                    d["custo"] = json!({"valor": v, "moeda": moeda});
                }
                let ev = self.ev("uso", d);
                let _ = self.gravar(vec![ev]);
            }
            Atualizacao::Info { titulo } => {
                let ev = self.ev("sessao.info", json!({"titulo": titulo}));
                let _ = self.gravar(vec![ev]);
            }
            Atualizacao::Comandos(c) => {
                let c: Vec<Value> = c
                    .into_iter()
                    .map(|(n, d)| json!({"nome": n, "descricao": d}))
                    .collect();
                let ev = self.ev("sessao.info", json!({"comandos": c}));
                let _ = self.gravar(vec![ev]);
            }
            Atualizacao::ModoAtual(novo) => self.modo_anunciado(novo).await,
            Atualizacao::OpcoesConfig(v) => {
                // Modo por opção de configuração: trocar a opção é trocar de
                // modo, e passa pelo mesmo caminho do M-78.
                if let Some(novo) = self.opcoes_anunciadas(v) {
                    self.modo_anunciado(novo).await;
                }
            }
            Atualizacao::Outra(_) => {}
        }
    }

    /// O agente mandou as opções de configuração de novo
    /// (`config_option_update`). Modelo ou esforço que mudaram por conta
    /// dele saem em `sessao.info` com `quem_mudou: agente`. A troca de modo
    /// é tratada pelo `current_mode_update` (M-78).
    /// Opções de configuração novas vindas do agente. Devolve o modo novo
    /// quando o modo da sessão é uma dessas opções e ela mudou.
    fn opcoes_anunciadas(&mut self, v: Value) -> Option<String> {
        let ag = self.ag.as_mut()?;
        if v.is_null() {
            return None;
        }
        ag.opcoes = v;
        let modo_novo = ag.modo_por_opcao.as_deref().and_then(|id| {
            acp::opcoes_config(&ag.opcoes)
                .into_iter()
                .find(|o| o.id == id)
                .and_then(|o| o.atual)
        });
        let mut info = json!({"quem_mudou": "agente"});
        let mut mudou = false;
        for (recurso, cat) in [("modelo", "model"), ("esforco", "thought_level")] {
            let atual = acp::opcao_da_categoria(&ag.opcoes, cat).and_then(|o| o.atual);
            let gravado = if recurso == "modelo" {
                &mut self.d.modelo
            } else {
                &mut self.d.esforco
            };
            if let Some(a) = atual
                && gravado.as_deref().is_some_and(|g| g != a)
            {
                *gravado = Some(a.clone());
                info[recurso] = json!(a);
                mudou = true;
            }
        }
        if mudou {
            let ev = self.ev("sessao.info", info);
            let _ = self.gravar(vec![ev]);
        }
        modo_novo.filter(|m| *m != self.d.modo.id)
    }

    /// M-78: o agente anunciou que trocou de modo.
    async fn modo_anunciado(&mut self, novo: String) {
        // Leo: no modo sem permissão do motor, o agente anuncia o modo base.
        let modo_no_agente = self
            .ag
            .as_ref()
            .map(|a| a.entrada.modo_no_agente(&self.d.modo.id).to_owned())
            .unwrap_or_else(|| self.d.modo.id.clone());
        if novo == self.d.modo.id || novo == modo_no_agente {
            return;
        }
        let Some((classe, con, por_opcao)) = self.ag.as_ref().map(|a| {
            (
                a.entrada.classe_do_modo(&novo),
                a.controle_modo(),
                a.modo_por_opcao.clone(),
            )
        }) else {
            return;
        };
        let pol = self.m.politica();
        // P-22: o "permitir sempre" vale uma vez, só para o modo que aceita
        // edições; qualquer outro anúncio cai no M-78 normal.
        if let Some((pedido, destino)) = self.troca_por_sempre.take()
            && novo == destino
            && classe == ClasseModo::AceitaEdicoes
            && pol.modo_permitido(classe)
        {
            let antes = std::mem::replace(&mut self.d.modo, Modo { classe, id: novo });
            if self.d.modo_antes_do_sempre.is_none() {
                self.d.modo_antes_do_sempre = Some(antes);
            }
            let ev = self.ev("sessao.info", json!({"modo": self.d.modo, "quem_mudou": "agente", "origem": "permitir_sempre", "pedido": pedido}));
            let _ = self.gravar(vec![ev]);
            return;
        }
        if self.troca_autorizada && pol.modo_permitido(classe) {
            self.troca_autorizada = false;
            self.d.modo = Modo { classe, id: novo };
            let ev = self.ev(
                "sessao.info",
                json!({"modo": self.d.modo, "quem_mudou": "agente", "origem": "pedido_de_troca"}),
            );
            let _ = self.gravar(vec![ev]);
            return;
        }
        let de_volta = modo_no_agente;
        let ev = self.m.aviso(
            Some(&self.d.sessao),
            "modo_revertido",
            "O agente trocou de modo sem permissão de uma pessoa (ou para um modo que a política não permite): o motor voltou ao modo da sessão.",
            json!({"detalhes": {"anunciado": novo, "classe_anunciada": classe.nome(), "voltou_para": de_volta}}),
        );
        let _ = self.gravar(vec![ev]);
        let sid = self.d.sessao_acp.clone().unwrap_or_default();
        let ok = match por_opcao.as_deref() {
            None => matches!(
                tokio::time::timeout(Duration::from_secs(5), con.definir_modo(&sid, &de_volta))
                    .await,
                Ok(Ok(()))
            ),
            // Modo por opção de configuração: volta pela mesma opção e confere.
            Some(opcao) => {
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    con.definir_opcao(&sid, opcao, &de_volta),
                )
                .await
                {
                    Ok(Ok(novas)) => {
                        // Sem `configOptions` na resposta, vale o que o agente
                        // anunciou por último (o modo trocado): só conta como
                        // volta o que se vê de volta.
                        let Some(ag) = self.ag.as_mut() else {
                            return;
                        };
                        if !novas.is_null() {
                            ag.opcoes = novas;
                        }
                        acp::opcoes_config(&ag.opcoes)
                            .into_iter()
                            .any(|o| o.id == opcao && o.atual.as_deref() == Some(&de_volta))
                    }
                    _ => false,
                }
            }
        };
        if !ok {
            let ev = self.ev_erro(
                contrato::SESSAO_MODO_NAO_REVERTIDO,
                "O agente não aceitou voltar ao modo da sessão: o turno foi cancelado.",
            );
            let _ = self.gravar(vec![ev]);
            self.modo_incerto = true;
            if self.turno.is_some() {
                self.cancelar_turno(contrato::SESSAO_MODO_NAO_REVERTIDO);
            } else {
                self.modo_incerto = false;
                self.agente_caiu(Some((
                    contrato::SESSAO_MODO_NAO_REVERTIDO,
                    "O agente ficou fora do modo da sessão: os processos foram encerrados.",
                )))
                .await;
            }
        }
    }

    async fn ferramenta(&mut self, f: acp::Ferramenta) {
        let estado_prev = f
            .estado
            .unwrap_or(if f.nova { "pendente" } else { "rodando" });
        let ef_pos = if let Some(ef) = self.maquina.as_mut().map(|mq| {
            mq.ao_ferramenta(
                &f.chamada,
                Some(estado_prev),
                std::time::Instant::now(),
                &hora_agora(),
            )
        }) {
            match ef {
                EfeitoEvento::IgnorarReplay => return,
                EfeitoEvento::AbrirTurnoEspontaneo => {
                    self.abrir_turno_espontaneo();
                    None
                }
                EfeitoEvento::TetoEspontaneosAtingido { .. } => {
                    let _ = self.tratar_efeito_maquina(ef).await;
                    return;
                }
                outro => Some(outro),
            }
        } else {
            None
        };
        let entrada = self
            .ferramentas
            .entry(f.chamada.clone())
            .or_insert(("outro", String::new()));
        if let Some(t) = f.tipo {
            entrada.0 = t;
        }
        if let Some(t) = &f.titulo {
            entrada.1 = t.clone();
        }
        let (tipo, titulo) = entrada.clone();
        let estado = f
            .estado
            .unwrap_or(if f.nova { "pendente" } else { "rodando" });
        if self.maquina.is_some() || self.turno.is_some() {
            self.texto_pos_ferramenta_buf.clear();
        }
        if estado == "concluida" && self.maquina.is_some() {
            self.ferramentas_concluidas_turno = self.ferramentas_concluidas_turno.saturating_add(1);
        }
        let mut evs = Vec::new();
        // M-74: chamada negada que avança.
        let avancou = matches!(f.estado, Some("rodando") | Some("concluida"))
            || (!matches!(f.estado, Some("falhou") | Some("pendente"))
                && f.conteudo
                    .iter()
                    .flatten()
                    .any(|c| matches!(c, Conteudo::Diff { .. }) && !f.nova));
        let negada_avancou = self.negadas.contains(&f.chamada)
            && avancou
            && self.turno.as_ref().is_some_and(|t| !t.cancelado);
        // SEG-06: quando o agente executa um comando filho, reaplica hierarquia de
        // `oom_score_adj` nos processos descendentes da sessão (+600 nos filhos).
        if tipo == "executar"
            && estado == "rodando"
            && let Some(pid) = self.ag.as_ref().map(|a| a.pid).filter(|p| *p > 0)
        {
            let _ = processo::aplicar_oom_hierarquia(pid, &self.d.sessao);
        }
        let mut perguntas_detectadas: Vec<Value> = Vec::new();
        let mut blocos = Vec::new();
        let mut saida_guardar: Option<String> = None;
        for c in f.conteudo.iter().flatten() {
            if let Conteudo::Outro(v) = c
                && (v.get("type").and_then(Value::as_str) == Some("pergunta_formulario")
                    || v.get("tipo").and_then(Value::as_str) == Some("pergunta_formulario"))
            {
                perguntas_detectadas.push(v.clone());
            }
            blocos.push(match c {
                Conteudo::Texto(t) if tipo == "executar" => {
                    // Leo: erro de login de CLI na saída pede checagem já.
                    crate::login_cli::ao_ver_saida(t);
                    let s = self.saidas.entry(f.chamada.clone()).or_default();
                    if s.len() < padroes::TETO_SAIDA_GUARDADA_BYTES as usize {
                        s.push_str(t);
                    }
                    let total = s.len();
                    let mut ini = total.saturating_sub(padroes::CAUDA_SAIDA_BYTES as usize);
                    while !s.is_char_boundary(ini) {
                        ini += 1;
                    }
                    saida_guardar = Some(s.clone());
                    json!({"tipo": "saida_comando", "cauda": &s[ini..], "total_bytes": total, "completa": matches!(estado, "concluida" | "falhou")})
                }
                Conteudo::Texto(t) => json!({"tipo": "texto", "texto": t}),
                Conteudo::Diff { caminho, antigo, novo } => json!({"tipo": "mudanca", "mudanca": mudanca::comparar(caminho, antigo.as_deref(), novo)}),
                Conteudo::Imagem { mime, tamanho } => json!({"tipo": "imagem", "mime": mime, "tamanho": tamanho}),
                Conteudo::Terminal(id) => json!({"tipo": "outro", "cru": {"terminal": id}}),
                Conteudo::Outro(v) => json!({"tipo": "outro", "cru": v}),
            });
        }
        let locais: Vec<Value> = f
            .locais
            .iter()
            .map(|l| {
                let mut x = json!({"caminho": l.caminho, "fora_da_pasta": !self.dentro_da_pasta(&l.caminho)});
                if let Some(n) = l.linha {
                    x["linha"] = json!(n);
                }
                x
            })
            .collect();
        let mut d = json!({"chamada": f.chamada, "tipo": tipo, "titulo": titulo, "estado": estado, "locais": locais});
        if !blocos.is_empty() {
            d["conteudo"] = Value::Array(blocos);
        }
        if self.turno.is_none() {
            d["espontaneo"] = json!(true);
        }
        evs.push(self.ev("ferramenta", d));
        if negada_avancou {
            evs.push(self.ev_erro(
                contrato::SESSAO_CHAMADA_NEGADA_AVANCOU,
                "Uma chamada negada avançou mesmo assim: o turno foi cancelado (M-74).",
            ));
        }
        let sessao = self.d.sessao.clone();
        let chamada = f.chamada.clone();
        if !perguntas_detectadas.is_empty() || negada_avancou {
            // A pergunta e o cancelamento (M-74) vêm em gravações seguintes.
            self.segurar_ev_host();
        }
        self.sincronizar_estado_maquina();
        let _ = self.gravar_com(evs, |t| match &saida_guardar {
            Some(s) => t.saida(
                &sessao,
                &chamada,
                s,
                padroes::TETO_SAIDA_GUARDADA_BYTES as usize,
            ),
            None => Ok(()),
        });
        if let Some(ef) = ef_pos {
            let _ = self.tratar_efeito_maquina(ef).await;
        }
        self.verificar_teto_log_turno();
        for p in perguntas_detectadas {
            self.registrar_pergunta_formulario(&p);
        }
        if negada_avancou {
            self.cancelar_turno(contrato::SESSAO_CANCELAMENTO_SEM_RESPOSTA);
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use crate::agentes::Tabela;
    use crate::armazenamento::Armazenamento;
    use crate::caminhos::Pastas;
    use crate::mascara::{MARCA_CREDENCIAL, Mascara};
    use crate::politica::Config;
    use crate::processo::SemIsolamento;
    use crate::segredos::Segredos;

    fn motor_de_teste(nome: &str) -> (PathBuf, Arc<Motor>) {
        let raiz = std::env::temp_dir().join(format!("motor-sessao-{nome}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&raiz);
        let p = Pastas {
            config: raiz.join("c"),
            dados: raiz.join("d"),
            execucao: raiz.join("x"),
        };
        let mascara = Arc::new(Mascara::nova());
        let cfg = Config::carregar(&raiz.join("nao-existe.toml"));
        let segredos = Segredos::novo(&p).expect("segredos");
        let arm = Armazenamento::abrir(&p, mascara.clone(), cfg.clone()).expect("armazenamento");
        let m = Motor::novo(
            p,
            arm,
            mascara,
            cfg,
            Tabela::embutida(),
            segredos,
            [7u8; 32],
            Box::new(SemIsolamento::de(Ok(()))),
        );
        (raiz, m)
    }

    fn sessao_de_teste(m: Arc<Motor>) -> Sessao {
        let d: DadosSessao = serde_json::from_value(json!({
            "sessao": "s-teste", "agente": "claude", "perfil": "p", "tipo_perfil": "chave_api",
            "pasta": "/tmp", "modo": {"classe": "pergunta_sempre", "id": "default"},
            "modelo": null, "esforco": null, "estado": "dormindo", "sessao_acp": null,
            "fila": [], "fila_parada": false, "motivo_espera": null, "turno": null,
            "servidores_ferramentas": [], "carregar_config_pessoal": false,
            "carregar_config_do_projeto": false, "instrucoes": null,
            "ultima_atividade": "2026-11-29T00:00:00.000Z", "contexto": null, "pid": null
        }))
        .expect("dados da sessão");
        let (_tx, rx) = mpsc::unbounded_channel();
        let duravel_rx = m.arm.observar_duravel();
        Sessao {
            m,
            d,
            rx,
            ag: None,
            maquina: None,
            encerrar_por_log_16mib: false,
            ultimo_check_log: None,
            modelo_efetivo_turno: None,
            texto_turno_buf: String::new(),
            texto_pos_ferramenta_buf: String::new(),
            ferramentas_concluidas_turno: 0,
            bloqueio_classificado_turno: false,
            proxima_leitura_uso: None,
            parar_segundo_plano: Vec::new(),
            turno: None,
            perms: HashMap::new(),
            perguntas: HashMap::new(),
            segundo_plano_ate: None,
            segundo_plano_inicio: None,
            negadas: HashSet::new(),
            ferramentas: HashMap::new(),
            saidas: HashMap::new(),
            troca_autorizada: false,
            troca_por_sempre: None,
            modo_incerto: false,
            matar_em: None,
            atividade: Instant::now(),
            aviso_retido: false,
            aviso_vaga: false,
            retidos_disco: Vec::new(),
            perdidos_disco: None,
            reagiu_disco: false,
            observada_ate: None,
            acks_pendentes: VecDeque::new(),
            duravel_rx,
            gravacoes: 0,
            ev_host: None,
            acks_presos: false,
            acks_refazer: None,
            regravar_em: None,
            regravar_espera: padroes::INTERVALO_DISCO_CHEIO,
            mcp_pendente_religar: false,
            religar_mcp_em: None,
            religar_mcp_espera: padroes::ESPERA_INICIAL_RELIGAR_MCP,
        }
    }

    /// Auditoria, blocos 4.1 e 4.2 (CONV-88, CONV-50): com a gravação
    /// falhando (disco cheio), ligar o 2º plano e responder a pergunta não
    /// mudam nada: memória, marca do nó e gravado ficam como antes, e os
    /// eventos desfeitos não ficam retidos para sair quando o disco voltar.
    /// Com o disco de volta, a mesma resposta passa e fica gravada mascarada.
    #[test]
    fn gravacao_que_falha_desfaz_segundo_plano_e_resposta() {
        let (raiz, m) = motor_de_teste("desfazer");
        let mut s = sessao_de_teste(m.clone());

        // Pergunta pendente, como o agente teria pedido, já durável.
        let def = contrato::PerguntaFormulario {
            pergunta: "q-1".into(),
            titulo: "Por quê?".into(),
            descricao: None,
            tipo: contrato::TipoPergunta::TextoLivre,
            opcoes: vec![],
            obrigatoria: true,
            texto_livre_max_chars: None,
        };
        let reg = json!({"pergunta": "q-1", "sessao": "s-teste", "turno": null,
            "estado": "pendente", "vence_ms": agora_ms() + 600_000, "definicao": def});
        m.arm
            .escrever(|t| t.pergunta("q-1", &reg))
            .expect("gravar pergunta");
        m.arm.fechar_lote().expect("fechar lote");
        let vence = Instant::now() + Duration::from_secs(600);
        s.perguntas.insert(
            "q-1".into(),
            PerguntaViva {
                definicao: def,
                turno: None,
                vence,
            },
        );
        let chave = "sk-teste-mascara-0123456789abcdef";
        m.mascara.registrar(chave);
        let resposta =
            json!({"pergunta": "q-1", "texto": format!("ok {chave}"), "quem": {"pessoa": "p"}});

        // Disco cheio: toda escrita falha.
        m.arm.falhar_escritas.store(true, Ordering::SeqCst);
        let r = s.definir_segundo_plano(&json!({"ativo": true, "duracao_s": 600}));
        assert!(r.is_err(), "{r:?}");
        assert!(s.d.segundo_plano.is_none());
        assert!(s.segundo_plano_ate.is_none() && s.segundo_plano_inicio.is_none());
        assert_eq!(m.segundo_plano_ativos(), 0, "a marca do nó ficou ligada");
        assert!(
            s.retidos_disco.is_empty(),
            "o 2º plano desfeito ficou retido"
        );

        let r = s.responder_pergunta(&resposta);
        assert!(r.is_err(), "{r:?}");
        let q = s
            .perguntas
            .get("q-1")
            .expect("a pergunta volta a ficar pendente");
        assert_eq!(q.vence, vence, "o prazo da pergunta não muda");
        assert!(
            s.retidos_disco.is_empty(),
            "a resposta desfeita ficou retida"
        );
        assert_eq!(
            m.arm.pergunta("q-1").expect("ler").expect("registro")["estado"],
            "pendente"
        );

        // Disco de volta: a mesma resposta passa e fica gravada mascarada.
        m.arm.falhar_escritas.store(false, Ordering::SeqCst);
        m.arm.reabrir().expect("reabrir");
        s.responder_pergunta(&resposta).expect("responder");
        assert!(s.perguntas.is_empty());
        let gravado = m.arm.pergunta("q-1").expect("ler").expect("registro");
        assert_eq!(gravado["estado"], "respondida");
        let txt = gravado["resposta"]["texto"].as_str().expect("texto");
        assert!(!txt.contains(chave), "a chave ficou gravada: {txt}");
        assert!(txt.contains(MARCA_CREDENCIAL), "{txt}");

        // E o 2º plano liga normalmente, com o início monotônico.
        s.definir_segundo_plano(&json!({"ativo": true, "duracao_s": 600}))
            .expect("ligar 2º plano");
        assert_eq!(m.segundo_plano_ativos(), 1);
        assert!(s.segundo_plano_inicio.is_some() && s.segundo_plano_ate.is_some());

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    /// ADR-001 (rodada 2): o `PromptFim` com permissão ainda aberta
    /// grava duas vezes (a permissão encerrada e o `turno.fim`). Se a segunda não
    /// entra (disco cheio) e o motor cai ali, o `redb` não pode dizer que o evento
    /// foi tratado: na volta, o anfitrião tem de repetir o `PromptFim`, e não
    /// descartá-lo com o turno ainda aberto (o pedido seria reenviado ao agente).
    #[tokio::test]
    async fn fim_de_turno_so_avanca_o_evento_junto_do_turno_fim() {
        let (raiz, m) = motor_de_teste("fim-de-turno");
        let mut s = sessao_de_teste(m.clone());
        s.d.estado = "esperando_permissao".into();
        s.d.turno = Some("t-1".into());
        s.d.ultimo_ev_host = 4;
        s.turno = Some(TurnoVivo {
            id: "t-1".into(),
            resposta: None,
            pedidos: 1,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        s.perms.insert(
            "p-1".into(),
            PermViva {
                id_rpc: IdPermissao::Anfitriao("ns:1".into()),
                chamada: "c-1".into(),
                opcoes: Vec::new(),
                vence: Instant::now() + Duration::from_secs(600),
                tipo: "outro",
            },
        );
        let pedido =
            json!({"pedido": "p-1", "sessao": "s-teste", "turno": "t-1", "estado": "pendente"});
        s.gravar_com(Vec::new(), |t| t.pedido("p-1", &pedido))
            .expect("estado inicial");
        m.arm.fechar_lote().expect("fechar lote");
        let gravada = |m: &Motor| {
            m.arm
                .sessoes()
                .expect("sessões")
                .into_iter()
                .find(|v| v["sessao"] == "s-teste")
                .expect("sessão gravada")
        };

        // Evento 5 (`PromptFim`): a primeira gravação passa e a segunda não.
        s.ev_host = Some((4, 5));
        s.d.ultimo_ev_host = 5;
        m.arm.passam_antes_de_falhar.store(1, Ordering::SeqCst);
        m.arm.falhar_escritas.store(true, Ordering::SeqCst);
        s.fim_do_turno(Ok(json!({"stopReason": "end_turn"}))).await;
        let g = gravada(&m);
        assert_eq!(g["ultimo_ev_host"], 4, "o evento contou como tratado: {g}");
        assert_eq!(g["turno"], "t-1");
        assert_eq!(
            m.arm.pedido("p-1").expect("ler").expect("pedido")["estado"],
            "turno_cancelado"
        );
        assert!(s.retidos_disco.iter().any(|e| e.nome == "turno.fim"));
        assert_eq!(s.d.ultimo_ev_host, 5);

        // Com o disco de volta, o `turno.fim` e o número entram juntos.
        m.arm.falhar_escritas.store(false, Ordering::SeqCst);
        m.arm.reabrir().expect("reabrir");
        s.gravar(Vec::new()).expect("regravar");
        let g = gravada(&m);
        assert_eq!(g["ultimo_ev_host"], 5);
        assert_eq!(g["turno"], Value::Null);
        assert!(s.retidos_disco.is_empty());

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    /// DeepSeek 1214 #8: com o disco cheio, `sessao.enviar` tira o item da fila
    /// e o `fila.mudou` dele não fica retido para sair quando o disco voltar.
    #[tokio::test]
    async fn enviar_que_nao_grava_nao_deixa_fila_mudou_retido() {
        let (raiz, m) = motor_de_teste("enviar-disco-cheio");
        let mut s = sessao_de_teste(m.clone());
        s.d.estado = "livre".into();

        m.arm.falhar_escritas.store(true, Ordering::SeqCst);
        let r = s
            .enviar(json!({"texto": "oi", "origem": "pessoa"}), None)
            .await;
        assert!(r.is_err(), "{r:?}");
        assert!(s.d.fila.is_empty(), "o item ficou na fila");
        assert!(
            s.retidos_disco.is_empty(),
            "o fila.mudou do item desfeito ficou retido: {:?}",
            s.retidos_disco.iter().map(|e| e.nome).collect::<Vec<_>>()
        );

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    /// DeepSeek 1214 #19: com o disco cheio, o começo do turno não grava e tudo
    /// volta como antes: estado `livre` (não `rodando` sem turno), nada retido
    /// e o `matar_em` do cancelamento do M-72 desarmado.
    #[test]
    fn inicio_de_turno_que_nao_grava_volta_ao_estado_anterior() {
        let (raiz, m) = motor_de_teste("inicio-turno-disco-cheio");
        let mut s = sessao_de_teste(m.clone());
        s.d.estado = "livre".into();
        let item = ItemFila {
            item: "i-1".into(),
            texto: "oi".into(),
            anexos: json!([]),
            origem: "pessoa".into(),
            criado_em: hora_agora(),
            modo: None,
            prioridade: contrato::PrioridadeEnvio::Normal,
        };

        m.arm.falhar_escritas.store(true, Ordering::SeqCst);
        let r = s.gravar_inicio_turno(&item, false, None, None);
        assert!(r.is_err());
        assert_eq!(s.d.estado, "livre");
        assert!(s.turno.is_none() && s.d.turno.is_none() && s.d.turno_prompt.is_none());
        assert!(s.matar_em.is_none(), "o agente cairia sem turno nenhum");
        assert!(
            s.retidos_disco.is_empty(),
            "eventos do turno que não houve ficaram retidos: {:?}",
            s.retidos_disco.iter().map(|e| e.nome).collect::<Vec<_>>()
        );

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[test]
    fn sessao_implementa_condutor_agente() {
        fn exigir<T: CondutorAgente>() {}
        exigir::<Sessao>();
    }

    #[test]
    fn classificar_erro_rpc_acp_opencode_v2_ultra() {
        // Reauth de 7 dias (invalid_grant) e DPoP (invalid_dpop_proof) -> FaltaLogin.
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: -32603,
                mensagem: "OAuth refresh failed: invalid_grant".into(),
                dados: None,
            }),
            Some(ClassificacaoErroRpcAcp::FaltaLogin)
        );
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: -32603,
                mensagem: "Token rejected: invalid_dpop_proof".into(),
                dados: None,
            }),
            Some(ClassificacaoErroRpcAcp::FaltaLogin)
        );
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: acp::ErroRpc::LOGIN_EXIGIDO,
                mensagem: "auth required".into(),
                dados: None,
            }),
            Some(ClassificacaoErroRpcAcp::FaltaLogin)
        );

        // HTTP 402 (esgotamento mensal do piloto Google AI Ultra) -> LimitePlano.
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: -32603,
                mensagem: "Internal error: HTTP 402 — Monthly allowance exhausted".into(),
                dados: None,
            }),
            Some(ClassificacaoErroRpcAcp::LimitePlano {
                tipo: "limitado",
                motivo_parada: "limite_grupo",
                volta_em: None,
            })
        );
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: -32603,
                mensagem: "API error".into(),
                dados: Some(json!({"status": 402})),
            }),
            Some(ClassificacaoErroRpcAcp::LimitePlano {
                tipo: "limitado",
                motivo_parada: "limite_grupo",
                volta_em: None,
            })
        );

        // Limite curto de rajada (1 min, HTTP 429) NÃO marca esgotamento do pool mensal.
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: -32603,
                mensagem: "Google is limiting requests right now. Retrying shortly.".into(),
                dados: None,
            }),
            None
        );

        // Conexão encerrada nunca classifica como falta_login nem limite.
        assert_eq!(
            classificar_erro_rpc_acp(&ErroTurnoRpc {
                codigo: acp::ErroRpc::CONEXAO_ENCERRADA,
                mensagem: "o agente fechou a conexão".into(),
                dados: None,
            }),
            None
        );

        // Erro real de limite de modelo específico (ex.: "You've hit your Fable limit... Switch to another model...").
        let base_dez = time::PrimitiveDateTime::new(
            time::Date::from_calendar_date(2026, time::Month::December, 22).unwrap(),
            time::Time::from_hms(14, 0, 0).unwrap(),
        )
        .assume_utc();
        assert_eq!(
            classificar_erro_rpc_acp_em(
                &ErroTurnoRpc {
                    codigo: -32603,
                    mensagem: "Internal error: You've hit your Fable limit · resets Dec 26, 11pm (UTC). Switch to another model, or manage usage credits at https://claude.ai/settings/usage, to continue.".into(),
                    dados: None,
                },
                base_dez,
            ),
            Some(ClassificacaoErroRpcAcp::LimitePlano {
                tipo: "limitado_modelo",
                motivo_parada: "limite_modelo",
                volta_em: Some("2026-12-26T23:00:00.000Z".into()),
            })
        );

        // Limite geral de conta/plano sem modelo específico permanece "limitado" / "limite_grupo" com volta_em extraído.
        assert_eq!(
            classificar_erro_rpc_acp_em(
                &ErroTurnoRpc {
                    codigo: -32603,
                    mensagem: "You've hit your limit · resets 5pm (UTC).".into(),
                    dados: None,
                },
                base_dez,
            ),
            Some(ClassificacaoErroRpcAcp::LimitePlano {
                tipo: "limitado",
                motivo_parada: "limite_grupo",
                volta_em: Some("2026-12-22T17:00:00.000Z".into()),
            })
        );

        // Limite semanal na virada de ano com ano explícito ("Jan 2, 2027, 9am (UTC)").
        let base_28_dez = time::PrimitiveDateTime::new(
            time::Date::from_calendar_date(2026, time::Month::December, 28).unwrap(),
            time::Time::from_hms(11, 30, 0).unwrap(),
        )
        .assume_utc();
        assert_eq!(
            classificar_erro_rpc_acp_em(
                &ErroTurnoRpc {
                    codigo: -32603,
                    mensagem: "You've hit your weekly limit · resets Jan 2, 2027, 9am (UTC)".into(),
                    dados: None,
                },
                base_28_dez,
            ),
            Some(ClassificacaoErroRpcAcp::LimitePlano {
                tipo: "limitado_semanal",
                motivo_parada: "limite_grupo",
                volta_em: Some("2027-01-02T09:00:00.000Z".into()),
            })
        );
        assert_eq!(
            classificar_erro_rpc_acp_em(
                &ErroTurnoRpc {
                    codigo: -32603,
                    mensagem: "You've hit your 5-hour limit · resets 5pm (UTC)".into(),
                    dados: None,
                },
                base_28_dez,
            ),
            Some(ClassificacaoErroRpcAcp::LimitePlano {
                tipo: "limitado_5h",
                motivo_parada: "limite_grupo",
                volta_em: Some("2026-12-28T17:00:00.000Z".into()),
            })
        );

        // Antigravity -32603 após troca de perfil com HOME isolado: reconhece sessão ACP perdida.
        assert!(erro_sessao_acp_perdida(&ErroTurnoRpc {
            codigo: -32603,
            mensagem: "Failed to read session b74d4682-0000-0000-0000-000000000001; retry, or load it with session/load".into(),
            dados: None,
        }));
        assert!(!erro_sessao_acp_perdida(&ErroTurnoRpc {
            codigo: -32603,
            mensagem: "You've hit your limit · resets 5pm (UTC).".into(),
            dados: None,
        }));
    }

    #[test]
    fn parsear_volta_reset_texto_extrai_data_e_hora_utc() {
        let base = time::PrimitiveDateTime::new(
            time::Date::from_calendar_date(2026, time::Month::December, 22).unwrap(),
            time::Time::from_hms(14, 0, 0).unwrap(),
        )
        .assume_utc();

        assert_eq!(
            parsear_volta_reset_texto(
                "Internal error: You've hit your Fable limit · resets Dec 26, 11pm (UTC). Switch to another model.",
                base,
            ),
            Some("2026-12-26T23:00:00.000Z".into())
        );
        assert_eq!(
            parsear_volta_reset_texto("resets Dec 26, 9am (UTC)", base),
            Some("2026-12-26T09:00:00.000Z".into())
        );
        // Virada de ano (22 dez -> 2 jan do ano seguinte) sem e com ano explícito
        assert_eq!(
            parsear_volta_reset_texto("resets Jan 2, 3:30pm (UTC)", base),
            Some("2027-01-02T15:30:00.000Z".into())
        );
        assert_eq!(
            parsear_volta_reset_texto(
                "You've hit your weekly limit · resets Jan 2, 2027, 9am (UTC)",
                base,
            ),
            Some("2027-01-02T09:00:00.000Z".into())
        );
        // Só horário no mesmo dia vs dia seguinte
        assert_eq!(
            parsear_volta_reset_texto("You've hit your limit · resets 5pm (UTC).", base),
            Some("2026-12-22T17:00:00.000Z".into())
        );
        assert_eq!(
            parsear_volta_reset_texto("You've hit your limit · resets 9am (UTC).", base),
            Some("2026-12-23T09:00:00.000Z".into())
        );
        // Sem fuso UTC explícito não chuta
        assert_eq!(
            parsear_volta_reset_texto("You've hit your limit · resets Dec 26, 11pm.", base),
            None
        );
    }

    #[tokio::test]
    async fn aviso_fable_limit_sem_erro_rpc_emite_limite_modelo_e_para_sessao() {
        let (raiz, m) = motor_de_teste("fable-aviso");
        let mut s = sessao_de_teste(m.clone());
        s.d.estado = "rodando".into();
        s.d.modelo = Some("claude-fable".into());
        s.turno = Some(TurnoVivo {
            id: "t-fable".into(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });

        s.atualizacao(Atualizacao::Pedaco {
            de: "agente",
            texto: "Internal error: You've hit your Fable limit · resets Dec 19, 11pm (UTC). Switch to another model, or manage usage credits at https://claude.ai/settings/usage?from=cc_cli_limit_message, to continue.".into(),
            mensagem: None,
        })
        .await;
        s.fim_do_turno(Ok(json!({ "stopReason": "end_turn" })))
            .await;

        assert_eq!(s.d.estado, "parada_no_limite");
        let (evs, _) = m.arm.eventos_da_sessao("s-teste", 0, 50).unwrap();
        let ev_lim = evs
            .iter()
            .find(|e| e["nome"] == "limite")
            .expect("deve emitir evento limite para Fable em texto isolado");
        assert_eq!(ev_lim["dados"]["tipo"], "limitado_modelo");
        assert_eq!(ev_lim["dados"]["modelo"], "claude-fable");
        assert_eq!(ev_lim["dados"]["fonte"], "erro_turno");

        let ev_est = evs
            .iter()
            .rev()
            .find(|e| e["nome"] == "sessao.estado")
            .expect("deve emitir sessao.estado");
        assert_eq!(ev_est["dados"]["estado"], "parada_no_limite");
        assert_eq!(ev_est["dados"]["motivo"], "limite_modelo");

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[test]
    fn auto_aprova_mcp_orquestrador_somente_leitura() {
        let opcoes = vec![
            acp::Opcao {
                id: "allow".into(),
                nome: "Allow".into(),
                tipo: Some(TipoOpcao::PermitirUmaVez),
            },
            acp::Opcao {
                id: "deny".into(),
                nome: "Deny".into(),
                tipo: Some(TipoOpcao::NegarUmaVez),
            },
        ];
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "mcp_orquestrador_orq_regras",
                r#"{"toolSummary":"Ler regras nucleo do Orquestrador"}"#,
                &opcoes,
            ),
            Some(("allow".into(), "orq_regras".into()))
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "mcp_orquestrador_orq_ideias",
                r#"{"acao":"listar"}"#,
                &opcoes,
            ),
            Some(("allow".into(), "orq_ideias".into()))
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "mcp_orquestrador_orq_mandar",
                "{}",
                &opcoes,
            ),
            None
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "mcp_orquestrador_orq_ideias",
                r#"{"acao":"propor"}"#,
                &opcoes,
            ),
            None
        );
        // Formatos reais capturados no Claude ("orquestrador: orq_regras") e Antigravity ("Run mcp_orquestrador_orq_regras").
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "orquestrador: orq_regras",
                r#"{"toolCall":{"name":"mcp__orquestrador__orq_regras","_meta":{"claudeCode":{"toolName":"mcp__orquestrador__orq_regras"}}}}"#,
                &opcoes,
            ),
            Some(("allow".into(), "orq_regras".into()))
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "Run mcp_orquestrador_orq_regras",
                r#"{"toolCall":{"name":"mcp_orquestrador_orq_regras"}}"#,
                &opcoes,
            ),
            Some(("allow".into(), "orq_regras".into()))
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "Ferramenta MCP",
                r#"{"toolCall":{"name":"mcp__orquestrador__orq_conectores"}}"#,
                &opcoes,
            ),
            Some(("allow".into(), "orq_conectores".into()))
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "orquestrador: orq_proxies",
                r#"{"toolCall":{"rawInput":{"acao":"status"}}}"#,
                &opcoes,
            ),
            Some(("allow".into(), "orq_proxies".into()))
        );
        assert_eq!(
            avaliar_auto_aprovacao_mcp_orquestrador_leitura(
                "orquestrador: orq_proxies",
                r#"{"toolCall":{"rawInput":{"acao":"adicionar"}}}"#,
                &opcoes,
            ),
            None
        );
    }

    #[test]
    fn montar_argumentos_extras_sessao_add_dir_e_sem_permissao() {
        let tab = crate::agentes::Tabela::embutida();
        let ag = tab
            .agentes
            .iter()
            .find(|e| e.sessao.flag_pasta_adicional.is_some())
            .expect("provedor com flag_pasta_adicional na tabela");
        let raiz_pol = PathBuf::from("/srv/corppane/areas/trabalho");
        let outra_pol = PathBuf::from("/srv/corppane/extra");
        let subpasta = raiz_pol.join("produtos/nota-do-afiliado");

        // 1) Em SemPermissao liberado pela política e em subpasta: passa `--add-dir` + flag de bypass.
        let (extras, com_bypass) = montar_argumentos_extras_sessao(
            ag,
            &subpasta,
            &[raiz_pol.clone(), raiz_pol.clone(), outra_pol.clone()],
            ClasseModo::SemPermissao,
            true,
        );
        assert!(com_bypass);
        assert_eq!(
            extras,
            vec![
                "--add-dir",
                "/srv/corppane/areas/trabalho",
                "--add-dir",
                "/srv/corppane/extra",
                "--dangerously-skip-permissions",
            ]
        );

        // 2) Em Automatico: inclui `--add-dir`, mas NUNCA a flag de bypass.
        let (extras_auto, com_bypass_auto) = montar_argumentos_extras_sessao(
            ag,
            &subpasta,
            std::slice::from_ref(&raiz_pol),
            ClasseModo::Automatico,
            true,
        );
        assert!(!com_bypass_auto);
        assert_eq!(
            extras_auto,
            vec!["--add-dir", "/srv/corppane/areas/trabalho"]
        );

        // 3) Sem liberação na política: nunca injeta a flag de bypass mesmo se classe == SemPermissao.
        let (extras_bloq, com_bypass_bloq) = montar_argumentos_extras_sessao(
            ag,
            &subpasta,
            std::slice::from_ref(&raiz_pol),
            ClasseModo::SemPermissao,
            false,
        );
        assert!(!com_bypass_bloq);
        assert_eq!(
            extras_bloq,
            vec!["--add-dir", "/srv/corppane/areas/trabalho"]
        );

        // 4) Quando a sessão abre na própria raiz permitida, não duplica `--add-dir`.
        let (extras_raiz, com_bypass_raiz) = montar_argumentos_extras_sessao(
            ag,
            &raiz_pol,
            std::slice::from_ref(&raiz_pol),
            ClasseModo::Automatico,
            true,
        );
        assert!(!com_bypass_raiz);
        assert!(extras_raiz.is_empty());

        // 5) Agente sem as flags (ex.: claude) não recebe extras.
        let claude = tab.entrada("claude", "0.112.0").expect("claude");
        let (extras_c, com_bypass_c) = montar_argumentos_extras_sessao(
            claude,
            &subpasta,
            &[raiz_pol],
            ClasseModo::SemPermissao,
            true,
        );
        assert!(!com_bypass_c);
        assert!(extras_c.is_empty());
    }

    #[test]
    fn caminho_dentro_da_sessao_ou_politica_libera_irmao_na_raiz_permitida() {
        let base =
            std::env::temp_dir().join(format!("motor-teste-dentro-pol-{}", uuid::Uuid::new_v4()));
        let raiz_permitida = base.join("trabalho");
        let sessao_dir = raiz_permitida.join("produtos/nota-do-afiliado");
        let irmao_dir = raiz_permitida.join("produtos/historico-precos/packages/shared/src");
        let fora_dir = base.join("fora-da-politica");
        std::fs::create_dir_all(&sessao_dir).unwrap();
        std::fs::create_dir_all(&irmao_dir).unwrap();
        std::fs::create_dir_all(&fora_dir).unwrap();

        let arq_sessao = sessao_dir.join("index.ts");
        let arq_irmao = irmao_dir.join("openapi-zod.ts");
        let arq_fora = fora_dir.join("segredo.txt");
        std::fs::write(&arq_sessao, "").unwrap();
        std::fs::write(&arq_irmao, "").unwrap();
        std::fs::write(&arq_fora, "").unwrap();

        let raiz_canon = std::fs::canonicalize(&raiz_permitida).unwrap();
        let sessao_canon = std::fs::canonicalize(&sessao_dir).unwrap();
        let toml_pol = format!(
            "pastas_permitidas = [{:?}]\n",
            raiz_canon.display().to_string()
        );
        let arq_pol = base.join("politica.toml");
        std::fs::write(&arq_pol, toml_pol).unwrap();
        let pol = crate::politica::Politica::carregar_com(&arq_pol, |p| {
            std::fs::read_to_string(p).map_err(|e| e.to_string())
        });
        assert!(pol.valida());

        // Dentro da própria subpasta da sessão.
        assert!(caminho_dentro_da_sessao_ou_politica(
            &sessao_canon,
            &pol,
            &arq_sessao.display().to_string()
        ));
        // Em pasta irmã dentro de `pastas_permitidas` (ex.: historico-precos a partir de nota-do-afiliado).
        assert!(caminho_dentro_da_sessao_ou_politica(
            &sessao_canon,
            &pol,
            &arq_irmao.display().to_string()
        ));
        // Relativo subindo até pasta irmã dentro de `pastas_permitidas`.
        assert!(caminho_dentro_da_sessao_ou_politica(
            &sessao_canon,
            &pol,
            "../historico-precos/packages/shared/src/openapi-zod.ts"
        ));
        // Fora de todas as `pastas_permitidas` continua sendo barrado/marcado fora.
        assert!(!caminho_dentro_da_sessao_ou_politica(
            &sessao_canon,
            &pol,
            &arq_fora.display().to_string()
        ));
        assert!(!caminho_dentro_da_sessao_ou_politica(
            &sessao_canon,
            &pol,
            "../../../fora-da-politica/segredo.txt"
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    type PendentesHostTeste =
        Arc<std::sync::Mutex<HashMap<u64, oneshot::Sender<Result<Value, acp::ErroRpc>>>>>;

    fn agente_anfitriao_teste(
        m: &Motor,
    ) -> (
        AgenteVivo,
        mpsc::UnboundedReceiver<String>,
        PendentesHostTeste,
    ) {
        let (cliente, rx_cli, pendentes) = anfitriao::ClienteAnfitriao::de_teste();
        let (_tx_ev, rx_ev) = mpsc::unbounded_channel();
        let mut entrada = m.tabela.agentes[0].clone();
        entrada.capacidades.injecao_no_turno = true;
        let ag = AgenteVivo {
            transporte: TransporteAgente::Anfitriao {
                cliente,
                rx: rx_ev,
                pid_anfitriao: -1,
                host_ns: "0123456789abcdef0123456789abcdef".into(),
            },
            pid: -1,
            anuncio: acp::Anuncio {
                protocolo: 1,
                agente: json!({"name": "teste", "version": "1.0"}),
                capacidades: json!({}),
                metodos_autenticacao: json!([]),
                carrega_sessao: false,
                retoma_sessao: false,
                instrucoes: false,
                resultado: json!({}),
            },
            entrada,
            modos: vec![acp::Modo {
                id: "default".into(),
                nome: "default".into(),
                descricao: None,
            }],
            opcoes: json!([
                {
                    "id": "model",
                    "name": "Modelo",
                    "type": "select",
                    "category": "model",
                    "currentValue": "m1",
                    "options": [
                        {"value": "m1", "name": "M1"},
                        {"value": "m2", "name": "M2"}
                    ]
                },
                {
                    "id": "effort",
                    "name": "Esforço",
                    "type": "select",
                    "category": "thought_level",
                    "currentValue": "baixo",
                    "options": [
                        {"value": "baixo", "name": "Baixo"},
                        {"value": "alto", "name": "Alto"}
                    ]
                }
            ]),
            modo_inicial: Some("default".into()),
            modo_por_opcao: None,
            com_flag_sem_permissao: false,
            log_sessao: None,
            _repasse: None,
        };
        (ag, rx_cli, pendentes)
    }

    #[tokio::test]
    async fn bf02_trocar_perfil_recusa_com_segundo_plano_interno_ativo() {
        let (raiz, m) = motor_de_teste("bf02");
        let mut s = sessao_de_teste(m.clone());
        s.d.estado = "livre".into();
        s.d.segundo_plano_interno = Some(contrato::EstadoSegundoPlano {
            ativo: true,
            iniciado_em: Some(hora_agora()),
            expira_em: None,
            iniciado_ms: agora_ms(),
            expira_ms: agora_ms() + 60_000,
            teto_s: contrato::TETO_SEGUNDO_PLANO_SEGS,
            motivo: Some("comando_promovido".into()),
            origem: Some("motor".into()),
        });
        let err = s.trocar_perfil(&json!({"perfil": "p2"})).await.unwrap_err();
        assert_eq!(err.codigo, contrato::SESSAO_EM_TURNO.codigo);
        assert_eq!(
            err.detalhes
                .as_ref()
                .and_then(|d| d["segundo_plano_interno"].as_bool()),
            Some(true)
        );
        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn bf03_agente_caiu_com_motivo_revoga_credenciais_e_para_pontes() {
        let (raiz, m) = motor_de_teste("bf03");
        let mut s = sessao_de_teste(m.clone());
        let (ag, rx_cli, _pend) = agente_anfitriao_teste(&m);
        drop(rx_cli);
        s.ag = Some(ag);
        s.d.estado = "livre".into();
        m.marcar_viva_perfil(&s.d.sessao, Some(&s.d.perfil));
        m.credenciais.lock().unwrap().insert(
            (s.d.sessao.clone(), "srv".into()),
            CredFerramentas {
                valor: "seg".into(),
                id: "cid-1".into(),
                url: "https://localhost/mcp".into(),
                ferramentas: vec!["f1".into()],
                expira_ms: agora_ms() + 60_000,
            },
        );

        s.agente_caiu(Some((contrato::AGENTE_MORREU, "encerrado pelo M-74")))
            .await;

        assert!(s.ag.is_none());
        assert_eq!(s.d.estado, "erro");
        assert!(
            m.credenciais.lock().unwrap().is_empty(),
            "credenciais da sessão devem ser limpas mesmo quando motivo = Some"
        );
        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn bf12_e_bf31_entrar_ja_aguarda_confirmacao_e_alinha_situacao() {
        let (raiz, m) = motor_de_teste("bf12-bf31");
        let mut s = sessao_de_teste(m.clone());
        let (ag, mut rx_cli, pendentes) = agente_anfitriao_teste(&m);
        s.ag = Some(ag);
        s.d.estado = "rodando".into();
        s.d.sessao_acp = Some("acp-1".into());
        s.d.turno = Some("t-1".into());
        s.turno = Some(TurnoVivo {
            id: "t-1".into(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });

        // 1. Falha de confirmação no transporte -> retorna erro e não emite sessao.info.
        let p_recusa = pendentes.clone();
        let h_recusa = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_recusa.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Err(acp::ErroRpc {
                codigo: -32002,
                mensagem: "ocupado".into(),
            }));
            rx_cli
        });
        let err = s
            .enviar(
                json!({"texto": "urgente", "origem": "pessoa", "prioridade": "entrar_ja"}),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.codigo, contrato::AGENTE_MORREU.codigo);
        let mut rx_cli = h_recusa.await.unwrap();
        assert!(s.retidos_disco.is_empty());

        // 2. Aceite no transporte -> retorna `situacao: "entregue_agora"` (conjunto fechado do contrato).
        let p_ok = pendentes.clone();
        let h_ok = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_ok.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({"stopReason": "end_turn"})));
            rx_cli
        });
        let res = s
            .enviar(
                json!({"texto": "urgente-ok", "origem": "pessoa", "prioridade": "entrar_ja"}),
                None,
            )
            .await
            .unwrap();
        assert_eq!(res["situacao"], "entregue_agora");
        assert_eq!(res["turno"], "t-1");
        assert_eq!(res["prioridade"], "entrar_ja");
        assert_eq!(res["injetado"], true);
        let _rx_cli = h_ok.await.unwrap();

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn bf13_bf27_fila_editar_tirar_fechar_soltar_definir_e_responder() {
        let (raiz, m) = motor_de_teste("bf13-27");
        let mut s = sessao_de_teste(m.clone());
        let (ag, mut rx_cli, pendentes) = agente_anfitriao_teste(&m);
        s.ag = Some(ag);
        s.d.estado = "livre".into();
        s.d.sessao_acp = Some("acp-1".into());
        s.d.modelo = Some("m1".into());
        s.d.esforco = Some("baixo".into());
        s.d.fila = vec![
            ItemFila {
                item: "i-1".into(),
                texto: "orig-1".into(),
                anexos: json!([]),
                origem: "pessoa".into(),
                criado_em: hora_agora(),
                modo: None,
                prioridade: contrato::PrioridadeEnvio::Normal,
            },
            ItemFila {
                item: "i-2".into(),
                texto: "orig-2".into(),
                anexos: json!([]),
                origem: "pessoa".into(),
                criado_em: hora_agora(),
                modo: None,
                prioridade: contrato::PrioridadeEnvio::Normal,
            },
        ];

        // 1. `sessao.definir`: esforço inválido bloqueia antes de enviar `modelo` ao agente.
        let err_def = s
            .definir(&json!({"modelo": "m2", "esforco": "inexistente"}))
            .await
            .unwrap_err();
        assert_eq!(err_def.codigo, contrato::AGENTE_OPCAO_INDISPONIVEL.codigo);
        assert!(
            rx_cli.try_recv().is_err(),
            "não pode enviar troca de modelo ao agente quando esforço é inválido"
        );
        assert_eq!(s.d.modelo.as_deref(), Some("m1"));

        // 2. `fila.editar` e `fila.tirar`: falhou gravação -> desfaz em memória sem reter fila.mudou.
        m.arm.falhar_escritas.store(true, Ordering::SeqCst);
        assert!(
            s.fila_editar(&json!({"item": "i-1", "texto": "alterado"}), None)
                .is_err()
        );
        assert_eq!(s.d.fila[0].texto, "orig-1");
        assert!(s.retidos_disco.is_empty());

        assert!(s.fila_tirar(&json!({"item": "i-1"}), None).is_err());
        assert_eq!(s.d.fila.len(), 2);
        assert_eq!(s.d.fila[0].item, "i-1");
        assert!(s.retidos_disco.is_empty());

        // 3. `sessao.fechar`: se gravação falhar, mantém agente vivo e sinaliza não sair do loop.
        let (rtx, rrx) = oneshot::channel();
        let encerrar_ator = s.tratar_msg(Msg::Fechar { r: rtx }).await;
        assert!(!encerrar_ator, "ator deve continuar vivo se fechar falhou");
        assert!(rrx.await.unwrap().is_err());
        assert!(s.ag.is_some());
        assert_eq!(s.d.estado, "livre");

        // 4. `responder_permissao`: aguarda retorno do anfitrião antes de gravar `respondida`.
        m.arm.falhar_escritas.store(false, Ordering::SeqCst);
        m.arm.reabrir().unwrap();
        let pedido_ini =
            json!({"pedido": "p-1", "sessao": "s-teste", "turno": "t-1", "estado": "pendente"});
        s.gravar_com(Vec::new(), |t| t.pedido("p-1", &pedido_ini))
            .unwrap();
        s.perms.insert(
            "p-1".into(),
            PermViva {
                id_rpc: IdPermissao::Anfitriao("ns:1".into()),
                chamada: "bash".into(),
                opcoes: vec![acp::Opcao {
                    id: "allow".into(),
                    nome: "Permitir".into(),
                    tipo: Some(TipoOpcao::PermitirUmaVez),
                }],
                vence: Instant::now() + Duration::from_secs(60),
                tipo: "executar",
            },
        );
        let p_err = pendentes.clone();
        let h_err = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_err.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Err(acp::ErroRpc {
                codigo: -32000,
                mensagem: "falha no host".into(),
            }));
            rx_cli
        });
        assert!(
            s.responder("p-1", "allow", json!({"pessoa": "leo"}))
                .await
                .is_err()
        );
        let mut rx_cli = h_err.await.unwrap();
        assert!(s.perms.contains_key("p-1"));
        assert_eq!(m.arm.pedido("p-1").unwrap().unwrap()["estado"], "pendente");

        let p_ok = pendentes.clone();
        let h_ok = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_ok.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({"situacao": "enviada", "ev_id": 1})));
            rx_cli
        });
        let r_ok = s
            .responder("p-1", "allow", json!({"pessoa": "leo"}))
            .await
            .unwrap();
        assert_eq!(r_ok["situacao"], "aceita");
        assert_eq!(
            m.arm.pedido("p-1").unwrap().unwrap()["estado"],
            "respondida"
        );
        let _rx_cli = h_ok.await.unwrap();

        // 5. `fila.soltar` em sessão erro/interrompida com fila vazia limpa `interrompida` e sai de `erro`.
        s.d.fila.clear();
        s.d.estado = "erro".into();
        s.d.interrompida = true;
        s.d.fila_parada = true;
        let (stx, srx) = oneshot::channel();
        let soltar = Msg::FilaSoltar {
            automatico: false,
            r: stx,
        };
        let _ = s.tratar_msg(soltar).await;
        let r_soltar = srx.await.unwrap().unwrap();
        assert_eq!(r_soltar["situacao"], "andando");
        assert!(!s.d.fila_parada);
        assert!(!s.d.interrompida);
        assert_eq!(s.d.estado, "livre");
        assert!(s.d.motivo_espera.is_none());

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn fila_promover_mid_turn_fallback_parada_e_inexistente() {
        let (raiz, m) = motor_de_teste("fila-promover");
        let mut s = sessao_de_teste(m.clone());
        let (ag, mut rx_cli, pendentes) = agente_anfitriao_teste(&m);
        s.ag = Some(ag);
        s.d.sessao_acp = Some("acp-p".into());
        s.d.estado = "rodando".into();
        s.d.turno = Some("t-ativo".into());
        s.turno = Some(TurnoVivo {
            id: "t-ativo".into(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        let mk_item = |id: &str, txt: &str| ItemFila {
            item: id.into(),
            texto: txt.into(),
            anexos: json!([]),
            origem: "pessoa".into(),
            criado_em: hora_agora(),
            modo: None,
            prioridade: contrato::PrioridadeEnvio::Normal,
        };

        // 1. Item inexistente -> FILA_ITEM_NAO_ENCONTRADO.
        let (tx0, rx0) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "nao-existe"}),
                chave: None,
                r: tx0,
            })
            .await;
        assert_eq!(
            rx0.await.unwrap().unwrap_err().codigo,
            contrato::FILA_ITEM_NAO_ENCONTRADO.codigo
        );

        // 2. Turno ativo + suporta_mid_turn (padrão do agente_anfitriao_teste) -> injeta e remove da fila.
        s.d.fila = vec![mk_item("i-1", "primeiro"), mk_item("i-2", "segundo")];
        let p_ok = pendentes.clone();
        let h_ok = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_ok.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({"stopReason": "end_turn"})));
            rx_cli
        });
        let (tx1, rx1) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-2"}),
                chave: None,
                r: tx1,
            })
            .await;
        let r1 = rx1.await.unwrap().unwrap();
        assert_eq!(r1["situacao"], "entregue_agora");
        assert_eq!(r1["item"], "i-2");
        assert_eq!(r1["turno"], "t-ativo");
        assert_eq!(r1["prioridade"], "entrar_ja");
        assert_eq!(r1["injetado"], true);
        assert_eq!(s.d.fila.len(), 1);
        assert_eq!(s.d.fila[0].item, "i-1");
        let mut rx_cli = h_ok.await.unwrap();

        // 3. Turno ativo sem suporte a injeção mid-turn -> fallback `furar_fila` move item #2 para índice 0.
        s.d.fila = vec![mk_item("i-1", "primeiro"), mk_item("i-2", "segundo")];
        if let Some(ag) = s.ag.as_mut() {
            ag.entrada.capacidades.injecao_no_turno = false;
            ag.entrada
                .fatos_medidos
                .remove("aceita_pedido_com_turno_rodando");
        }
        let (tx2, rx2) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-2"}),
                chave: None,
                r: tx2,
            })
            .await;
        let r2 = rx2.await.unwrap().unwrap();
        assert_eq!(r2["situacao"], "na_fila");
        assert_eq!(r2["item"], "i-2");
        assert_eq!(r2["posicao"], 1);
        assert_eq!(r2["prioridade"], "furar_fila");
        assert_eq!(r2["fallback_de"], "entrar_ja");
        assert_eq!(s.d.fila[0].item, "i-2");
        assert_eq!(s.d.fila[0].prioridade, contrato::PrioridadeEnvio::FurarFila);

        // 4. Sessão ociosa com fila parada -> destrava e inicia turno imediatamente com o item escolhido.
        s.turno = None;
        s.d.turno = None;
        s.d.estado = "livre".into();
        s.d.fila_parada = true;
        s.d.fila = vec![mk_item("i-a", "a"), mk_item("i-b", "b")];
        let p_start = pendentes.clone();
        let h_start = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_start.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({"ok": true})));
            rx_cli
        });
        let (tx3, rx3) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-b"}),
                chave: None,
                r: tx3,
            })
            .await;
        let r3 = rx3.await.unwrap().unwrap();
        assert_eq!(r3["situacao"], "entregue_agora");
        assert_eq!(r3["item"], "i-b");
        assert_eq!(r3["prioridade"], "entrar_ja");
        assert!(!s.d.fila_parada);
        assert_eq!(s.d.estado, "rodando");
        assert_eq!(s.d.fila.len(), 1);
        assert_eq!(s.d.fila[0].item, "i-a");
        let _rx_cli = h_start.await.unwrap();

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn fila_promover_usa_steering_trata_prompt_required_e_ignora_fato_m21() {
        let (raiz, m) = motor_de_teste("fila-promover-steering");
        let mut s = sessao_de_teste(m.clone());
        let (mut ag, mut rx_cli, pendentes) = agente_anfitriao_teste(&m);
        ag.entrada.capacidades.injecao_no_turno = false;
        ag.entrada.fatos_medidos.insert(
            "aceita_pedido_com_turno_rodando".into(),
            toml::Value::Boolean(true),
        );
        s.ag = Some(ag);
        s.d.sessao_acp = Some("acp-st".into());
        s.d.estado = "rodando".into();
        s.d.turno = Some("t-ativo".into());
        s.turno = Some(TurnoVivo {
            id: "t-ativo".into(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        let mk_item = |id: &str, txt: &str| ItemFila {
            item: id.into(),
            texto: txt.into(),
            anexos: json!([]),
            origem: "pessoa".into(),
            criado_em: hora_agora(),
            modo: None,
            prioridade: contrato::PrioridadeEnvio::Normal,
        };

        // 1. Apenas `fatos_medidos.aceita_pedido_com_turno_rodando = true` (sem steering nem
        // `capacidades.injecao_no_turno`): NÃO pode disparar `session/prompt` concorrente —
        // cai limpo em `furar_fila` sem travar nem falhar com 502.
        s.d.fila = vec![mk_item("i-1", "primeiro"), mk_item("i-2", "segundo")];
        let (tx_m21, rx_m21) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-2"}),
                chave: None,
                r: tx_m21,
            })
            .await;
        let r_m21 = rx_m21.await.unwrap().unwrap();
        assert_eq!(r_m21["situacao"], "na_fila");
        assert_eq!(r_m21["posicao"], 1);
        assert_eq!(r_m21["prioridade"], "furar_fila");
        assert_eq!(r_m21["fallback_de"], "entrar_ja");
        assert!(
            rx_cli.try_recv().is_err(),
            "fato M-21 sem steering não pode mandar RPC concorrente ao anfitrião"
        );
        assert_eq!(s.d.fila[0].item, "i-2");

        // 2. Com `_meta.steering.supported = true` no `initialize`: envia `_session/steering`
        // via RPC (com `idleBehavior = "promptRequired"`) e remove item ao receber `injected`.
        if let Some(ag) = s.ag.as_mut() {
            ag.anuncio.resultado = json!({
                "protocolVersion": 1,
                "_meta": {"steering": {"supported": true}}
            });
        }
        s.d.fila = vec![mk_item("i-1", "primeiro"), mk_item("i-2", "urgente")];
        let p_inj = pendentes.clone();
        let h_inj = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            assert_eq!(v["tipo"], "rpc");
            assert_eq!(v["metodo"], acp::METODO_STEERING);
            assert_eq!(v["params"]["sessionId"], "acp-st");
            assert_eq!(
                v["params"]["_meta"]["steering"]["idleBehavior"],
                "promptRequired"
            );
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_inj.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({"outcome": "injected"})));
            rx_cli
        });
        let (tx_inj, rx_inj) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-2"}),
                chave: None,
                r: tx_inj,
            })
            .await;
        let r_inj = rx_inj.await.unwrap().unwrap();
        assert_eq!(r_inj["situacao"], "entregue_agora");
        assert_eq!(r_inj["item"], "i-2");
        assert_eq!(r_inj["turno"], "t-ativo");
        assert_eq!(r_inj["prioridade"], "entrar_ja");
        assert_eq!(r_inj["injetado"], true);
        assert_eq!(s.d.fila.len(), 1);
        assert_eq!(s.d.fila[0].item, "i-1");
        let evs_inj: Vec<Value> = m
            .arm
            .eventos_desde(0, 100)
            .unwrap()
            .into_iter()
            .map(|(_, b)| serde_json::from_slice::<Value>(&b).unwrap())
            .collect();
        let ev_ej = evs_inj
            .iter()
            .rev()
            .find(|e| e["nome"] == "sessao.info" && e["dados"]["entrar_ja"]["item"] == "i-2")
            .expect("sessao.info com entrar_ja gravado");
        assert_eq!(ev_ej["dados"]["entrar_ja"]["texto"], "urgente");
        assert_eq!(ev_ej["dados"]["entrar_ja"]["origem"], "pessoa");
        let mut rx_cli = h_inj.await.unwrap();

        // 3. Corrida de fim de turno: `_session/steering` devolve `outcome: "promptRequired"` ->
        // fallback limpo para `furar_fila`, sem erro 502 nem perda/duplicação do item.
        s.d.fila = vec![mk_item("i-a", "a"), mk_item("i-b", "b")];
        let p_pr = pendentes.clone();
        let h_pr = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            assert_eq!(v["metodo"], acp::METODO_STEERING);
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_pr.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({
                "outcome": "promptRequired",
                "reason": "noRunningTurn"
            })));
            rx_cli
        });
        let (tx_pr, rx_pr) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-b"}),
                chave: None,
                r: tx_pr,
            })
            .await;
        let r_pr = rx_pr.await.unwrap().unwrap();
        assert_eq!(r_pr["situacao"], "na_fila");
        assert_eq!(r_pr["item"], "i-b");
        assert_eq!(r_pr["posicao"], 1);
        assert_eq!(r_pr["prioridade"], "furar_fila");
        assert_eq!(r_pr["fallback_de"], "entrar_ja");
        assert_eq!(s.d.fila.len(), 2);
        assert_eq!(s.d.fila[0].item, "i-b");
        let mut rx_cli = h_pr.await.unwrap();

        // 4. `-32601` (método desconhecido) em `_session/steering` -> fallback limpo para `furar_fila`.
        let p_nf = pendentes.clone();
        let h_nf = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_nf.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Err(acp::ErroRpc {
                codigo: -32601,
                mensagem: "Method not found".into(),
            }));
            rx_cli
        });
        let (tx_nf, rx_nf) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-a"}),
                chave: None,
                r: tx_nf,
            })
            .await;
        let r_nf = rx_nf.await.unwrap().unwrap();
        assert_eq!(r_nf["situacao"], "na_fila");
        assert_eq!(r_nf["item"], "i-a");
        assert_eq!(r_nf["posicao"], 1);
        assert_eq!(r_nf["fallback_de"], "entrar_ja");
        assert_eq!(s.d.fila[0].item, "i-a");
        let mut rx_cli = h_nf.await.unwrap();

        // 5. `sessao.enviar` com `prioridade: "entrar_ja"` quando `_session/steering` devolve
        // `outcome: "promptRequired"` -> fallback limpo para `furar_fila`, sem erro.
        let p_env = pendentes.clone();
        let h_env = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            assert_eq!(v["metodo"], acp::METODO_STEERING);
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_env.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({
                "outcome": "promptRequired",
                "reason": "noRunningTurn"
            })));
            rx_cli
        });
        let (tx_env, rx_env) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::Enviar {
                dados: json!({"texto": "envio-corrida", "origem": "pessoa", "prioridade": "entrar_ja"}),
                chave: None,
                r: tx_env,
            })
            .await;
        let r_env = rx_env.await.unwrap().unwrap();
        assert_eq!(r_env["situacao"], "na_fila");
        assert_eq!(r_env["prioridade"], "furar_fila");
        assert_eq!(r_env["fallback_de"], "entrar_ja");
        let mut rx_cli = h_env.await.unwrap();

        // 6. `sessao.enviar` com `origem: "colega"` e `prioridade: "entrar_ja"` (retorno de chat)
        //    injeta via `_session/steering` preservando o prefixo de origem e grava o texto em `sessao.info`.
        let p_col = pendentes.clone();
        let h_col = tokio::spawn(async move {
            let txt = rx_cli.recv().await.unwrap();
            let v: Value = serde_json::from_str(&txt).unwrap();
            assert_eq!(v["metodo"], acp::METODO_STEERING);
            assert_eq!(v["params"]["_meta"]["origem"], "colega");
            assert_eq!(v["params"]["_meta"]["prioridade"], "entrar_ja");
            let blocos = v["params"]["prompt"].as_array().unwrap();
            assert!(
                blocos[0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("[origem: colega. Não é palavra de uma pessoa.]"),
                "prefixo de colega obrigatório: {blocos:?}"
            );
            assert_eq!(blocos[1]["text"], "[RETORNO de filha] pronto");
            let req_id = v["req_id"].as_u64().unwrap();
            let tx = p_col.lock().unwrap().remove(&req_id).unwrap();
            let _ = tx.send(Ok(json!({"outcome": "injected"})));
            rx_cli
        });
        let (tx_col, rx_col) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::Enviar {
                dados: json!({"texto": "[RETORNO de filha] pronto", "origem": "colega", "prioridade": "entrar_ja"}),
                chave: None,
                r: tx_col,
            })
            .await;
        let r_col = rx_col.await.unwrap().unwrap();
        assert_eq!(r_col["situacao"], "entregue_agora");
        assert_eq!(r_col["prioridade"], "entrar_ja");
        assert_eq!(r_col["injetado"], true);
        let item_col = r_col["item"].as_str().unwrap().to_owned();
        let evs_col: Vec<Value> = m
            .arm
            .eventos_desde(0, 200)
            .unwrap()
            .into_iter()
            .map(|(_, b)| serde_json::from_slice::<Value>(&b).unwrap())
            .collect();
        let ev_col = evs_col
            .iter()
            .rev()
            .find(|e| e["nome"] == "sessao.info" && e["dados"]["entrar_ja"]["item"] == item_col)
            .expect("sessao.info entrar_ja do retorno");
        assert_eq!(ev_col["dados"]["entrar_ja"]["origem"], "colega");
        assert_eq!(
            ev_col["dados"]["entrar_ja"]["texto"],
            "[RETORNO de filha] pronto"
        );
        let _rx_cli = h_col.await.unwrap();

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn fila_promover_separa_passar_pra_primeiro_de_interromper_e_enviar_agora() {
        let (raiz, m) = motor_de_teste("fila-promover-interromper");
        let mut s = sessao_de_teste(m.clone());
        let (mut ag, mut rx_cli, _pendentes) = agente_anfitriao_teste(&m);
        ag.entrada.capacidades.injecao_no_turno = false;
        s.ag = Some(ag);
        s.d.sessao_acp = Some("acp-int".into());
        s.d.estado = "rodando".into();
        s.d.turno = Some("t-ativo".into());
        s.turno = Some(TurnoVivo {
            id: "t-ativo".into(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        let mk_item = |id: &str, txt: &str| ItemFila {
            item: id.into(),
            texto: txt.into(),
            anexos: json!([]),
            origem: "pessoa".into(),
            criado_em: hora_agora(),
            modo: None,
            prioridade: contrato::PrioridadeEnvio::Normal,
        };

        // 1. `apenas_fila: true` ("Passar pra 1º"): só move para posição 1 sem cancelar turno
        //    nem soltar uma fila pausada.
        s.d.parar_fila(parada::PESSOA);
        s.d.fila = vec![mk_item("i-1", "primeiro"), mk_item("i-2", "segundo")];
        let (tx_sub, rx_sub) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-2", "apenas_fila": true}),
                chave: None,
                r: tx_sub,
            })
            .await;
        let r_sub = rx_sub.await.unwrap().unwrap();
        assert_eq!(r_sub["situacao"], "na_fila");
        assert_eq!(r_sub["posicao"], 1);
        assert_eq!(r_sub["prioridade"], "furar_fila");
        assert_eq!(r_sub.get("interrompeu"), None);
        assert!(s.d.fila_parada, "Passar pra 1º não solta fila pausada");
        assert_eq!(s.d.fila[0].item, "i-2");
        assert_eq!(s.d.fila[1].item, "i-1");
        assert!(!s.turno.as_ref().unwrap().cancelado, "Passar pra 1º não cancela o turno ativo");
        assert!(rx_cli.try_recv().is_err(), "Passar pra 1º não envia cancelamento ao agente");

        // 2. `interromper: true` ("Enviar agora"): move para 1º, solta a fila mantendo o resto intacto e cancela o turno ativo.
        let (tx_int, rx_int) = oneshot::channel();
        let _ = s
            .tratar_msg(Msg::FilaPromover {
                dados: json!({"item": "i-1", "interromper": true}),
                chave: None,
                r: tx_int,
            })
            .await;
        let r_int = rx_int.await.unwrap().unwrap();
        assert_eq!(r_int["situacao"], "na_fila");
        assert_eq!(r_int["item"], "i-1");
        assert_eq!(r_int["posicao"], 1);
        assert_eq!(r_int["prioridade"], "entrar_ja");
        assert_eq!(r_int["interrompeu"], true);
        assert!(!s.d.fila_parada, "fila permanece solta para disparar o item 1 logo após o cancelamento");
        assert_eq!(s.d.fila.len(), 2);
        assert_eq!(s.d.fila[0].item, "i-1");
        assert_eq!(s.d.fila[1].item, "i-2");
        assert!(s.turno.as_ref().unwrap().cancelado, "Enviar agora cancela o turno ativo");
        let cmd_cancel = rx_cli.try_recv().expect("enviou cancelamento ao anfitrião");
        let v_cancel: Value = serde_json::from_str(&cmd_cancel).unwrap();
        assert_eq!(v_cancel["tipo"], "cancelar");
        assert_eq!(v_cancel["sessao_acp"], "acp-int");

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn m74_falhou_com_diff_nao_dispara_chamada_negada_avancou_mas_rodando_sim() {
        let (raiz, m) = motor_de_teste("m74-diff");
        let mut s = sessao_de_teste(m.clone());
        s.d.estado = "rodando".into();
        s.turno = Some(TurnoVivo {
            id: "t-m74".into(),
            resposta: None,
            pedidos: 0,
            aviso_teto: false,
            cancelado: false,
            parar: Vec::new(),
        });
        s.negadas.insert("c-falhou".into());
        s.negadas.insert("c-rodando".into());

        // Chamada negada que termina em `falhou` trazendo Diff (ex.: timeout/cancelamento tardio)
        // não deve disparar `sessao.chamada_negada_avancou` nem cancelar o turno.
        s.ferramenta(acp::Ferramenta {
            chamada: "c-falhou".into(),
            nova: false,
            titulo: Some("Editar arquivo".into()),
            tipo: Some("editar"),
            estado: Some("falhou"),
            locais: Vec::new(),
            conteudo: Some(vec![acp::Conteudo::Diff {
                caminho: "src/a.ts".into(),
                antigo: Some("a".into()),
                novo: "b".into(),
            }]),
        })
        .await;
        assert!(
            !s.turno.as_ref().unwrap().cancelado,
            "estado=falhou com Diff não deve cancelar o turno por M-74"
        );
        let (evs_antes, _) = m.arm.eventos_da_sessao("s-teste", 0, 50).unwrap();
        assert!(
            !evs_antes.iter().any(|e| e
                .get("dados")
                .and_then(|d| d.get("codigo"))
                .and_then(Value::as_str)
                == Some(contrato::SESSAO_CHAMADA_NEGADA_AVANCOU.codigo)),
            "não deve emitir sessao.chamada_negada_avancou em falha"
        );

        // Quando a chamada negada avança de verdade (`rodando` com Diff), M-74 dispara normalmente.
        s.ferramenta(acp::Ferramenta {
            chamada: "c-rodando".into(),
            nova: false,
            titulo: Some("Editar arquivo".into()),
            tipo: Some("editar"),
            estado: Some("rodando"),
            locais: Vec::new(),
            conteudo: Some(vec![acp::Conteudo::Diff {
                caminho: "src/b.ts".into(),
                antigo: Some("a".into()),
                novo: "b".into(),
            }]),
        })
        .await;
        assert!(
            s.turno.as_ref().unwrap().cancelado,
            "estado=rodando após negação deve cancelar o turno por M-74"
        );
        let (evs_depois, _) = m.arm.eventos_da_sessao("s-teste", 0, 50).unwrap();
        assert!(
            evs_depois.iter().any(|e| e
                .get("dados")
                .and_then(|d| d.get("codigo"))
                .and_then(Value::as_str)
                == Some(contrato::SESSAO_CHAMADA_NEGADA_AVANCOU.codigo)),
            "deve emitir sessao.chamada_negada_avancou quando avança de verdade"
        );

        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    #[tokio::test]
    async fn sondar_prazo_fica_abaixo_do_servidor_e_encerra_agente_travado() {
        assert!(
            PRAZO_SONDAR_INICIALIZAR < Duration::from_secs(30),
            "prazo do initialize na sondagem deve ter folga abaixo dos 30 s do servidor"
        );
        let (raiz, m) = motor_de_teste("sondar-prazo");
        let mut tabela = Tabela::embutida();
        let entrada = tabela
            .agentes
            .iter_mut()
            .find(|e| e.id == "claude")
            .expect("entrada claude na tabela embutida");
        entrada.executavel = "/bin/sleep".into();
        entrada.argumentos = vec!["10".into()];
        entrada.sha256_binario = None;
        let p = Pastas {
            config: raiz.join("c2"),
            dados: raiz.join("d2"),
            execucao: raiz.join("x2"),
        };
        let mascara = Arc::new(Mascara::nova());
        let cfg = Config::carregar(&raiz.join("nao-existe.toml"));
        let segredos = Segredos::novo(&p).expect("segredos");
        let arm = Armazenamento::abrir(&p, mascara.clone(), cfg.clone()).expect("armazenamento");
        let m_lento = Motor::novo(
            p,
            arm,
            mascara,
            cfg,
            tabela,
            segredos,
            [7u8; 32],
            Box::new(SemIsolamento::de(Ok(()))),
        );
        let ini = Instant::now();
        let err = sondar_com_prazo(
            m_lento,
            &json!({"agente": "claude"}),
            Duration::from_millis(150),
        )
        .await
        .expect_err("agente travado no initialize deve falhar no prazo");
        assert_eq!(err.codigo, contrato::AGENTE_FALHOU_AO_INICIAR.codigo);
        assert!(
            ini.elapsed() < Duration::from_secs(3),
            "sondar não deve ficar preso além do prazo curto ({:?})",
            ini.elapsed()
        );
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    /// P-2: o motivo da parada só troca por um mais forte, e a fila parada sem
    /// motivo (sessão gravada antes do campo) vale como parada de propósito.
    #[tokio::test]
    async fn p2_motivo_da_parada_so_troca_por_um_mais_forte() {
        let (raiz, m) = motor_de_teste("p2-motivo");
        let mut s = sessao_de_teste(m.clone());
        // Sessão antiga: parada sem motivo. A queda não a reclassifica.
        s.d.fila_parada = true;
        s.d.parar_fila(parada::QUEDA);
        s.d.parar_fila(parada::ANFITRIAO_VIVO);
        assert!(s.d.fila_parada);
        assert_eq!(s.d.fila_parada_por, None);
        assert!(!s.d.fila_parada_por_queda());
        let v = serde_json::to_value(&s.d).unwrap();
        assert!(v.get("fila_parada_por").is_none(), "{v}");
        let f = fila_para_contrato(&v);
        assert_eq!(f["parada"], true);
        assert!(f.get("parada_por").is_none(), "{f}");
        // A pessoa para: o motivo passa a ser dela, e nada mais fraco o troca
        // (Parar que o agente não obedece vira queda pelo M-74).
        s.d.parar_fila(parada::PESSOA);
        s.d.parar_fila(parada::QUEDA);
        s.d.parar_fila(parada::ANFITRIAO_VIVO);
        s.d.parar_fila(parada::LACO);
        assert_eq!(s.d.fila_parada_por.as_deref(), Some(parada::PESSOA));
        assert!(!s.d.fila_parada_por_queda());
        s.d.soltar_fila();
        assert!(!s.d.fila_parada);
        assert_eq!(s.d.fila_parada_por, None);
        // Queda numa fila solta: é queda, e vai no contrato.
        s.d.parar_fila(parada::QUEDA);
        assert!(s.d.fila_parada_por_queda());
        let v = serde_json::to_value(&s.d).unwrap();
        assert_eq!(v["fila_parada_por"], "queda");
        assert_eq!(fila_para_contrato(&v)["parada_por"], "queda");
        // Do mais fraco ao mais forte, cada um troca o anterior; a volta não.
        s.d.parar_fila(parada::ANFITRIAO_VIVO);
        assert_eq!(s.d.fila_parada_por.as_deref(), Some(parada::ANFITRIAO_VIVO));
        s.d.parar_fila(parada::QUEDA);
        assert_eq!(s.d.fila_parada_por.as_deref(), Some(parada::ANFITRIAO_VIVO));
        s.d.parar_fila(parada::LACO);
        assert_eq!(s.d.fila_parada_por.as_deref(), Some(parada::LACO));
        s.d.parar_fila(parada::ANFITRIAO_VIVO);
        assert_eq!(s.d.fila_parada_por.as_deref(), Some(parada::LACO));
        assert!(!s.d.fila_parada_por_queda());
        // Fila solta não leva motivo ao contrato, mesmo com resto no registro.
        let mut v = serde_json::to_value(&s.d).unwrap();
        v["fila_parada"] = json!(false);
        assert!(fila_para_contrato(&v).get("parada_por").is_none());
        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    /// P-2: o `sessao.enviar` que não entra (fila cheia) não solta a fila
    /// parada por queda; o que entra solta, e a parada de propósito fica.
    #[tokio::test]
    async fn p2_pedido_recusado_nao_solta_a_fila_parada_por_queda() {
        let (raiz, m) = motor_de_teste("p2-recusado");
        let mut s = sessao_de_teste(m.clone());
        let mk_item = |i: usize| ItemFila {
            item: format!("i-{i}"),
            texto: format!("pedido {i}"),
            anexos: json!([]),
            origem: "colega".into(),
            criado_em: hora_agora(),
            modo: None,
            prioridade: contrato::PrioridadeEnvio::Normal,
        };
        s.d.estado = "erro".into();
        s.d.fila = (0..padroes::TETO_FILA_SESSAO).map(mk_item).collect();
        s.d.parar_fila(parada::QUEDA);
        s.d.motivo_espera = Some("parada".into());
        let pedido = json!({"texto": "mais um", "origem": "colega"});
        let e = s.enviar(pedido.clone(), None).await.unwrap_err();
        assert_eq!(e.codigo, contrato::FILA_CHEIA.codigo);
        assert!(s.d.fila_parada_por_queda(), "pedido recusado soltou a fila");
        assert_eq!(s.d.motivo_espera.as_deref(), Some("parada"));
        assert_eq!(s.d.fila.len(), padroes::TETO_FILA_SESSAO);

        // Com vaga, o mesmo pedido entra e a fila fica solta.
        s.d.fila.truncate(1);
        let r = s.enviar(pedido.clone(), None).await.unwrap();
        assert_eq!(r["situacao"], "na_fila", "{r}");
        assert_eq!(r["posicao"], 2, "{r}");
        assert!(r.get("motivo_espera").is_none(), "{r}");
        assert!(!s.d.fila_parada);
        assert_eq!(s.d.fila_parada_por, None);

        // Parada de propósito (pessoa, freio contra laço, anfitrião vivo,
        // sessão antiga sem motivo): o pedido entra e a fila continua parada.
        for motivo in [
            Some(parada::PESSOA),
            Some(parada::LACO),
            Some(parada::ANFITRIAO_VIVO),
            None,
        ] {
            s.d.soltar_fila();
            s.d.fila.truncate(1);
            match motivo {
                Some(mo) => s.d.parar_fila(mo),
                None => s.d.fila_parada = true,
            }
            let r = s.enviar(pedido.clone(), None).await.unwrap();
            assert_eq!(r["situacao"], "na_fila", "{motivo:?}: {r}");
            assert_eq!(r["motivo_espera"], "parada", "{motivo:?}: {r}");
            assert!(s.d.fila_parada, "{motivo:?}");
            assert_eq!(s.d.fila_parada_por.as_deref(), motivo);
        }

        // Limite da conta: a queda marcada não fura a espera.
        s.d.soltar_fila();
        s.d.fila.truncate(1);
        s.d.parar_fila(parada::QUEDA);
        s.d.estado = "parada_no_limite".into();
        let r = s.enviar(pedido, None).await.unwrap();
        assert_eq!(r["situacao"], "na_fila", "{r}");
        assert!(s.d.fila_parada_por_queda(), "o limite da conta foi furado");
        assert_eq!(s.d.estado, "parada_no_limite");
        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }

    async fn soltar_de_teste(s: &mut Sessao, automatico: bool) -> Value {
        let (tx, rx) = oneshot::channel();
        let _ = s.tratar_msg(Msg::FilaSoltar { automatico, r: tx }).await;
        rx.await.unwrap().unwrap()
    }

    /// P-2: o `fila.soltar` que o serviço manda por conta própria (troca de
    /// conta, fim da espera do limite) tira a sessão do limite, mas não desfaz
    /// a parada de propósito nem acorda agente. O da pessoa solta tudo, e a
    /// parada por queda sai com qualquer um dos dois.
    #[tokio::test]
    async fn p2_fila_soltar_automatico_nao_desfaz_parada_de_proposito() {
        let (raiz, m) = motor_de_teste("p2-soltar-auto");
        let mut s = sessao_de_teste(m.clone());
        for motivo in [
            Some(parada::PESSOA),
            Some(parada::LACO),
            Some(parada::ANFITRIAO_VIVO),
            None,
        ] {
            s.d.soltar_fila();
            match motivo {
                Some(mo) => s.d.parar_fila(mo),
                None => s.d.fila_parada = true,
            }
            s.d.estado = "parada_no_limite".into();
            let r = soltar_de_teste(&mut s, true).await;
            assert_eq!(r["situacao"], "parada", "{motivo:?}: {r}");
            assert_eq!(r["itens"], 0, "{motivo:?}: {r}");
            match motivo {
                Some(mo) => assert_eq!(r["parada_por"], mo, "{r}"),
                None => assert!(r.get("parada_por").is_none(), "{r}"),
            }
            assert!(
                s.d.fila_parada,
                "{motivo:?}: o soltar automático desfez a parada"
            );
            assert_eq!(s.d.fila_parada_por.as_deref(), motivo);
            // O limite passou: a sessão sai dele, e a fila segue parada.
            assert_eq!(s.d.estado, "dormindo", "{motivo:?}");

            // A pessoa solta pela tela: aí a parada sai.
            let r = soltar_de_teste(&mut s, false).await;
            assert_eq!(r["situacao"], "andando", "{motivo:?}: {r}");
            assert!(!s.d.fila_parada, "{motivo:?}");
            assert_eq!(s.d.fila_parada_por, None);
        }

        // Sessão interrompida, parada pela pessoa, fila vazia: o soltar
        // automático não limpa `interrompida` nem tira a sessão de `erro`.
        s.d.parar_fila(parada::PESSOA);
        s.d.estado = "erro".into();
        s.d.interrompida = true;
        let r = soltar_de_teste(&mut s, true).await;
        assert_eq!(r["situacao"], "parada", "{r}");
        assert_eq!(r["parada_por"], "pessoa", "{r}");
        assert!(
            s.d.interrompida,
            "o soltar automático retomou a sessão parada"
        );
        assert_eq!(s.d.estado, "erro");
        assert_eq!(s.d.fila_parada_por.as_deref(), Some(parada::PESSOA));

        // A parada por queda sai com o soltar automático, como sempre saiu.
        s.d.interrompida = false;
        s.d.soltar_fila();
        s.d.parar_fila(parada::QUEDA);
        s.d.estado = "parada_no_limite".into();
        let r = soltar_de_teste(&mut s, true).await;
        assert_eq!(r["situacao"], "andando", "{r}");
        assert!(r.get("parada_por").is_none(), "{r}");
        assert!(!s.d.fila_parada);
        assert_eq!(s.d.fila_parada_por, None);
        assert_eq!(s.d.estado, "dormindo");

        // Fila que não estava parada: o automático responde como o da pessoa.
        s.d.estado = "parada_no_limite".into();
        let r = soltar_de_teste(&mut s, true).await;
        assert_eq!(r["situacao"], "andando", "{r}");
        assert!(!s.d.fila_parada);
        assert_eq!(s.d.estado, "dormindo");
        drop(s);
        drop(m);
        let _ = std::fs::remove_dir_all(raiz);
    }
}
