//! Domínio puro complementar do Caderno 6 v1.5 (`C6-23`, `C6-25`, `C6-27`, `C6-28`):
//! - Espera por Computador / Nó Pareado (`C6-23`, `PC-10` + isolamento estrito `A7`, prazo
//!   `12..=72 h`, deduplicação idempotente por `(conversa_id, no_id)`, transições puras
//!   fail-closed sob recuo de relógio e histórico com teto LRU `O(1)` amortizado);
//! - Importador idempotente (`C6-25`: rotinas `.md`, scripts `crontab`, agendados e referências
//!   de chaves com `deny_unknown_fields`, zero segredos em claro e `0` duplicidade em `2x`);
//! - Máquina pura da virada gradual em 4 lotes `N6` (`C6-27`, `P1`/`P9`) com invariante
//!   verificada de zero disparo duplicado e rollback atômico por lote;
//! - Validador de limpeza de wrappers transitórios `P14` (`C6-28`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt;

use nucleo_fundacao::Recusa;
use nucleo_fundacao::cron::cron_valido;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::c6::avisos::{GravidadeAviso, validar_rota_destino};
use crate::c6::execucao::{
    EntradaScriptC6, EstadoAprovacaoScript, ModoExecScript, validar_teto_min,
};
use crate::c6::fontes_e_bastidores::{
    DonoMotor, EscopoAcesso, EstadoConta, FonteAgenda, INTERVALO_MAX_AGENDADO,
    INTERVALO_MIN_AGENDADO, PapelGlobal, QuandoAgenda, garantir_sem_m73_nem_controle,
    parsear_rotina_md, sha256_hex, validar_fuso_iana, validar_identificador_simples,
    validar_nome_agenda, validar_padrao_evento_agenda, validar_pasta_relativa,
    validar_quando_geral, validar_slug_agenda,
};
use crate::c6::redacao::{
    RedatorSegredos, detectar_sinais_m73, remover_controles_e_ansi, truncar_utf8_chars,
};

/// Prazo padrão, mínimo e máximo de espera por computador/nó (`PC-10`, `C6-23.1`).
pub const PRAZO_ESPERA_NO_PADRAO_HORAS: u16 = 12;
pub const PRAZO_ESPERA_NO_MIN_HORAS: u16 = 12;
pub const PRAZO_ESPERA_NO_MAX_HORAS: u16 = 72;
pub const PRAZO_ESPERA_NO_MIN_S: i64 = 12 * 3_600;
pub const PRAZO_ESPERA_NO_MAX_S: i64 = 72 * 3_600;

/// Limites de `agenda_esperas_no` (`C6-23.1`).
pub const MAX_MOTIVO_ESPERA_NO_CHARS: usize = 500;
pub const MAX_ESPERAS_NO_ATIVAS_POR_PESSOA: usize = 20;
pub const CAPACIDADE_PADRAO_HISTORICO_ESPERAS_LRU: usize = 2_048;

/// Limites defensivos do importador (`C6-25`).
pub const MAX_JSON_IMPORTACAO_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ITENS_LOTE_IMPORTACAO: usize = 2_000;
pub const MAX_ORIGEM_CHAVE_BYTES: usize = 160;

/// Janela contínua de estabilização do Lote 4 na virada `N6` (`7 dias`, `C6-27.1`).
pub const JANELA_ESTABILIZACAO_N6_S: i64 = 7 * 86_400;

// =============================================================================
// Erro tipado e wrapper redigido
// =============================================================================

/// Erro determinístico do domínio de esperas por nó, importação e virada `N6`/`P14`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroEsperaViradaC6 {
    pub codigo: String,
    pub mensagem: String,
    pub status_http: u16,
}

impl ErroEsperaViradaC6 {
    pub fn invalido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 400,
        }
    }

    pub fn proibido(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 403,
        }
    }

    pub fn somente_apps() -> Self {
        Self::proibido(
            "acesso.somente_apps",
            "Conta em modo somente apps não possui acesso a esta operação.",
        )
    }

    pub fn isolamento_no_a7() -> Self {
        // Mensagem propositalmente neutra: nunca vaza existência, titular ou estado de nó alheio.
        Self::proibido(
            "no.isolamento_usuario_so",
            "Nó indisponível ou não autorizado para o titular.",
        )
    }

    pub fn nao_encontrado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 404,
        }
    }

    pub fn conflito(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 409,
        }
    }

    pub fn muito_grande(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 413,
        }
    }

    pub fn limitado(codigo: impl Into<String>, mensagem: impl Into<String>) -> Self {
        Self {
            codigo: codigo.into(),
            mensagem: mensagem.into(),
            status_http: 429,
        }
    }
}

impl fmt::Display for ErroEsperaViradaC6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (HTTP {}): {}",
            self.codigo, self.status_http, self.mensagem
        )
    }
}

impl Error for ErroEsperaViradaC6 {}

impl From<ErroEsperaViradaC6> for Recusa {
    fn from(erro: ErroEsperaViradaC6) -> Self {
        match erro.status_http {
            403 => Recusa::proibido(erro.mensagem),
            404 => Recusa::nao_encontrado(erro.mensagem),
            409 => Recusa::conflito(erro.mensagem),
            _ => Recusa::entrada_invalida(erro.mensagem),
        }
    }
}

/// Envelope de token ou material sensível com `Zeroizing` e `Debug` sempre `[REDACTED]` (`C6-32`).
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoRedigido(Zeroizing<String>);

impl SegredoRedigido {
    pub fn novo(valor: impl Into<String>) -> Self {
        Self(Zeroizing::new(valor.into()))
    }

    pub fn expor_para_verificacao(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SegredoRedigido {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SegredoRedigido([REDACTED])")
    }
}

// =============================================================================
// C6-23 — Espera por Computador / Nó Pareado (`PC-10` + isolamento `A7`)
// =============================================================================

/// Estado da espera por nó pareado (`C6-23`, `C6-24`, `C6-29`: `agenda_esperas_no`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoEsperaNo {
    #[serde(rename = "aguardando")]
    Aberta,
    #[serde(rename = "acordada")]
    Retomada,
    Expirada,
    #[serde(rename = "cancelada_manual")]
    Cancelada,
    SeguiuSemNo,
    SuspensaConta,
}

impl EstadoEsperaNo {
    /// Mapeamento 1:1 para o valor SQL de `agenda_esperas_no.estado`.
    pub const fn estado_sql(self) -> &'static str {
        match self {
            Self::Aberta => "aguardando",
            Self::Retomada => "acordada",
            Self::Expirada => "expirada",
            Self::Cancelada => "cancelada_manual",
            Self::SeguiuSemNo => "seguiu_sem_no",
            Self::SuspensaConta => "suspensa_conta",
        }
    }

    pub const fn esta_aberta(self) -> bool {
        matches!(self, Self::Aberta)
    }

    pub const fn eh_terminal(self) -> bool {
        matches!(
            self,
            Self::Retomada | Self::Expirada | Self::Cancelada | Self::SeguiuSemNo
        )
    }
}

/// Motivo de cancelamento de uma espera por nó (`C6-23.3`, `C6-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoCancelamentoEsperaNo {
    AcaoTitular,
    RebaixamentoSoApps,
    DespareamentoOuRevogacaoNo,
    SuspensaoConta,
}

/// Titular avaliado nas operações de `PC-10` + `A7`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TitularEsperaNo {
    pub pessoa: String,
    pub papel: PapelGlobal,
    pub estado_conta: EstadoConta,
    pub escopo_acesso: EscopoAcesso,
    pub usuario_so: Option<String>,
}

/// Metadados de um nó pareado consultado pelo motor puro (`nos_usuarios_so` + `nos_autorizados_so`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoPareadoInfo {
    pub no_id: String,
    pub dono_pessoa: String,
    pub usuario_so_fixado: String,
    pub autorizados_mesmo_usuario_so: BTreeSet<String>,
    pub conectado: bool,
    pub revogado: bool,
}

/// Pedido validado para criar uma espera por nó (`POST /api/v1/agenda/esperas/no` ou MCP `esperar_no`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolicitacaoEsperaNo {
    #[serde(default)]
    pub conversa_id: Option<String>,
    #[serde(default)]
    pub item_id: Option<String>,
    pub no_id: String,
    pub motivo: String,
    #[serde(default)]
    pub prazo_horas: Option<u16>,
}

/// Registro completo de uma espera por computador/nó (`C6-23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsperaNo {
    pub espera_id: String,
    pub pessoa: String,
    pub no_id: String,
    pub usuario_so_esperado: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversa_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    pub motivo: String,
    pub sinais_texto: Vec<String>,
    pub fencing_token: u64,
    pub estado: EstadoEsperaNo,
    pub criado_em_s: i64,
    pub expira_em_s: i64,
    pub ultimo_relogio_visto_s: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acordada_em_s: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolvida_em_s: Option<i64>,
}

/// Evento neutro emitido para `eventos_consumo` em cada transição (`C6-23`, zero segredo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventoEsperaNo {
    pub tipo_evento: String,
    pub espera_id: String,
    pub no_id: String,
    pub estado: EstadoEsperaNo,
    pub fencing_token: u64,
    pub em_s: i64,
}

/// Aviso neutro gerado para o pipeline `C6-16` (zero segredo, `categoria_push = "aviso"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvisoNeutroEsperaNo {
    pub destinatario: String,
    pub categoria_push: String,
    pub gravidade: GravidadeAviso,
    pub titulo: String,
    pub detalhe: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rota_destino: Option<String>,
    pub chave_dedupe: String,
}

/// Resultado do registro de uma espera por nó (`C6-23.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resultado", rename_all = "snake_case")]
pub enum ResultadoRegistroEsperaNo {
    JaConectado {
        no_id: String,
    },
    Criada {
        espera: EsperaNo,
        evento: EventoEsperaNo,
    },
    Deduplicada {
        espera: EsperaNo,
    },
}

/// Resultado de uma transição de estado em [`EsperaNo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransicaoEsperaNo {
    pub espera: EsperaNo,
    pub evento: EventoEsperaNo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aviso: Option<AvisoNeutroEsperaNo>,
}

/// Valida o prazo em horas da espera por nó (`12..=72`, padrão `12`, `C6-23.1`).
pub fn validar_prazo_espera_no_horas(prazo_horas: Option<u16>) -> Result<u16, ErroEsperaViradaC6> {
    let horas = prazo_horas.unwrap_or(PRAZO_ESPERA_NO_PADRAO_HORAS);
    if !(PRAZO_ESPERA_NO_MIN_HORAS..=PRAZO_ESPERA_NO_MAX_HORAS).contains(&horas) {
        return Err(ErroEsperaViradaC6::invalido(
            "espera_no.prazo_invalido",
            format!(
                "prazo_horas deve estar entre {PRAZO_ESPERA_NO_MIN_HORAS} e {PRAZO_ESPERA_NO_MAX_HORAS} horas."
            ),
        ));
    }
    Ok(horas)
}

/// Valida estritamente o isolamento `A7` (`PC-10` + `S-22`):
/// - `so_apps` → `403 acesso.somente_apps`;
/// - conta inativa, nó inexistente, nó revogado ou nó de outro titular/usuário OS →
///   **sempre o mesmo `403 no.isolamento_usuario_so` sem vazar existência nem metadados**.
pub fn validar_isolamento_no_a7(
    titular: &TitularEsperaNo,
    no: Option<&NoPareadoInfo>,
) -> Result<(), ErroEsperaViradaC6> {
    if titular.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    if titular.estado_conta != EstadoConta::Ativa {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }
    let Some(no_info) = no else {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    };
    if no_info.revogado {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }

    let eh_dono = titular.pessoa == no_info.dono_pessoa
        && titular
            .usuario_so
            .as_deref()
            .is_none_or(|u| u == no_info.usuario_so_fixado);
    let autorizado_mesmo_so = no_info
        .autorizados_mesmo_usuario_so
        .contains(&titular.pessoa)
        && titular.usuario_so.as_deref() == Some(no_info.usuario_so_fixado.as_str());

    if !eh_dono && !autorizado_mesmo_so {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }
    Ok(())
}

/// Valida e sanitiza `motivo` (`1..=500` chars UTF-8, redigido contra segredos e com sinais `M-73`).
pub fn sanitizar_motivo_espera_no(
    motivo_bruto: &str,
    redator: &RedatorSegredos,
) -> Result<(String, Vec<String>), ErroEsperaViradaC6> {
    let sinais = detectar_sinais_m73(motivo_bruto)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let red = redator.redigir(motivo_bruto).texto;
    let sem_ctrl = remover_controles_e_ansi(&red);
    let colapsado: String = sem_ctrl.split_whitespace().collect::<Vec<&str>>().join(" ");
    if colapsado.is_empty() {
        return Err(ErroEsperaViradaC6::invalido(
            "espera_no.motivo_vazio",
            "motivo da espera por nó não pode ser vazio.",
        ));
    }
    let (truncado, _) = truncar_utf8_chars(&colapsado, MAX_MOTIVO_ESPERA_NO_CHARS);
    Ok((truncado.trim().to_owned(), sinais))
}

/// Transição pura `aberta -> retomada` ao receber reconexão do nó (`C6-23.2`, `TC6-11`, `TC6-27`):
/// - Revalida integralmente `A7` e `usuario_so_conectado == espera.usuario_so_esperado`;
/// - Fail-closed em recuo de relógio (`agora_s < criado_em_s`) e prazo vencido;
/// - Incrementa `fencing_token` atomicamente; segunda reconexão recusa com `409`.
pub fn retomar_espera_no_por_reconexao(
    espera: &EsperaNo,
    titular: &TitularEsperaNo,
    no: Option<&NoPareadoInfo>,
    usuario_so_conectado: &str,
    agora_s: i64,
) -> Result<TransicaoEsperaNo, ErroEsperaViradaC6> {
    if !espera.estado.esta_aberta() {
        return Err(ErroEsperaViradaC6::conflito(
            "espera_no.ja_encerrada",
            "Espera por nó já foi encerrada.",
        ));
    }
    validar_isolamento_no_a7(titular, no)?;
    if titular.pessoa != espera.pessoa {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }
    let Some(no_info) = no else {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    };
    if no_info.no_id != espera.no_id
        || usuario_so_conectado != espera.usuario_so_esperado
        || usuario_so_conectado != no_info.usuario_so_fixado
    {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }

    // Fail-closed sob recuo de relógio: nunca retoma com relógio anterior à criação da espera.
    if agora_s < espera.criado_em_s {
        return Err(ErroEsperaViradaC6::conflito(
            "espera_no.relogio_recuado",
            "Recuo de relógio detectado: retomada bloqueada em modo fail-closed.",
        ));
    }
    let tempo_efetivo = agora_s.max(espera.ultimo_relogio_visto_s);
    let duracao = espera.expira_em_s.saturating_sub(espera.criado_em_s);
    if !(PRAZO_ESPERA_NO_MIN_S..=PRAZO_ESPERA_NO_MAX_S).contains(&duracao)
        || tempo_efetivo >= espera.expira_em_s
    {
        return Err(ErroEsperaViradaC6::conflito(
            "espera_no.expirada",
            "Prazo da espera por nó já expirou.",
        ));
    }

    let mut atualizada = espera.clone();
    atualizada.fencing_token = atualizada.fencing_token.saturating_add(1);
    atualizada.estado = EstadoEsperaNo::Retomada;
    atualizada.ultimo_relogio_visto_s = tempo_efetivo;
    atualizada.acordada_em_s = Some(tempo_efetivo);
    atualizada.resolvida_em_s = Some(tempo_efetivo);

    let evento = EventoEsperaNo {
        tipo_evento: "espera.no_acordada".to_owned(),
        espera_id: atualizada.espera_id.clone(),
        no_id: atualizada.no_id.clone(),
        estado: EstadoEsperaNo::Retomada,
        fencing_token: atualizada.fencing_token,
        em_s: tempo_efetivo,
    };
    let aviso = montar_aviso_neutro_espera_no(
        &atualizada,
        GravidadeAviso::Info,
        "Computador reconectado",
        "A execução aguardando o computador foi retomada.",
        "retomada",
    );

    Ok(TransicaoEsperaNo {
        espera: atualizada,
        evento,
        aviso: Some(aviso),
    })
}

/// Transição pura `aberta -> expirada` ao vencer o prazo (`C6-23.3`), fail-closed sob recuo de relógio:
/// - Atualiza `ultimo_relogio_visto_s = max(ultimo, agora_s)` para impedir que um recuo posterior
///   reabra o prazo;
/// - Se `agora_s < criado_em_s` (recuo abaixo da criação) OU `tempo_efetivo >= expira_em_s`,
///   expira imediatamente em modo fail-closed.
pub fn avaliar_expiracao_espera_no(espera: &EsperaNo, agora_s: i64) -> Option<TransicaoEsperaNo> {
    if !espera.estado.esta_aberta() {
        return None;
    }
    let recuo_critico = agora_s < espera.criado_em_s;
    let tempo_efetivo = agora_s
        .max(espera.ultimo_relogio_visto_s)
        .max(espera.criado_em_s);
    if !recuo_critico && tempo_efetivo < espera.expira_em_s {
        return None;
    }

    let mut atualizada = espera.clone();
    atualizada.estado = EstadoEsperaNo::Expirada;
    atualizada.ultimo_relogio_visto_s = tempo_efetivo;
    atualizada.resolvida_em_s = Some(tempo_efetivo);

    let evento = EventoEsperaNo {
        tipo_evento: "espera.no_encerrada".to_owned(),
        espera_id: atualizada.espera_id.clone(),
        no_id: atualizada.no_id.clone(),
        estado: EstadoEsperaNo::Expirada,
        fencing_token: atualizada.fencing_token,
        em_s: tempo_efetivo,
    };
    let aviso = montar_aviso_neutro_espera_no(
        &atualizada,
        GravidadeAviso::Atencao,
        "Espera por computador expirada",
        "O prazo da espera por computador encerrou sem reconexão.",
        "expirada",
    );

    Some(TransicaoEsperaNo {
        espera: atualizada,
        evento,
        aviso: Some(aviso),
    })
}

/// Transição pura `aberta -> cancelada` (ou `suspensa_conta`) por ação do titular, rebaixamento
/// `so_apps`, suspensão de conta ou despareamento/revogação do nó (`C6-23.3`, `C6-05`).
pub fn cancelar_espera_no(
    espera: &EsperaNo,
    solicitante: Option<&TitularEsperaNo>,
    motivo: MotivoCancelamentoEsperaNo,
    agora_s: i64,
) -> Result<TransicaoEsperaNo, ErroEsperaViradaC6> {
    if !espera.estado.esta_aberta() {
        return Err(ErroEsperaViradaC6::conflito(
            "espera_no.ja_encerrada",
            "Espera por nó já foi encerrada.",
        ));
    }

    if motivo == MotivoCancelamentoEsperaNo::AcaoTitular {
        let Some(ator) = solicitante else {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        };
        if ator.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroEsperaViradaC6::somente_apps());
        }
        if ator.estado_conta != EstadoConta::Ativa {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        }
        let eh_dono_ou_admin =
            ator.pessoa == espera.pessoa || ator.papel == PapelGlobal::Administrador;
        if !eh_dono_ou_admin {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        }
    }

    let tempo_efetivo = agora_s
        .max(espera.ultimo_relogio_visto_s)
        .max(espera.criado_em_s);
    let novo_estado = match motivo {
        MotivoCancelamentoEsperaNo::SuspensaoConta => EstadoEsperaNo::SuspensaConta,
        MotivoCancelamentoEsperaNo::AcaoTitular
        | MotivoCancelamentoEsperaNo::RebaixamentoSoApps
        | MotivoCancelamentoEsperaNo::DespareamentoOuRevogacaoNo => EstadoEsperaNo::Cancelada,
    };

    let mut atualizada = espera.clone();
    atualizada.estado = novo_estado;
    atualizada.ultimo_relogio_visto_s = tempo_efetivo;
    atualizada.resolvida_em_s = Some(tempo_efetivo);

    let evento = EventoEsperaNo {
        tipo_evento: "espera.no_encerrada".to_owned(),
        espera_id: atualizada.espera_id.clone(),
        no_id: atualizada.no_id.clone(),
        estado: novo_estado,
        fencing_token: atualizada.fencing_token,
        em_s: tempo_efetivo,
    };
    let aviso = match motivo {
        MotivoCancelamentoEsperaNo::DespareamentoOuRevogacaoNo => {
            Some(montar_aviso_neutro_espera_no(
                &atualizada,
                GravidadeAviso::Atencao,
                "Espera cancelada por revogação do nó",
                "O computador pareado foi revogado ou despareado durante a espera.",
                "revogado",
            ))
        }
        _ => None,
    };

    Ok(TransicaoEsperaNo {
        espera: atualizada,
        evento,
        aviso,
    })
}

/// Transição pura `aberta -> seguiu_sem_no` (`POST /api/v1/agenda/esperas/no/{id}/seguir-sem-no`).
pub fn seguir_sem_no_espera(
    espera: &EsperaNo,
    solicitante: &TitularEsperaNo,
    agora_s: i64,
) -> Result<TransicaoEsperaNo, ErroEsperaViradaC6> {
    if !espera.estado.esta_aberta() {
        return Err(ErroEsperaViradaC6::conflito(
            "espera_no.ja_encerrada",
            "Espera por nó já foi encerrada.",
        ));
    }
    if solicitante.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    if solicitante.estado_conta != EstadoConta::Ativa {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }
    if solicitante.pessoa != espera.pessoa && solicitante.papel != PapelGlobal::Administrador {
        return Err(ErroEsperaViradaC6::isolamento_no_a7());
    }

    let tempo_efetivo = agora_s
        .max(espera.ultimo_relogio_visto_s)
        .max(espera.criado_em_s);
    let mut atualizada = espera.clone();
    atualizada.estado = EstadoEsperaNo::SeguiuSemNo;
    atualizada.ultimo_relogio_visto_s = tempo_efetivo;
    atualizada.resolvida_em_s = Some(tempo_efetivo);

    let evento = EventoEsperaNo {
        tipo_evento: "espera.no_encerrada".to_owned(),
        espera_id: atualizada.espera_id.clone(),
        no_id: atualizada.no_id.clone(),
        estado: EstadoEsperaNo::SeguiuSemNo,
        fencing_token: atualizada.fencing_token,
        em_s: tempo_efetivo,
    };
    Ok(TransicaoEsperaNo {
        espera: atualizada,
        evento,
        aviso: None,
    })
}

fn montar_aviso_neutro_espera_no(
    espera: &EsperaNo,
    gravidade: GravidadeAviso,
    titulo: &str,
    detalhe: &str,
    sufixo_dedupe: &str,
) -> AvisoNeutroEsperaNo {
    let rota_destino = espera
        .conversa_id
        .as_deref()
        .and_then(|cid| validar_rota_destino(&format!("/conversas/{cid}")).ok());
    AvisoNeutroEsperaNo {
        destinatario: espera.pessoa.clone(),
        categoria_push: "aviso".to_owned(),
        gravidade,
        titulo: titulo.to_owned(),
        detalhe: detalhe.to_owned(),
        rota_destino,
        chave_dedupe: format!("espera_no:{}:{sufixo_dedupe}", espera.espera_id),
    }
}

/// Chave de deduplicação idempotente por `(pessoa, conversa_id|item_id, no_id)` (`C6-23`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ChaveDedupEsperaNo {
    pessoa: String,
    alvo: String,
    no_id: String,
}

#[derive(Debug, Clone)]
struct NoHistoricoLru {
    espera_id: String,
    espera: EsperaNo,
    ant: Option<usize>,
    prox: Option<usize>,
}

/// Repositório em memória para `PC-10` com deduplicação idempotente `O(1)` por
/// `(conversa_id, no_id)`, teto de `20` esperas abertas por pessoa, isolamento `A7` e histórico
/// de esperas encerradas com teto LRU `O(1)` amortizado + poda de chaves vazias.
#[derive(Debug, Clone)]
pub struct RepositorioEsperasNo {
    abertas: HashMap<String, EsperaNo>,
    indice_dedup: HashMap<ChaveDedupEsperaNo, String>,
    abertas_por_pessoa: HashMap<String, BTreeSet<String>>,
    sequencia_id: u64,
    // Histórico encerrado com LRU O(1) amortizado.
    capacidade_historico: usize,
    hist_indice: HashMap<String, usize>,
    hist_nos: Vec<Option<NoHistoricoLru>>,
    hist_livres: Vec<usize>,
    hist_cabeca: Option<usize>,
    hist_cauda: Option<usize>,
}

impl RepositorioEsperasNo {
    pub fn novo(capacidade_historico: usize) -> Self {
        Self {
            abertas: HashMap::new(),
            indice_dedup: HashMap::new(),
            abertas_por_pessoa: HashMap::new(),
            sequencia_id: 0,
            capacidade_historico: capacidade_historico.max(1),
            hist_indice: HashMap::new(),
            hist_nos: Vec::new(),
            hist_livres: Vec::new(),
            hist_cabeca: None,
            hist_cauda: None,
        }
    }

    pub fn abertas_qtd(&self) -> usize {
        self.abertas.len()
    }

    pub fn historico_qtd(&self) -> usize {
        self.hist_indice.len()
    }

    pub fn pessoas_indexadas_qtd(&self) -> usize {
        self.abertas_por_pessoa.len()
    }

    /// Registra uma espera por nó com isolamento `A7`, deduplicação idempotente por
    /// `(conversa_id, no_id)` e teto de `20` abertas por titular (`C6-23.1`).
    pub fn registrar(
        &mut self,
        titular: &TitularEsperaNo,
        no: Option<&NoPareadoInfo>,
        solicitacao: &SolicitacaoEsperaNo,
        agora_s: i64,
        redator: &RedatorSegredos,
    ) -> Result<ResultadoRegistroEsperaNo, ErroEsperaViradaC6> {
        validar_isolamento_no_a7(titular, no)?;
        let Some(no_info) = no else {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        };
        if no_info.no_id != solicitacao.no_id {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        }

        let prazo_horas = validar_prazo_espera_no_horas(solicitacao.prazo_horas)?;
        let (motivo, sinais_texto) = sanitizar_motivo_espera_no(&solicitacao.motivo, redator)?;

        // Valida ambos `conversa_id` e `item_id` sempre que informados (anti-injeção/travessia).
        if let Some(cid) = &solicitacao.conversa_id {
            validar_identificador_simples(cid, "conversa_id", 1, 64)
                .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        }
        if let Some(iid) = &solicitacao.item_id {
            validar_identificador_simples(iid, "item_id", 1, 64)
                .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        }
        let alvo = match (&solicitacao.conversa_id, &solicitacao.item_id) {
            (Some(cid), _) => format!("conv:{cid}"),
            (None, Some(iid)) => format!("item:{iid}"),
            (None, None) => {
                return Err(ErroEsperaViradaC6::invalido(
                    "espera_no.alvo_obrigatorio",
                    "conversa_id ou item_id deve ser informado.",
                ));
            }
        };

        if no_info.conectado {
            return Ok(ResultadoRegistroEsperaNo::JaConectado {
                no_id: no_info.no_id.clone(),
            });
        }

        let chave_dedup = ChaveDedupEsperaNo {
            pessoa: titular.pessoa.clone(),
            alvo,
            no_id: no_info.no_id.clone(),
        };

        if let Some(id_existente) = self.indice_dedup.get(&chave_dedup).cloned()
            && let Some(esp) = self.abertas.get(&id_existente).cloned()
        {
            // Se a espera existente já expirou (incluindo recuo fail-closed), fecha antes de criar outra.
            if let Some(trans) = avaliar_expiracao_espera_no(&esp, agora_s) {
                self.encerrar_aberta(&id_existente, trans.espera);
            } else {
                return Ok(ResultadoRegistroEsperaNo::Deduplicada { espera: esp });
            }
        }

        let qtd_pessoa = self
            .abertas_por_pessoa
            .get(&titular.pessoa)
            .map_or(0, BTreeSet::len);
        if qtd_pessoa >= MAX_ESPERAS_NO_ATIVAS_POR_PESSOA {
            return Err(ErroEsperaViradaC6::limitado(
                "espera_no.limite_ativo",
                format!(
                    "Limite de {MAX_ESPERAS_NO_ATIVAS_POR_PESSOA} esperas ativas por pessoa atingido."
                ),
            ));
        }

        self.sequencia_id = self.sequencia_id.saturating_add(1);
        let espera_id = format!("espno_{:012}", self.sequencia_id);
        let expira_em_s = agora_s.saturating_add(i64::from(prazo_horas) * 3_600);

        let espera = EsperaNo {
            espera_id: espera_id.clone(),
            pessoa: titular.pessoa.clone(),
            no_id: no_info.no_id.clone(),
            usuario_so_esperado: no_info.usuario_so_fixado.clone(),
            conversa_id: solicitacao.conversa_id.clone(),
            item_id: solicitacao.item_id.clone(),
            motivo,
            sinais_texto,
            fencing_token: 0,
            estado: EstadoEsperaNo::Aberta,
            criado_em_s: agora_s,
            expira_em_s,
            ultimo_relogio_visto_s: agora_s,
            acordada_em_s: None,
            resolvida_em_s: None,
        };

        self.abertas.insert(espera_id.clone(), espera.clone());
        self.indice_dedup.insert(chave_dedup, espera_id.clone());
        self.abertas_por_pessoa
            .entry(titular.pessoa.clone())
            .or_default()
            .insert(espera_id.clone());

        let evento = EventoEsperaNo {
            tipo_evento: "espera.no_criada".to_owned(),
            espera_id,
            no_id: espera.no_id.clone(),
            estado: EstadoEsperaNo::Aberta,
            fencing_token: 0,
            em_s: agora_s,
        };
        Ok(ResultadoRegistroEsperaNo::Criada { espera, evento })
    }

    /// Consulta uma espera por ID garantindo isolamento `A7` (recusa alheia ou inexistente com o
    /// mesmo `403 no.isolamento_usuario_so` sem vazar existência nem metadados) e promove entradas
    /// encerradas no histórico LRU (`O(1)`).
    pub fn consultar_por_id(
        &mut self,
        titular: &TitularEsperaNo,
        espera_id: &str,
    ) -> Result<EsperaNo, ErroEsperaViradaC6> {
        if titular.escopo_acesso == EscopoAcesso::SoApps {
            return Err(ErroEsperaViradaC6::somente_apps());
        }
        if titular.estado_conta != EstadoConta::Ativa {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        }
        if let Some(esp) = self.abertas.get(espera_id).cloned() {
            if esp.pessoa != titular.pessoa && titular.papel != PapelGlobal::Administrador {
                return Err(ErroEsperaViradaC6::isolamento_no_a7());
            }
            return Ok(esp);
        }
        let Some(&idx) = self.hist_indice.get(espera_id) else {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        };
        let Some(esp) = self
            .hist_nos
            .get(idx)
            .and_then(Option::as_ref)
            .map(|n| n.espera.clone())
        else {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        };
        if esp.pessoa != titular.pessoa && titular.papel != PapelGlobal::Administrador {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        }
        self.promover_hist_cabeca(idx);
        Ok(esp)
    }

    /// Retoma uma espera aberta após reconexão do nó (`aberta -> retomada`).
    /// Valida `A7` / `so_apps` antes de consultar o repositório e evita oráculo de existência
    /// para terceiros (devolvendo `403 no.isolamento_usuario_so` para IDs inexistentes/alheios).
    pub fn retomar(
        &mut self,
        espera_id: &str,
        titular: &TitularEsperaNo,
        no: Option<&NoPareadoInfo>,
        usuario_so_conectado: &str,
        agora_s: i64,
    ) -> Result<TransicaoEsperaNo, ErroEsperaViradaC6> {
        validar_isolamento_no_a7(titular, no)?;
        let Some(esp) = self.abertas.get(espera_id).cloned() else {
            let propria_no_historico = self
                .hist_indice
                .get(espera_id)
                .and_then(|&idx| self.hist_nos.get(idx))
                .and_then(Option::as_ref)
                .is_some_and(|n| n.espera.pessoa == titular.pessoa);
            if propria_no_historico {
                return Err(ErroEsperaViradaC6::conflito(
                    "espera_no.ja_encerrada",
                    "Espera por nó já foi encerrada.",
                ));
            }
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        };
        let trans =
            retomar_espera_no_por_reconexao(&esp, titular, no, usuario_so_conectado, agora_s)?;
        self.encerrar_aberta(espera_id, trans.espera.clone());
        Ok(trans)
    }

    /// Cancela uma espera aberta (`aberta -> cancelada` / `suspensa_conta`) com poda das chaves.
    pub fn cancelar(
        &mut self,
        espera_id: &str,
        solicitante: Option<&TitularEsperaNo>,
        motivo: MotivoCancelamentoEsperaNo,
        agora_s: i64,
    ) -> Result<TransicaoEsperaNo, ErroEsperaViradaC6> {
        if motivo == MotivoCancelamentoEsperaNo::AcaoTitular
            && let Some(ator) = solicitante
            && ator.escopo_acesso == EscopoAcesso::SoApps
        {
            return Err(ErroEsperaViradaC6::somente_apps());
        }
        let Some(esp) = self.abertas.get(espera_id).cloned() else {
            return Err(ErroEsperaViradaC6::isolamento_no_a7());
        };
        let trans = cancelar_espera_no(&esp, solicitante, motivo, agora_s)?;
        self.encerrar_aberta(espera_id, trans.espera.clone());
        Ok(trans)
    }

    /// Expira esperas abertas vencidas (fail-closed sob recuo de relógio) e avança o relógio
    /// observado das ainda abertas para que recuos futuros nunca prorroguem o prazo.
    pub fn expirar_vencidas(&mut self, agora_s: i64) -> Vec<TransicaoEsperaNo> {
        let ids: Vec<String> = self.abertas.keys().cloned().collect();
        let mut saida = Vec::new();
        for id in ids {
            if let Some(esp) = self.abertas.get(&id).cloned() {
                if let Some(trans) = avaliar_expiracao_espera_no(&esp, agora_s) {
                    self.encerrar_aberta(&id, trans.espera.clone());
                    saida.push(trans);
                } else if let Some(slot) = self.abertas.get_mut(&id) {
                    slot.ultimo_relogio_visto_s = slot.ultimo_relogio_visto_s.max(agora_s);
                }
            }
        }
        saida
    }

    fn encerrar_aberta(&mut self, espera_id: &str, finalizada: EsperaNo) {
        if let Some(removida) = self.abertas.remove(espera_id) {
            let alvo = match (&removida.conversa_id, &removida.item_id) {
                (Some(cid), _) => format!("conv:{cid}"),
                (None, Some(iid)) => format!("item:{iid}"),
                (None, None) => String::new(),
            };
            let chave = ChaveDedupEsperaNo {
                pessoa: removida.pessoa.clone(),
                alvo,
                no_id: removida.no_id.clone(),
            };
            self.indice_dedup.remove(&chave);

            // Poda de chave vazia em `abertas_por_pessoa`.
            let remover_pessoa =
                if let Some(conj) = self.abertas_por_pessoa.get_mut(&removida.pessoa) {
                    conj.remove(espera_id);
                    conj.is_empty()
                } else {
                    false
                };
            if remover_pessoa {
                self.abertas_por_pessoa.remove(&removida.pessoa);
            }
        }

        self.inserir_historico_lru(finalizada);
    }

    fn inserir_historico_lru(&mut self, espera: EsperaNo) {
        if let Some(&existente) = self.hist_indice.get(&espera.espera_id) {
            if let Some(slot) = self.hist_nos.get_mut(existente).and_then(Option::as_mut) {
                slot.espera = espera;
            }
            self.promover_hist_cabeca(existente);
            return;
        }
        if self.hist_indice.len() >= self.capacidade_historico {
            self.evictar_hist_cauda();
        }
        let id = espera.espera_id.clone();
        let no = NoHistoricoLru {
            espera_id: id.clone(),
            espera,
            ant: None,
            prox: self.hist_cabeca,
        };
        let idx = if let Some(livre) = self.hist_livres.pop() {
            if let Some(slot) = self.hist_nos.get_mut(livre) {
                *slot = Some(no);
            }
            livre
        } else {
            let novo = self.hist_nos.len();
            self.hist_nos.push(Some(no));
            novo
        };
        if let Some(cab) = self.hist_cabeca
            && let Some(slot) = self.hist_nos.get_mut(cab).and_then(Option::as_mut)
        {
            slot.ant = Some(idx);
        } else {
            self.hist_cauda = Some(idx);
        }
        self.hist_cabeca = Some(idx);
        self.hist_indice.insert(id, idx);
    }

    fn promover_hist_cabeca(&mut self, idx: usize) {
        if self.hist_cabeca == Some(idx) {
            return;
        }
        let (ant, prox) = match self.hist_nos.get(idx).and_then(Option::as_ref) {
            Some(s) => (s.ant, s.prox),
            None => return,
        };
        if let Some(a) = ant
            && let Some(sa) = self.hist_nos.get_mut(a).and_then(Option::as_mut)
        {
            sa.prox = prox;
        }
        if let Some(p) = prox
            && let Some(sp) = self.hist_nos.get_mut(p).and_then(Option::as_mut)
        {
            sp.ant = ant;
        } else if self.hist_cauda == Some(idx) {
            self.hist_cauda = ant;
        }
        let cab = self.hist_cabeca;
        if let Some(s) = self.hist_nos.get_mut(idx).and_then(Option::as_mut) {
            s.ant = None;
            s.prox = cab;
        }
        if let Some(c) = cab
            && let Some(sc) = self.hist_nos.get_mut(c).and_then(Option::as_mut)
        {
            sc.ant = Some(idx);
        }
        self.hist_cabeca = Some(idx);
        if self.hist_cauda.is_none() {
            self.hist_cauda = Some(idx);
        }
    }

    fn evictar_hist_cauda(&mut self) {
        let Some(idx) = self.hist_cauda else {
            return;
        };
        let Some(rem) = self.hist_nos.get_mut(idx).and_then(Option::take) else {
            return;
        };
        self.hist_indice.remove(&rem.espera_id);
        if let Some(a) = rem.ant {
            if let Some(sa) = self.hist_nos.get_mut(a).and_then(Option::as_mut) {
                sa.prox = None;
            }
            self.hist_cauda = Some(a);
        } else {
            self.hist_cabeca = None;
            self.hist_cauda = None;
        }
        self.hist_livres.push(idx);
    }
}

// =============================================================================
// C6-25 — Importador Idempotente de Rotinas, Scripts, Agendados e Chaves
// =============================================================================

/// Tipo de origem no estado de migração (`agenda_migracao_estado.origem_tipo` + `chave_ref`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemImportacao {
    RotinaMd,
    RotinaSo,
    ScriptCrontab,
    Agendado,
    AppTimer,
    Webhook,
    ChaveRef,
}

impl OrigemImportacao {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RotinaMd => "rotina_md",
            Self::RotinaSo => "rotina_so",
            Self::ScriptCrontab => "script_crontab",
            Self::Agendado => "agendado",
            Self::AppTimer => "app_timer",
            Self::Webhook => "webhook",
            Self::ChaveRef => "chave_ref",
        }
    }
}

fn bool_true() -> bool {
    true
}

/// Entrada de rotina `rotinas_so` no lote de importação (`C6-25`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaImportacaoRotinaSo {
    pub origem_chave: String,
    pub pessoa: String,
    #[serde(default)]
    pub area_id: Option<String>,
    pub slug: String,
    pub nome: String,
    #[serde(default)]
    pub descricao: String,
    /// `"script"` ou `"agente"`.
    pub modo: String,
    #[serde(default)]
    pub cron_expr: String,
    pub fuso: String,
    #[serde(default = "bool_true")]
    pub ligada: bool,
    #[serde(default)]
    pub teto_min: Option<u16>,
    #[serde(default)]
    pub rotina_so_id: Option<i64>,
    #[serde(default)]
    pub modo_exec: ModoExecScript,
    #[serde(default)]
    pub executavel: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub comando_shell: String,
    #[serde(default)]
    pub cwd_rel: String,
    #[serde(default)]
    pub env_nao_secreto: BTreeMap<String, String>,
    #[serde(default)]
    pub chaves_refs: Vec<String>,
    #[serde(default)]
    pub codigo_vazia: Option<u8>,
    #[serde(default)]
    pub lote_virada: Option<u8>,
}

impl EntradaImportacaoRotinaSo {
    /// Indica se esta rotina possui especificação executável (`script` ou `gate_cmd` em `agente`).
    pub fn tem_script(&self) -> bool {
        self.modo.trim().eq_ignore_ascii_case("script")
            || !self.comando_shell.trim().is_empty()
            || !self.executavel.trim().is_empty()
    }
}

/// Entrada de rotina `.md` no lote de importação (`deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaImportacaoRotinaMd {
    pub origem_chave: String,
    pub pessoa: String,
    #[serde(default)]
    pub area_id: Option<String>,
    pub slug: String,
    pub arquivo_md_rel: String,
    pub conteudo_md: String,
    #[serde(default)]
    pub lote_virada: Option<u8>,
}

/// Entrada de script `crontab` no lote de importação (`deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaImportacaoScript {
    pub origem_chave: String,
    pub pessoa: String,
    #[serde(default)]
    pub area_id: Option<String>,
    pub slug: String,
    pub nome: String,
    pub cron_expr: String,
    pub fuso: String,
    #[serde(default = "bool_true")]
    pub ligada: bool,
    pub modo_exec: ModoExecScript,
    #[serde(default)]
    pub executavel: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub comando_shell: String,
    #[serde(default)]
    pub cwd_rel: String,
    #[serde(default)]
    pub env_nao_secreto: BTreeMap<String, String>,
    #[serde(default)]
    pub chaves_refs: Vec<String>,
    #[serde(default)]
    pub teto_min: Option<u16>,
    #[serde(default)]
    pub lote_virada: Option<u8>,
}

/// Entrada de agendamento ativo no lote de importação (`deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaImportacaoAgendado {
    pub origem_chave: String,
    pub pessoa: String,
    #[serde(default)]
    pub area_id: Option<String>,
    #[serde(default)]
    pub conversa_id: Option<String>,
    #[serde(default)]
    pub agendado_id: Option<i64>,
    pub slug: String,
    pub nome: String,
    pub quando: QuandoAgenda,
    pub fuso: String,
    pub de_agente: bool,
    #[serde(default = "bool_true")]
    pub ligada: bool,
    #[serde(default)]
    pub lote_virada: Option<u8>,
}

/// Referência simbólica de chave para delegação ao cofre (`C5-39..C5-42`, `C6-25.1`).
/// Usa `deny_unknown_fields`: qualquer tentativa de passar valor secreto em claro falha na entrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntradaImportacaoChaveRef {
    pub origem_chave: String,
    pub nome_chave: String,
    pub cofre_destino: String,
    pub pessoa: String,
    #[serde(default)]
    pub area_id: Option<String>,
}

/// Lote completo aceito pelo importador idempotente (`C6-25`, `deny_unknown_fields`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoteImportacaoAgenda {
    #[serde(default)]
    pub rotinas_so: Vec<EntradaImportacaoRotinaSo>,
    #[serde(default)]
    pub rotinas_md: Vec<EntradaImportacaoRotinaMd>,
    #[serde(default)]
    pub scripts_crontab: Vec<EntradaImportacaoScript>,
    #[serde(default)]
    pub agendados: Vec<EntradaImportacaoAgendado>,
    #[serde(default)]
    pub chaves_refs: Vec<EntradaImportacaoChaveRef>,
}

/// Chave determinística de deduplicação de importação (`(origem_tipo, origem_chave)`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChaveDedupImportacao {
    pub origem_tipo: OrigemImportacao,
    pub origem_chave: String,
}

/// Registro normalizado persistido pelo importador idempotente (`C6-25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistroMigracaoItem {
    pub chave_dedup: ChaveDedupImportacao,
    pub item_id: String,
    pub fonte: Option<FonteAgenda>,
    pub pessoa: String,
    pub slug: String,
    pub dono_motor: DonoMotor,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estado_aprovacao_script: Option<EstadoAprovacaoScript>,
    pub lote_virada: LoteViradaN6,
    pub hash_origem_sha256: String,
    pub de_agente: bool,
}

/// Colisão detectada durante a importação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColisaoImportacao {
    pub origem_tipo: OrigemImportacao,
    pub origem_chave: String,
    pub conflita_com_origem_chave: String,
    pub chave_unica: String,
}

/// Erro por entrada inválida no lote de importação (mensagem sempre redigida).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErroEntradaImportacao {
    pub origem_tipo: OrigemImportacao,
    pub origem_chave: String,
    pub codigo: String,
    pub mensagem_redigida: String,
}

/// Relatório estruturado do importador (`--ensaiar` ou execução real, `C6-25`, `TC6-29`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioImportacao {
    pub ensaio: bool,
    pub total_analisados: usize,
    pub importados: usize,
    pub atualizados: usize,
    pub inalterados: usize,
    pub scripts_pendentes_n3: usize,
    pub chaves_refs_delegadas: usize,
    pub colisoes: Vec<ColisaoImportacao>,
    pub erros: Vec<ErroEntradaImportacao>,
}

/// Estado puro do importador idempotente (`C6-25`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoImportadorAgenda {
    registros: BTreeMap<ChaveDedupImportacao, RegistroMigracaoItem>,
    indice_unico: BTreeMap<(String, String, String), ChaveDedupImportacao>,
}

impl EstadoImportadorAgenda {
    pub fn novo() -> Self {
        Self::default()
    }

    pub fn registros(&self) -> &BTreeMap<ChaveDedupImportacao, RegistroMigracaoItem> {
        &self.registros
    }

    pub fn total_registros(&self) -> usize {
        self.registros.len()
    }

    /// Desserializa um lote JSON estrito (`<= 4 MiB`, `deny_unknown_fields`) e executa a importação.
    pub fn importar_json(
        &mut self,
        payload_bytes: &[u8],
        ensaiar: bool,
        contas_so_apps: &BTreeSet<String>,
        redator: &RedatorSegredos,
    ) -> Result<RelatorioImportacao, ErroEsperaViradaC6> {
        if payload_bytes.len() > MAX_JSON_IMPORTACAO_BYTES {
            return Err(ErroEsperaViradaC6::muito_grande(
                "importador.lote_muito_grande",
                format!("Lote de importação excede {MAX_JSON_IMPORTACAO_BYTES} bytes."),
            ));
        }
        let lote: LoteImportacaoAgenda = serde_json::from_slice(payload_bytes).map_err(|_| {
            ErroEsperaViradaC6::invalido(
                "importador.json_invalido",
                "JSON de importação inválido ou contém campo desconhecido/proibido.",
            )
        })?;
        self.importar_lote(&lote, ensaiar, contas_so_apps, redator)
    }

    /// Valida, normaliza e aplica (ou simula se `ensaiar == true`) um [`LoteImportacaoAgenda`].
    /// Garante `0` duplicatas em reexecução `2x`, `dono_motor = Antigo`, scripts em `PendenteN3`,
    /// e `0` valores secretos no relatório ou estado.
    pub fn importar_lote(
        &mut self,
        lote: &LoteImportacaoAgenda,
        ensaiar: bool,
        contas_so_apps: &BTreeSet<String>,
        redator: &RedatorSegredos,
    ) -> Result<RelatorioImportacao, ErroEsperaViradaC6> {
        let total = lote
            .rotinas_so
            .len()
            .saturating_add(lote.rotinas_md.len())
            .saturating_add(lote.scripts_crontab.len())
            .saturating_add(lote.agendados.len())
            .saturating_add(lote.chaves_refs.len());
        if total > MAX_ITENS_LOTE_IMPORTACAO {
            return Err(ErroEsperaViradaC6::invalido(
                "importador.muitos_itens",
                format!("Lote excede o limite de {MAX_ITENS_LOTE_IMPORTACAO} entradas."),
            ));
        }

        let mut staging_reg = self.registros.clone();
        let mut staging_idx = self.indice_unico.clone();
        let mut vistos_no_lote: BTreeSet<ChaveDedupImportacao> = BTreeSet::new();

        let mut relatorio = RelatorioImportacao {
            ensaio: ensaiar,
            total_analisados: total,
            importados: 0,
            atualizados: 0,
            inalterados: 0,
            scripts_pendentes_n3: 0,
            chaves_refs_delegadas: 0,
            colisoes: Vec::new(),
            erros: Vec::new(),
        };

        // 0. Rotinas `rotinas_so` (modo `script` ou `agente`, sempre `dono_motor = antigo`;
        //    scripts e `gate_cmd` nascem `pendente_n3`).
        for ent in &lote.rotinas_so {
            match normalizar_rotina_so_importacao(ent, contas_so_apps, redator) {
                Ok(reg) => {
                    let tem_script = reg.estado_aprovacao_script.is_some();
                    let antes_imp = relatorio.importados + relatorio.atualizados;
                    aplicar_registro_importacao(
                        reg,
                        &mut staging_reg,
                        &mut staging_idx,
                        &mut vistos_no_lote,
                        &mut relatorio,
                        redator,
                    );
                    if tem_script && relatorio.importados + relatorio.atualizados > antes_imp {
                        relatorio.scripts_pendentes_n3 += 1;
                    }
                }
                Err(erro) => relatorio.erros.push(erro_importacao_redigido(
                    OrigemImportacao::RotinaSo,
                    &ent.origem_chave,
                    &erro.codigo,
                    &erro.mensagem,
                    redator,
                )),
            }
        }

        // 1. Rotinas .md
        for ent in &lote.rotinas_md {
            match normalizar_rotina_md_importacao(ent, contas_so_apps, redator) {
                Ok(reg) => aplicar_registro_importacao(
                    reg,
                    &mut staging_reg,
                    &mut staging_idx,
                    &mut vistos_no_lote,
                    &mut relatorio,
                    redator,
                ),
                Err(erro) => relatorio.erros.push(erro_importacao_redigido(
                    OrigemImportacao::RotinaMd,
                    &ent.origem_chave,
                    &erro.codigo,
                    &erro.mensagem,
                    redator,
                )),
            }
        }

        // 2. Scripts crontab (sempre nascem pendente_n3 + dono_motor = antigo)
        for ent in &lote.scripts_crontab {
            match normalizar_script_importacao(ent, contas_so_apps, redator) {
                Ok(reg) => {
                    let antes_imp = relatorio.importados + relatorio.atualizados;
                    aplicar_registro_importacao(
                        reg,
                        &mut staging_reg,
                        &mut staging_idx,
                        &mut vistos_no_lote,
                        &mut relatorio,
                        redator,
                    );
                    if relatorio.importados + relatorio.atualizados > antes_imp {
                        relatorio.scripts_pendentes_n3 += 1;
                    }
                }
                Err(erro) => relatorio.erros.push(erro_importacao_redigido(
                    OrigemImportacao::ScriptCrontab,
                    &ent.origem_chave,
                    &erro.codigo,
                    &erro.mensagem,
                    redator,
                )),
            }
        }

        // 3. Agendados ativos
        for ent in &lote.agendados {
            match normalizar_agendado_importacao(ent, contas_so_apps, redator) {
                Ok(reg) => aplicar_registro_importacao(
                    reg,
                    &mut staging_reg,
                    &mut staging_idx,
                    &mut vistos_no_lote,
                    &mut relatorio,
                    redator,
                ),
                Err(erro) => relatorio.erros.push(erro_importacao_redigido(
                    OrigemImportacao::Agendado,
                    &ent.origem_chave,
                    &erro.codigo,
                    &erro.mensagem,
                    redator,
                )),
            }
        }

        // 4. Referências de chaves (zero valor secreto em claro; delegação ao Caderno 5 §7)
        for ent in &lote.chaves_refs {
            match normalizar_chave_ref_importacao(ent, contas_so_apps, redator) {
                Ok(reg) => {
                    let antes = relatorio.importados + relatorio.atualizados;
                    aplicar_registro_importacao(
                        reg,
                        &mut staging_reg,
                        &mut staging_idx,
                        &mut vistos_no_lote,
                        &mut relatorio,
                        redator,
                    );
                    if relatorio.importados + relatorio.atualizados > antes {
                        relatorio.chaves_refs_delegadas += 1;
                    }
                }
                Err(erro) => relatorio.erros.push(erro_importacao_redigido(
                    OrigemImportacao::ChaveRef,
                    &ent.origem_chave,
                    &erro.codigo,
                    &erro.mensagem,
                    redator,
                )),
            }
        }

        if !ensaiar {
            self.registros = staging_reg;
            self.indice_unico = staging_idx;
        }
        Ok(relatorio)
    }
}

fn redigir_campo_relatorio_importacao(
    texto: &str,
    max_chars: usize,
    redator: &RedatorSegredos,
) -> String {
    let limpo = remover_controles_e_ansi(&redator.redigir(texto).texto);
    let (cortado, _) = truncar_utf8_chars(limpo.trim(), max_chars);
    cortado.to_owned()
}

fn garantir_sem_segredo_importacao(
    valor: &str,
    campo: &str,
    redator: &RedatorSegredos,
) -> Result<(), ErroEsperaViradaC6> {
    if redator.redigir(valor).segredos_redigidos_qtd > 0 {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.segredo_em_claro_proibido",
            format!("{campo} não pode conter segredo em claro; use chaves_refs."),
        ));
    }
    Ok(())
}

fn aplicar_registro_importacao(
    reg: RegistroMigracaoItem,
    staging_reg: &mut BTreeMap<ChaveDedupImportacao, RegistroMigracaoItem>,
    staging_idx: &mut BTreeMap<(String, String, String), ChaveDedupImportacao>,
    vistos_no_lote: &mut BTreeSet<ChaveDedupImportacao>,
    relatorio: &mut RelatorioImportacao,
    redator: &RedatorSegredos,
) {
    if !vistos_no_lote.insert(reg.chave_dedup.clone()) {
        let chave_red = redigir_campo_relatorio_importacao(
            &reg.chave_dedup.origem_chave,
            MAX_ORIGEM_CHAVE_BYTES,
            redator,
        );
        let chave_unica_raw = format!(
            "{}:{}:{}",
            reg.pessoa,
            reg.chave_dedup.origem_tipo.as_str(),
            reg.slug
        );
        relatorio.colisoes.push(ColisaoImportacao {
            origem_tipo: reg.chave_dedup.origem_tipo,
            origem_chave: chave_red.clone(),
            conflita_com_origem_chave: chave_red,
            chave_unica: redigir_campo_relatorio_importacao(&chave_unica_raw, 256, redator),
        });
        return;
    }

    let tipo_idx = reg
        .fonte
        .map_or_else(|| reg.chave_dedup.origem_tipo.as_str(), FonteAgenda::as_str)
        .to_owned();
    let chave_unica_tupla = (reg.pessoa.clone(), tipo_idx.clone(), reg.slug.clone());

    if let Some(dono_atual) = staging_idx.get(&chave_unica_tupla)
        && dono_atual != &reg.chave_dedup
    {
        let chave_unica_raw = format!("{}:{}:{}", reg.pessoa, tipo_idx, reg.slug);
        relatorio.colisoes.push(ColisaoImportacao {
            origem_tipo: reg.chave_dedup.origem_tipo,
            origem_chave: redigir_campo_relatorio_importacao(
                &reg.chave_dedup.origem_chave,
                MAX_ORIGEM_CHAVE_BYTES,
                redator,
            ),
            conflita_com_origem_chave: redigir_campo_relatorio_importacao(
                &dono_atual.origem_chave,
                MAX_ORIGEM_CHAVE_BYTES,
                redator,
            ),
            chave_unica: redigir_campo_relatorio_importacao(&chave_unica_raw, 256, redator),
        });
        return;
    }

    if let Some(anterior) = staging_reg.get(&reg.chave_dedup) {
        if anterior.hash_origem_sha256 == reg.hash_origem_sha256
            && anterior.slug == reg.slug
            && anterior.pessoa == reg.pessoa
            && anterior.lote_virada == reg.lote_virada
        {
            relatorio.inalterados += 1;
            return;
        }
        // Remove índice antigo se slug/pessoa tiverem mudado na atualização.
        let tipo_ant = anterior
            .fonte
            .map_or_else(
                || anterior.chave_dedup.origem_tipo.as_str(),
                FonteAgenda::as_str,
            )
            .to_owned();
        staging_idx.remove(&(anterior.pessoa.clone(), tipo_ant, anterior.slug.clone()));
        staging_idx.insert(chave_unica_tupla, reg.chave_dedup.clone());
        staging_reg.insert(reg.chave_dedup.clone(), reg);
        relatorio.atualizados += 1;
    } else {
        staging_idx.insert(chave_unica_tupla, reg.chave_dedup.clone());
        staging_reg.insert(reg.chave_dedup.clone(), reg);
        relatorio.importados += 1;
    }
}

fn erro_importacao_redigido(
    origem_tipo: OrigemImportacao,
    origem_chave: &str,
    codigo: &str,
    mensagem: &str,
    redator: &RedatorSegredos,
) -> ErroEntradaImportacao {
    ErroEntradaImportacao {
        origem_tipo,
        origem_chave: redigir_campo_relatorio_importacao(
            origem_chave,
            MAX_ORIGEM_CHAVE_BYTES,
            redator,
        ),
        codigo: codigo.to_owned(),
        mensagem_redigida: redigir_campo_relatorio_importacao(mensagem, 300, redator),
    }
}

fn normalizar_origem_chave(
    bruta: &str,
    redator: &RedatorSegredos,
) -> Result<String, ErroEsperaViradaC6> {
    garantir_sem_m73_nem_controle(bruta, "origem_chave")
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(bruta, "origem_chave", redator)?;
    let norm = bruta.trim();
    if norm.is_empty() || norm.len() > MAX_ORIGEM_CHAVE_BYTES {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.origem_chave_invalida",
            format!("origem_chave deve ter entre 1 e {MAX_ORIGEM_CHAVE_BYTES} bytes."),
        ));
    }
    Ok(norm.to_owned())
}

fn gerar_item_id_deterministico(origem_tipo: OrigemImportacao, origem_chave: &str) -> String {
    let base = format!("c6-import-v1\0{}\0{}", origem_tipo.as_str(), origem_chave);
    let hex = sha256_hex(base.as_bytes());
    let prefixo: String = hex.chars().take(32).collect();
    format!("imp_{prefixo}")
}

fn validar_lote_importacao(lote: Option<u8>) -> Result<LoteViradaN6, ErroEsperaViradaC6> {
    match lote.unwrap_or(0) {
        0 => Ok(LoteViradaN6::Lote1Observacao),
        1 => Ok(LoteViradaN6::Lote2NaoCriticas),
        2 => Ok(LoteViradaN6::Lote3Negocio),
        3 => Ok(LoteViradaN6::Lote4CriticasCorte),
        _ => Err(ErroEsperaViradaC6::invalido(
            "importador.lote_invalido",
            "lote_virada deve estar entre 0 e 3.",
        )),
    }
}

fn cron_ou_evento_valido(valor: &str) -> bool {
    let s = valor.trim();
    if let Some(ev) = s.strip_prefix("evento:") {
        return validar_padrao_evento_agenda(ev, "evento").is_ok();
    }
    cron_valido(s)
}

fn normalizar_rotina_so_importacao(
    ent: &EntradaImportacaoRotinaSo,
    contas_so_apps: &BTreeSet<String>,
    redator: &RedatorSegredos,
) -> Result<RegistroMigracaoItem, ErroEsperaViradaC6> {
    let origem_chave = normalizar_origem_chave(&ent.origem_chave, redator)?;
    validar_identificador_simples(&ent.pessoa, "pessoa", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.pessoa, "pessoa", redator)?;
    if contas_so_apps.contains(&ent.pessoa) {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    validar_slug_agenda(&ent.slug)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.slug, "slug", redator)?;
    if let Some(area) = &ent.area_id {
        validar_identificador_simples(area, "area_id", 1, 64)
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        garantir_sem_segredo_importacao(area, "area_id", redator)?;
    }
    let nome = validar_nome_agenda(&ent.nome)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&nome, "nome", redator)?;
    garantir_sem_segredo_importacao(&ent.descricao, "descricao", redator)?;
    if ent.descricao.chars().count() > 500 {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.descricao_longa",
            "descricao excede o limite de 500 caracteres.",
        ));
    }

    let modo_norm = ent.modo.trim().to_ascii_lowercase();
    let fonte = match modo_norm.as_str() {
        "script" => FonteAgenda::Script,
        "agente" => FonteAgenda::RotinaAgente,
        _ => {
            return Err(ErroEsperaViradaC6::invalido(
                "importador.rotina_so_modo_invalido",
                "modo de rotina_so deve ser 'script' ou 'agente'.",
            ));
        }
    };

    let cron_limpo = ent.cron_expr.trim();
    let cron_ok = cron_limpo.is_empty()
        || if fonte == FonteAgenda::Script {
            cron_ou_evento_valido(cron_limpo)
        } else {
            cron_valido(cron_limpo)
        };
    if !cron_ok {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.cron_invalido",
            "Expressão cron ou evento de rotina_so inválida.",
        ));
    }
    let fuso = validar_fuso_iana(&ent.fuso)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    let teto_min = validar_teto_min(ent.teto_min, false)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    if ent.codigo_vazia == Some(0) {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.codigo_vazia_invalido",
            "codigo_vazia deve estar entre 1 e 255.",
        ));
    }
    let lote_virada = validar_lote_importacao(ent.lote_virada)?;

    let item_id = gerar_item_id_deterministico(OrigemImportacao::RotinaSo, &origem_chave);
    let tem_script = ent.tem_script();
    if tem_script {
        garantir_sem_segredo_importacao(&ent.executavel, "executavel", redator)?;
        garantir_sem_segredo_importacao(&ent.cwd_rel, "cwd_rel", redator)?;
        garantir_sem_segredo_importacao(&ent.comando_shell, "comando_shell", redator)?;
        for (k, val) in &ent.env_nao_secreto {
            garantir_sem_segredo_importacao(k, "env_nao_secreto", redator)?;
            garantir_sem_segredo_importacao(val, "env_nao_secreto", redator)?;
        }
        for arg in &ent.args {
            garantir_sem_segredo_importacao(arg, "args", redator)?;
        }
        for chave_ref in &ent.chaves_refs {
            garantir_sem_segredo_importacao(chave_ref, "chaves_refs", redator)?;
        }
        let spec = EntradaScriptC6 {
            item_id: item_id.clone(),
            pessoa: ent.pessoa.clone(),
            area_id: ent.area_id.clone(),
            no_id: None,
            modo_exec: ent.modo_exec,
            executavel: ent.executavel.clone(),
            args: ent.args.clone(),
            comando_shell: ent.comando_shell.clone(),
            cwd_rel: ent.cwd_rel.clone(),
            env_nao_secreto: ent.env_nao_secreto.clone(),
            chaves_refs: ent.chaves_refs.clone(),
        };
        spec.validar()
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    }

    let serializado = serde_json::to_string(&(
        (
            &ent.pessoa,
            &ent.area_id,
            &ent.slug,
            &nome,
            &ent.descricao,
            &modo_norm,
            cron_limpo,
            &fuso,
            ent.ligada,
            teto_min,
        ),
        (
            tem_script,
            ent.modo_exec.as_str(),
            &ent.executavel,
            &ent.args,
            &ent.comando_shell,
            &ent.cwd_rel,
            &ent.env_nao_secreto,
            &ent.chaves_refs,
            ent.codigo_vazia,
            lote_virada.indice_sql(),
        ),
    ))
    .map_err(|_| {
        ErroEsperaViradaC6::invalido(
            "importador.serializacao_falhou",
            "Falha ao normalizar entrada de rotina_so.",
        )
    })?;

    Ok(RegistroMigracaoItem {
        item_id,
        chave_dedup: ChaveDedupImportacao {
            origem_tipo: OrigemImportacao::RotinaSo,
            origem_chave,
        },
        fonte: Some(fonte),
        pessoa: ent.pessoa.clone(),
        slug: ent.slug.clone(),
        dono_motor: DonoMotor::Antigo,
        estado_aprovacao_script: tem_script.then_some(EstadoAprovacaoScript::PendenteN3),
        lote_virada,
        hash_origem_sha256: sha256_hex(serializado.as_bytes()),
        de_agente: false,
    })
}

fn normalizar_rotina_md_importacao(
    ent: &EntradaImportacaoRotinaMd,
    contas_so_apps: &BTreeSet<String>,
    redator: &RedatorSegredos,
) -> Result<RegistroMigracaoItem, ErroEsperaViradaC6> {
    let origem_chave = normalizar_origem_chave(&ent.origem_chave, redator)?;
    validar_identificador_simples(&ent.pessoa, "pessoa", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.pessoa, "pessoa", redator)?;
    if contas_so_apps.contains(&ent.pessoa) {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    validar_slug_agenda(&ent.slug)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.slug, "slug", redator)?;
    if let Some(area) = &ent.area_id {
        validar_identificador_simples(area, "area_id", 1, 64)
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        garantir_sem_segredo_importacao(area, "area_id", redator)?;
    }
    garantir_sem_segredo_importacao(&ent.arquivo_md_rel, "arquivo_md_rel", redator)?;
    garantir_sem_segredo_importacao(&ent.conteudo_md, "conteudo_md", redator)?;
    let arq_rel = validar_pasta_relativa(&ent.arquivo_md_rel, true)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    let rotina = parsear_rotina_md(ent.conteudo_md.as_bytes())
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    let lote_virada = validar_lote_importacao(ent.lote_virada)?;

    let hash_payload = format!(
        "rotina_md\0{}\0{}\0{}\0{}\0{}",
        ent.pessoa,
        ent.area_id.as_deref().unwrap_or(""),
        ent.slug,
        arq_rel,
        rotina.sha256_conteudo
    );
    let chave_dedup = ChaveDedupImportacao {
        origem_tipo: OrigemImportacao::RotinaMd,
        origem_chave: origem_chave.clone(),
    };
    Ok(RegistroMigracaoItem {
        item_id: gerar_item_id_deterministico(OrigemImportacao::RotinaMd, &origem_chave),
        chave_dedup,
        fonte: Some(FonteAgenda::RotinaAgente),
        pessoa: ent.pessoa.clone(),
        slug: ent.slug.clone(),
        dono_motor: DonoMotor::Antigo,
        estado_aprovacao_script: None,
        lote_virada,
        hash_origem_sha256: sha256_hex(hash_payload.as_bytes()),
        de_agente: false,
    })
}

fn normalizar_script_importacao(
    ent: &EntradaImportacaoScript,
    contas_so_apps: &BTreeSet<String>,
    redator: &RedatorSegredos,
) -> Result<RegistroMigracaoItem, ErroEsperaViradaC6> {
    let origem_chave = normalizar_origem_chave(&ent.origem_chave, redator)?;
    validar_identificador_simples(&ent.pessoa, "pessoa", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.pessoa, "pessoa", redator)?;
    if contas_so_apps.contains(&ent.pessoa) {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    validar_slug_agenda(&ent.slug)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.slug, "slug", redator)?;
    if let Some(area) = &ent.area_id {
        validar_identificador_simples(area, "area_id", 1, 64)
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        garantir_sem_segredo_importacao(area, "area_id", redator)?;
    }
    let nome = validar_nome_agenda(&ent.nome)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&nome, "nome", redator)?;
    let cron_limpo = ent.cron_expr.trim();
    if !cron_ou_evento_valido(cron_limpo) {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.cron_invalido",
            "Expressão cron ou evento de script inválida.",
        ));
    }
    let fuso = validar_fuso_iana(&ent.fuso)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    let teto_min = validar_teto_min(ent.teto_min, false)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    let lote_virada = validar_lote_importacao(ent.lote_virada)?;

    // Recusa segredo em claro em qualquer campo do script (`C6-25`).
    garantir_sem_segredo_importacao(&ent.executavel, "executavel", redator)?;
    garantir_sem_segredo_importacao(&ent.cwd_rel, "cwd_rel", redator)?;
    garantir_sem_segredo_importacao(&ent.comando_shell, "comando_shell", redator)?;
    for (k, val) in &ent.env_nao_secreto {
        garantir_sem_segredo_importacao(k, "env_nao_secreto", redator)?;
        garantir_sem_segredo_importacao(val, "env_nao_secreto", redator)?;
    }
    for arg in &ent.args {
        garantir_sem_segredo_importacao(arg, "args", redator)?;
    }
    for chave_ref in &ent.chaves_refs {
        garantir_sem_segredo_importacao(chave_ref, "chaves_refs", redator)?;
    }

    let item_id = gerar_item_id_deterministico(OrigemImportacao::ScriptCrontab, &origem_chave);
    let spec = EntradaScriptC6 {
        item_id: item_id.clone(),
        pessoa: ent.pessoa.clone(),
        area_id: ent.area_id.clone(),
        no_id: None,
        modo_exec: ent.modo_exec,
        executavel: ent.executavel.clone(),
        args: ent.args.clone(),
        comando_shell: ent.comando_shell.clone(),
        cwd_rel: ent.cwd_rel.clone(),
        env_nao_secreto: ent.env_nao_secreto.clone(),
        chaves_refs: ent.chaves_refs.clone(),
    };
    spec.validar()
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;

    let serializado = serde_json::to_string(&(
        &ent.pessoa,
        &ent.area_id,
        &ent.slug,
        &nome,
        cron_limpo,
        &fuso,
        ent.modo_exec.as_str(),
        &ent.executavel,
        &ent.args,
        &ent.comando_shell,
        &ent.cwd_rel,
        &ent.env_nao_secreto,
        &ent.chaves_refs,
        teto_min,
    ))
    .map_err(|_| {
        ErroEsperaViradaC6::invalido(
            "importador.serializacao_falhou",
            "Falha ao normalizar entrada de script.",
        )
    })?;

    Ok(RegistroMigracaoItem {
        item_id,
        chave_dedup: ChaveDedupImportacao {
            origem_tipo: OrigemImportacao::ScriptCrontab,
            origem_chave,
        },
        fonte: Some(FonteAgenda::Script),
        pessoa: ent.pessoa.clone(),
        slug: ent.slug.clone(),
        dono_motor: DonoMotor::Antigo,
        estado_aprovacao_script: Some(EstadoAprovacaoScript::PendenteN3),
        lote_virada,
        hash_origem_sha256: sha256_hex(serializado.as_bytes()),
        de_agente: false,
    })
}

fn normalizar_agendado_importacao(
    ent: &EntradaImportacaoAgendado,
    contas_so_apps: &BTreeSet<String>,
    redator: &RedatorSegredos,
) -> Result<RegistroMigracaoItem, ErroEsperaViradaC6> {
    let origem_chave = normalizar_origem_chave(&ent.origem_chave, redator)?;
    validar_identificador_simples(&ent.pessoa, "pessoa", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.pessoa, "pessoa", redator)?;
    if contas_so_apps.contains(&ent.pessoa) {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    validar_slug_agenda(&ent.slug)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.slug, "slug", redator)?;
    if let Some(area) = &ent.area_id {
        validar_identificador_simples(area, "area_id", 1, 64)
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        garantir_sem_segredo_importacao(area, "area_id", redator)?;
    }
    if let Some(conv) = &ent.conversa_id {
        validar_identificador_simples(conv, "conversa_id", 1, 64)
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        garantir_sem_segredo_importacao(conv, "conversa_id", redator)?;
    }
    let nome = validar_nome_agenda(&ent.nome)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&nome, "nome", redator)?;
    let fuso = validar_fuso_iana(&ent.fuso)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    validar_quando_geral(&ent.quando)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    let quando_texto = ent.quando.como_texto_frontmatter();
    garantir_sem_segredo_importacao(&quando_texto, "quando", redator)?;
    let quando_validado = QuandoAgenda::parse_frontmatter(&quando_texto)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    if let QuandoAgenda::IntervaloMin { minutos } = quando_validado
        && !(INTERVALO_MIN_AGENDADO..=INTERVALO_MAX_AGENDADO).contains(&minutos)
    {
        return Err(ErroEsperaViradaC6::invalido(
            "importador.agendado_intervalo_invalido",
            format!(
                "agendado recorrente aceita intervalo entre {INTERVALO_MIN_AGENDADO} e {INTERVALO_MAX_AGENDADO} minutos."
            ),
        ));
    }
    let lote_virada = validar_lote_importacao(ent.lote_virada)?;

    let hash_payload = format!(
        "agendado\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        ent.pessoa,
        ent.area_id.as_deref().unwrap_or(""),
        ent.conversa_id.as_deref().unwrap_or(""),
        ent.slug,
        nome,
        quando_texto,
        fuso,
        ent.de_agente
    );
    Ok(RegistroMigracaoItem {
        item_id: gerar_item_id_deterministico(OrigemImportacao::Agendado, &origem_chave),
        chave_dedup: ChaveDedupImportacao {
            origem_tipo: OrigemImportacao::Agendado,
            origem_chave,
        },
        fonte: Some(FonteAgenda::Agendado),
        pessoa: ent.pessoa.clone(),
        slug: ent.slug.clone(),
        dono_motor: DonoMotor::Antigo,
        estado_aprovacao_script: None,
        lote_virada,
        hash_origem_sha256: sha256_hex(hash_payload.as_bytes()),
        de_agente: ent.de_agente,
    })
}

fn normalizar_chave_ref_importacao(
    ent: &EntradaImportacaoChaveRef,
    contas_so_apps: &BTreeSet<String>,
    redator: &RedatorSegredos,
) -> Result<RegistroMigracaoItem, ErroEsperaViradaC6> {
    let origem_chave = normalizar_origem_chave(&ent.origem_chave, redator)?;
    validar_identificador_simples(&ent.pessoa, "pessoa", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    garantir_sem_segredo_importacao(&ent.pessoa, "pessoa", redator)?;
    if contas_so_apps.contains(&ent.pessoa) {
        return Err(ErroEsperaViradaC6::somente_apps());
    }
    validar_identificador_simples(&ent.nome_chave, "nome_chave", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    validar_identificador_simples(&ent.cofre_destino, "cofre_destino", 1, 64)
        .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
    if let Some(area) = &ent.area_id {
        validar_identificador_simples(area, "area_id", 1, 64)
            .map_err(|e| ErroEsperaViradaC6::invalido(e.codigo, e.mensagem))?;
        garantir_sem_segredo_importacao(area, "area_id", redator)?;
    }
    garantir_sem_segredo_importacao(&ent.nome_chave, "nome_chave", redator)?;
    garantir_sem_segredo_importacao(&ent.cofre_destino, "cofre_destino", redator)?;

    let slug_chave = ent.nome_chave.to_ascii_lowercase();
    let hash_payload = format!(
        "chave_ref\0{}\0{}\0{}\0{}",
        ent.pessoa,
        ent.area_id.as_deref().unwrap_or(""),
        ent.nome_chave,
        ent.cofre_destino
    );
    Ok(RegistroMigracaoItem {
        item_id: gerar_item_id_deterministico(OrigemImportacao::ChaveRef, &origem_chave),
        chave_dedup: ChaveDedupImportacao {
            origem_tipo: OrigemImportacao::ChaveRef,
            origem_chave,
        },
        fonte: None,
        pessoa: ent.pessoa.clone(),
        slug: slug_chave,
        dono_motor: DonoMotor::Antigo,
        estado_aprovacao_script: None,
        lote_virada: LoteViradaN6::Lote1Observacao,
        hash_origem_sha256: sha256_hex(hash_payload.as_bytes()),
        de_agente: false,
    })
}

// =============================================================================
// C6-27 — Máquina Pura da Virada Gradual em 4 Lotes `N6` (`P1`/`P9`)
// =============================================================================

/// Os 4 lotes sequenciais da virada gradual `N6` (`C6-27`):
/// 1. `Lote1Observacao` (SQL `0`): leitura, piloto e observação;
/// 2. `Lote2NaoCriticas` (SQL `1`): rotinas e timers não críticos;
/// 3. `Lote3Negocio` (SQL `2`): rotinas de negócio / operação principal;
/// 4. `Lote4CriticasCorte` (SQL `3`): críticas + corte definitivo e estabilização `7 d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoteViradaN6 {
    Lote1Observacao,
    Lote2NaoCriticas,
    Lote3Negocio,
    Lote4CriticasCorte,
}

impl LoteViradaN6 {
    pub const fn indice_sql(self) -> u8 {
        match self {
            Self::Lote1Observacao => 0,
            Self::Lote2NaoCriticas => 1,
            Self::Lote3Negocio => 2,
            Self::Lote4CriticasCorte => 3,
        }
    }

    pub const fn numero_humano(self) -> u8 {
        self.indice_sql() + 1
    }

    pub const fn anterior(self) -> Option<Self> {
        match self {
            Self::Lote1Observacao => None,
            Self::Lote2NaoCriticas => Some(Self::Lote1Observacao),
            Self::Lote3Negocio => Some(Self::Lote2NaoCriticas),
            Self::Lote4CriticasCorte => Some(Self::Lote3Negocio),
        }
    }

    pub const fn todos() -> [Self; 4] {
        [
            Self::Lote1Observacao,
            Self::Lote2NaoCriticas,
            Self::Lote3Negocio,
            Self::Lote4CriticasCorte,
        ]
    }
}

/// Estado operacional de cada lote na máquina de virada `N6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoLoteVirada {
    #[default]
    Pendente,
    AguardandoDesligamentoLegado,
    LegadoDesligado,
    AtivoNoNovo,
    Concluido,
    Revertido,
}

/// Prova de snapshot consistente pré-lote (`VACUUM INTO` + `PRAGMA integrity_check == ok`, `C6-27.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPreLote {
    pub snapshot_id: String,
    pub integrity_check_ok: bool,
    pub criado_em_s: i64,
}

/// Estado de um item controlado pela máquina de virada `N6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemViradaN6 {
    pub item_id: String,
    pub lote: LoteViradaN6,
    pub dono_motor: DonoMotor,
    pub legado_ativo: bool,
    pub novo_motor_ativo: bool,
    pub lease_ativo_no_novo: bool,
    pub execucao_ativa_no_legado: bool,
    pub script_pendente_n3: bool,
}

impl ItemViradaN6 {
    /// Cria item inicial sob o executor legado (invariante `legado_ativo && !novo_motor_ativo`).
    pub fn inicial_legado(
        item_id: impl Into<String>,
        lote: LoteViradaN6,
        script_pendente_n3: bool,
    ) -> Self {
        Self {
            item_id: item_id.into(),
            lote,
            dono_motor: DonoMotor::Antigo,
            legado_ativo: true,
            novo_motor_ativo: false,
            lease_ativo_no_novo: false,
            execucao_ativa_no_legado: false,
            script_pendente_n3,
        }
    }

    /// Invariante estrita de zero disparo duplicado por item (`C6-27`, `P1`/`P9`).
    pub const fn invariante_valida(&self) -> bool {
        if self.legado_ativo && self.novo_motor_ativo {
            return false;
        }
        if self.lease_ativo_no_novo && self.execucao_ativa_no_legado {
            return false;
        }
        if self.lease_ativo_no_novo
            && (!matches!(self.dono_motor, DonoMotor::Novo)
                || !self.novo_motor_ativo
                || self.legado_ativo)
        {
            return false;
        }
        if self.execucao_ativa_no_legado && (!self.legado_ativo || self.novo_motor_ativo) {
            return false;
        }
        match self.dono_motor {
            DonoMotor::Novo => !self.legado_ativo,
            DonoMotor::Antigo => !self.novo_motor_ativo,
            DonoMotor::Pausado => !self.novo_motor_ativo,
        }
    }
}

/// Métricas de observação exigidas para fechar um lote (`C6-27.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservacaoLoteN6 {
    pub disparos_duplicados: u64,
    pub disparos_perdidos: u64,
    pub agora_s: i64,
}

/// Máquina pura de estados dos 4 lotes da virada gradual `N6` (`C6-27`, `P1`/`P9`).
/// Mantém em todos os instantes a invariante de **zero disparo duplicado**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaquinaViradaN6 {
    itens: BTreeMap<String, ItemViradaN6>,
    estados_lotes: BTreeMap<LoteViradaN6, EstadoLoteVirada>,
    ativado_em_s: BTreeMap<LoteViradaN6, i64>,
    snapshots_lotes: BTreeMap<LoteViradaN6, SnapshotPreLote>,
}

impl MaquinaViradaN6 {
    /// Inicializa a máquina validando que nenhum item já começa violando a invariante de duplicação.
    pub fn nova(itens_iniciais: Vec<ItemViradaN6>) -> Result<Self, ErroEsperaViradaC6> {
        let mut itens = BTreeMap::new();
        for item in itens_iniciais {
            if !item.invariante_valida() {
                return Err(ErroEsperaViradaC6::conflito(
                    "virada.invariante_duplicacao_violada",
                    format!(
                        "Item '{}' viola a invariante de dono único (legado e novo ativos simultaneamente).",
                        item.item_id
                    ),
                ));
            }
            if itens.insert(item.item_id.clone(), item).is_some() {
                return Err(ErroEsperaViradaC6::invalido(
                    "virada.item_duplicado",
                    "item_id duplicado na inicialização da máquina de virada.",
                ));
            }
        }
        let mut estados_lotes = BTreeMap::new();
        for lote in LoteViradaN6::todos() {
            estados_lotes.insert(lote, EstadoLoteVirada::Pendente);
        }
        Ok(Self {
            itens,
            estados_lotes,
            ativado_em_s: BTreeMap::new(),
            snapshots_lotes: BTreeMap::new(),
        })
    }

    pub fn estado_lote(&self, lote: LoteViradaN6) -> EstadoLoteVirada {
        self.estados_lotes
            .get(&lote)
            .copied()
            .unwrap_or(EstadoLoteVirada::Pendente)
    }

    pub fn item(&self, item_id: &str) -> Option<&ItemViradaN6> {
        self.itens.get(item_id)
    }

    pub fn itens(&self) -> &BTreeMap<String, ItemViradaN6> {
        &self.itens
    }

    /// Verifica a invariante global de zero disparo duplicado em 100% dos itens.
    pub fn invariante_zero_duplicacao_valida(&self) -> bool {
        self.itens.values().all(ItemViradaN6::invariante_valida)
    }

    /// Atualiza o estado de execução em curso de um item (ex.: lease ativo no novo motor),
    /// preservando estritamente a invariante de dono único e zero execução simultânea.
    pub fn atualizar_execucao_item(
        &mut self,
        item_id: &str,
        lease_ativo_no_novo: bool,
        execucao_ativa_no_legado: bool,
    ) -> Result<(), ErroEsperaViradaC6> {
        let Some(item) = self.itens.get_mut(item_id) else {
            return Err(ErroEsperaViradaC6::nao_encontrado(
                "virada.item_nao_encontrado",
                "Item não encontrado na máquina de virada.",
            ));
        };
        let mut candidato = item.clone();
        candidato.lease_ativo_no_novo = lease_ativo_no_novo;
        candidato.execucao_ativa_no_legado = execucao_ativa_no_legado;
        if !candidato.invariante_valida() {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.invariante_duplicacao_violada",
                "Estado de execução viola a invariante de dono único entre legado e novo motor.",
            ));
        }
        item.lease_ativo_no_novo = lease_ativo_no_novo;
        item.execucao_ativa_no_legado = execucao_ativa_no_legado;
        Ok(())
    }

    /// Passo 1: prepara o corte do lote, validando ordem sequencial, snapshot íntegro, zero
    /// execuções em curso (`409 agenda.item_em_execucao`) e zero scripts `pendente_n3`.
    pub fn preparar_lote(
        &mut self,
        lote: LoteViradaN6,
        snapshot: SnapshotPreLote,
    ) -> Result<usize, ErroEsperaViradaC6> {
        if let Some(ant) = lote.anterior()
            && self.estado_lote(ant) != EstadoLoteVirada::Concluido
        {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.ordem_lote_invalida",
                format!(
                    "Lote {} só pode iniciar após a conclusão do Lote {}.",
                    lote.numero_humano(),
                    ant.numero_humano()
                ),
            ));
        }

        let estado_atual = self.estado_lote(lote);
        if !matches!(
            estado_atual,
            EstadoLoteVirada::Pendente | EstadoLoteVirada::Revertido
        ) {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.estado_lote_invalido",
                "Lote não está pronto para preparação.",
            ));
        }

        if snapshot.snapshot_id.trim().is_empty() || !snapshot.integrity_check_ok {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.snapshot_obrigatorio",
                "Snapshot VACUUM INTO com integrity_check == ok é obrigatório antes da virada.",
            ));
        }

        // Validação atômica de 100% dos itens do lote ANTES de mutar qualquer item.
        let ids_lote: Vec<String> = self
            .itens
            .values()
            .filter(|i| i.lote == lote)
            .map(|i| i.item_id.clone())
            .collect();

        for id in &ids_lote {
            if let Some(item) = self.itens.get(id) {
                if item.lease_ativo_no_novo || item.execucao_ativa_no_legado {
                    return Err(ErroEsperaViradaC6::conflito(
                        "agenda.item_em_execucao",
                        format!(
                            "Item '{}' está em execução; transição do lote abortada atomicamente.",
                            item.item_id
                        ),
                    ));
                }
                if item.script_pendente_n3 {
                    return Err(ErroEsperaViradaC6::conflito(
                        "virada.script_sem_aprovacao",
                        format!(
                            "Script '{}' ainda está pendente_n3 e não pode migrar.",
                            item.item_id
                        ),
                    ));
                }
            }
        }

        for id in &ids_lote {
            if let Some(item) = self.itens.get_mut(id) {
                item.dono_motor = DonoMotor::Pausado;
                item.novo_motor_ativo = false;
            }
        }

        self.snapshots_lotes.insert(lote, snapshot);
        self.estados_lotes
            .insert(lote, EstadoLoteVirada::AguardandoDesligamentoLegado);
        Ok(ids_lote.len())
    }

    /// Passo 2: confirma o desligamento efetivo do executor legado para todos os itens do lote.
    pub fn confirmar_desligamento_legado_lote(
        &mut self,
        lote: LoteViradaN6,
    ) -> Result<usize, ErroEsperaViradaC6> {
        if self.estado_lote(lote) != EstadoLoteVirada::AguardandoDesligamentoLegado {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.estado_lote_invalido",
                "Lote não está aguardando confirmação de desligamento legado.",
            ));
        }

        let ids_lote: Vec<String> = self
            .itens
            .values()
            .filter(|i| i.lote == lote)
            .map(|i| i.item_id.clone())
            .collect();

        for id in &ids_lote {
            if let Some(item) = self.itens.get(id)
                && (item.execucao_ativa_no_legado || item.lease_ativo_no_novo)
            {
                return Err(ErroEsperaViradaC6::conflito(
                    "agenda.item_em_execucao",
                    format!(
                        "Item '{}' ainda possui execução ativa; aguarde o término antes de confirmar.",
                        item.item_id
                    ),
                ));
            }
        }

        for id in &ids_lote {
            if let Some(item) = self.itens.get_mut(id) {
                item.legado_ativo = false;
                item.novo_motor_ativo = false;
                item.dono_motor = DonoMotor::Pausado;
            }
        }
        self.estados_lotes
            .insert(lote, EstadoLoteVirada::LegadoDesligado);
        Ok(ids_lote.len())
    }

    /// Passo 3: ativa o lote no novo motor (`dono_motor = Novo`), recusando estritamente se o
    /// legado não tiver confirmado desligamento (`409 virada.legado_ainda_ativo`).
    pub fn ativar_lote_no_novo_motor(
        &mut self,
        lote: LoteViradaN6,
        agora_s: i64,
    ) -> Result<usize, ErroEsperaViradaC6> {
        if self.estado_lote(lote) != EstadoLoteVirada::LegadoDesligado {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.legado_ainda_ativo",
                "É obrigatório confirmar o desligamento do legado antes de ativar o lote no novo motor.",
            ));
        }

        let ids_lote: Vec<String> = self
            .itens
            .values()
            .filter(|i| i.lote == lote)
            .map(|i| i.item_id.clone())
            .collect();

        for id in &ids_lote {
            if let Some(item) = self.itens.get(id) {
                if item.lease_ativo_no_novo {
                    return Err(ErroEsperaViradaC6::conflito(
                        "agenda.item_em_execucao",
                        format!("Item '{}' possui lease ativo no novo motor.", item.item_id),
                    ));
                }
                if item.legado_ativo || item.execucao_ativa_no_legado {
                    return Err(ErroEsperaViradaC6::conflito(
                        "virada.legado_ainda_ativo",
                        format!("Item '{}' ainda está ativo no legado.", item.item_id),
                    ));
                }
                if item.script_pendente_n3 {
                    return Err(ErroEsperaViradaC6::conflito(
                        "virada.script_sem_aprovacao",
                        format!("Script '{}' exige aprovação Nível 3.", item.item_id),
                    ));
                }
            }
        }

        for id in &ids_lote {
            if let Some(item) = self.itens.get_mut(id) {
                item.dono_motor = DonoMotor::Novo;
                item.novo_motor_ativo = true;
            }
        }
        self.ativado_em_s.insert(lote, agora_s);
        self.estados_lotes
            .insert(lote, EstadoLoteVirada::AtivoNoNovo);
        Ok(ids_lote.len())
    }

    /// Passo 4: conclui o lote após observação limpa (`0` duplicados, `0` perdidos; no Lote 4
    /// exige janela contínua de estabilização de `7 dias`, fail-closed sob recuo de relógio).
    pub fn concluir_lote(
        &mut self,
        lote: LoteViradaN6,
        obs: ObservacaoLoteN6,
    ) -> Result<(), ErroEsperaViradaC6> {
        if self.estado_lote(lote) != EstadoLoteVirada::AtivoNoNovo {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.estado_lote_invalido",
                "Lote precisa estar ativo no novo motor para ser concluído.",
            ));
        }
        if obs.disparos_duplicados > 0 || obs.disparos_perdidos > 0 {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.observacao_reprovada",
                "Lote reprovado na observação: existem disparos duplicados ou perdidos.",
            ));
        }
        let inicio_s = self.ativado_em_s.get(&lote).copied().unwrap_or(i64::MAX);
        // Fail-closed sob recuo de relógio.
        if obs.agora_s < inicio_s {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.relogio_recuado",
                "Recuo de relógio detectado na observação do lote.",
            ));
        }

        if lote == LoteViradaN6::Lote4CriticasCorte {
            let decorrido = obs.agora_s.saturating_sub(inicio_s);
            if decorrido < JANELA_ESTABILIZACAO_N6_S {
                return Err(ErroEsperaViradaC6::conflito(
                    "virada.estabilizacao_incompleta",
                    "Lote 4 exige janela contínua de 7 dias de estabilização antes do encerramento.",
                ));
            }
            if !self
                .itens
                .values()
                .all(|i| i.dono_motor == DonoMotor::Novo && !i.legado_ativo)
            {
                return Err(ErroEsperaViradaC6::conflito(
                    "virada.itens_pendentes",
                    "Nem todos os itens estão em dono_motor = novo com legado desligado.",
                ));
            }
        }

        self.estados_lotes.insert(lote, EstadoLoteVirada::Concluido);
        Ok(())
    }

    /// Rollback atômico de um lote (`P9`):
    /// - Bloqueia se houver `lease_ativo_no_novo` em qualquer item do lote (`409 agenda.item_em_execucao`);
    /// - Desliga no novo motor (`novo_motor_ativo = false`) e devolve ao legado (`dono_motor = Antigo`,
    ///   `legado_ativo = true`) atomicamente, preservando `0` janelas de disparo duplo.
    pub fn rollback_lote(&mut self, lote: LoteViradaN6) -> Result<usize, ErroEsperaViradaC6> {
        let estado = self.estado_lote(lote);
        if matches!(estado, EstadoLoteVirada::Pendente) {
            return Err(ErroEsperaViradaC6::conflito(
                "virada.lote_nao_iniciado",
                "Lote ainda está pendente; nada a reverter.",
            ));
        }

        // Impede rollback de lote anterior enquanto lote posterior já saiu de Pendente/Revertido.
        for outro in LoteViradaN6::todos() {
            if outro > lote
                && !matches!(
                    self.estado_lote(outro),
                    EstadoLoteVirada::Pendente | EstadoLoteVirada::Revertido
                )
            {
                return Err(ErroEsperaViradaC6::conflito(
                    "virada.rollback_fora_de_ordem",
                    "Reverta primeiro os lotes posteriores antes de reverter este lote.",
                ));
            }
        }

        let ids_lote: Vec<String> = self
            .itens
            .values()
            .filter(|i| i.lote == lote)
            .map(|i| i.item_id.clone())
            .collect();

        for id in &ids_lote {
            if let Some(item) = self.itens.get(id)
                && item.lease_ativo_no_novo
            {
                return Err(ErroEsperaViradaC6::conflito(
                    "agenda.item_em_execucao",
                    format!(
                        "Item '{}' está executando no novo motor; encerre antes do rollback.",
                        item.item_id
                    ),
                ));
            }
        }

        for id in &ids_lote {
            if let Some(item) = self.itens.get_mut(id) {
                item.novo_motor_ativo = false;
                item.dono_motor = DonoMotor::Antigo;
                item.legado_ativo = true;
            }
        }

        self.ativado_em_s.remove(&lote);
        self.estados_lotes.insert(lote, EstadoLoteVirada::Revertido);
        Ok(ids_lote.len())
    }
}

// =============================================================================
// C6-28 — Validador de Limpeza de Wrappers Transitórios (`P14`)
// =============================================================================

/// Tipos de wrapper transitório rastreados em `agenda_wrappers_telemetria` (`C6-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoWrapperTransitorio {
    Cron,
    Aviso,
    DrenoAvisoArquivo,
}

/// Estado de um wrapper transitório no inventário operacional (`C6-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoWrapperTransitorio {
    Ativo,
    DesativadoMasPresente,
    Removido,
}

/// Entrada do inventário de wrappers transitórios (`C6-28.2/.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaInventarioWrapper {
    pub identificador: String,
    pub tipo: TipoWrapperTransitorio,
    pub fora_do_repositorio: bool,
    pub estado: EstadoWrapperTransitorio,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultimo_uso_em_s: Option<i64>,
}

/// Evento de telemetria de uso de wrapper transitório (`agenda_wrappers_telemetria`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntradaTelemetriaWrapper {
    pub wrapper_tipo: TipoWrapperTransitorio,
    pub chamador_resumo: String,
    pub pessoa: String,
    pub em_s: i64,
}

/// Relatório determinístico do portão bloqueante `P14` (`C6-28.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatorioValidacaoP14 {
    pub pronto_para_fechar_p14: bool,
    pub wrappers_ativos: Vec<String>,
    pub wrappers_nao_removidos: Vec<String>,
    pub wrappers_dentro_do_repositorio: Vec<String>,
    pub invocacoes_na_janela: usize,
    pub scripts_pendentes_migracao: Vec<String>,
    pub bloqueios: Vec<String>,
}

/// Avalia se o critério bloqueante `P14` (`C6-28`) está cumprido:
/// - Bloqueia se restar qualquer wrapper `Ativo` ou `DesativadoMasPresente`;
/// - Bloqueia se algum wrapper estiver dentro do repositório do produto (`!fora_do_repositorio`);
/// - Bloqueia se houver qualquer invocação em `telemetria` dentro da `janela_observacao_s`
///   (tratando timestamps futuros `em_s > agora_s` de forma **fail-closed** como ativos na janela);
/// - Bloqueia se restar qualquer script operacional não migrado para `orq-cron`/`orq-aviso`.
pub fn validar_conclusao_p14(
    inventario: &[EntradaInventarioWrapper],
    telemetria: &[EntradaTelemetriaWrapper],
    janela_observacao_s: i64,
    agora_s: i64,
    scripts_pendentes_migracao: &[String],
) -> RelatorioValidacaoP14 {
    let mut wrappers_ativos = Vec::new();
    let mut wrappers_nao_removidos = Vec::new();
    let mut wrappers_dentro_do_repositorio = Vec::new();
    let mut bloqueios = Vec::new();

    if janela_observacao_s <= 0 {
        bloqueios.push("p14.janela_observacao_invalida".to_owned());
    }

    let mut invocacoes_na_janela = 0usize;
    for ent in inventario {
        if !ent.fora_do_repositorio {
            wrappers_dentro_do_repositorio.push(ent.identificador.clone());
        }
        match ent.estado {
            EstadoWrapperTransitorio::Ativo => {
                wrappers_ativos.push(ent.identificador.clone());
                wrappers_nao_removidos.push(ent.identificador.clone());
            }
            EstadoWrapperTransitorio::DesativadoMasPresente => {
                wrappers_nao_removidos.push(ent.identificador.clone());
            }
            EstadoWrapperTransitorio::Removido => {}
        }
        // Fail-closed também sobre `ultimo_uso_em_s` do inventário (mesmo com telemetria vazia).
        if let Some(ultimo_uso) = ent.ultimo_uso_em_s {
            if janela_observacao_s > 0 {
                let efetivo = ultimo_uso.min(agora_s);
                if agora_s.saturating_sub(efetivo) < janela_observacao_s {
                    invocacoes_na_janela += 1;
                }
            } else {
                invocacoes_na_janela += 1;
            }
        }
    }

    if !wrappers_dentro_do_repositorio.is_empty() {
        bloqueios.push("p14.wrapper_dentro_do_repositorio".to_owned());
    }
    if !wrappers_ativos.is_empty() {
        bloqueios.push("p14.wrappers_ativos_restantes".to_owned());
    }
    if !wrappers_nao_removidos.is_empty() {
        bloqueios.push("p14.wrappers_nao_removidos".to_owned());
    }

    if janela_observacao_s > 0 {
        for ev in telemetria {
            // Fail-closed sob recuo de relógio: evento futuro (`ev.em_s > agora_s`) conta como
            // ocorrido dentro da janela e impede o fechamento prematuro de P14.
            let efetivo = ev.em_s.min(agora_s);
            if agora_s.saturating_sub(efetivo) < janela_observacao_s {
                invocacoes_na_janela += 1;
            }
        }
    } else if !telemetria.is_empty() {
        invocacoes_na_janela = telemetria.len();
    }

    if invocacoes_na_janela > 0 {
        bloqueios.push("p14.telemetria_wrapper_nao_zerada".to_owned());
    }

    let pendentes: Vec<String> = scripts_pendentes_migracao
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if !pendentes.is_empty() {
        bloqueios.push("p14.scripts_nao_migrados".to_owned());
    }

    RelatorioValidacaoP14 {
        pronto_para_fechar_p14: bloqueios.is_empty(),
        wrappers_ativos,
        wrappers_nao_removidos,
        wrappers_dentro_do_repositorio,
        invocacoes_na_janela,
        scripts_pendentes_migracao: pendentes,
        bloqueios,
    }
}
