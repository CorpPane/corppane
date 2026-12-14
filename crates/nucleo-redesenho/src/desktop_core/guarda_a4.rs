#![forbid(unsafe_code)]

//! Guarda de integridade da prova humana de 2 passos (`A4`) e cursor público versionado `g1:<n>`
//! (`CM-28`, `CM-29`, `R1-DSK-10`, `M-17`).
//!
//! Invariantes bloqueantes:
//! - Cursor público tem formato estrito `g1:<n>` (rejeita sem versão, outra versão ou acima do
//!   último `seq_global` entregue à sessão/aparelho).
//! - `visto_ate_evento_id` vem **exclusivamente** do renderizador (UI): a camada Rust jamais
//!   preenche `visto_ate_evento_id` ausente nem o infla a partir do cursor SSE mantido no nativo.
//! - `origem_entrada` pertence à lista fechada (`app | notificacao | fila_offline | ditado |
//!   compartilhar`) e a camada Rust só pode **rebaixar** (`app -> fila_offline | notificacao`),
//!   **nunca promover** para `app`.

use serde::{Deserialize, Serialize};

use crate::desktop_core::ErroDesktop;

/// Prefixo canônico da versão 1 do cursor público de `eventos_consumo` (`CM-29.1`).
pub const PREFIXO_CURSOR_PUBLICO: &str = "g1:";

/// Cursor público versionado `g1:<seq_global>` (`CM-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CursorPublico {
    pub seq_global: u64,
}

impl CursorPublico {
    pub const fn novo(seq_global: u64) -> Self {
        Self { seq_global }
    }

    pub fn formatar(&self) -> String {
        format_cursor(self.seq_global)
    }
}

fn format_cursor(seq_global: u64) -> String {
    format!("{PREFIXO_CURSOR_PUBLICO}{seq_global}")
}

/// Formata um `seq_global` no formato público versionado `g1:<n>`.
pub fn formatar_cursor_publico(seq_global: u64) -> String {
    format_cursor(seq_global)
}

/// Analisa estritamente um cursor público versionado `g1:<n>` (`CM-28.1`, `CM-29.1-2`).
///
/// Rejeita com `409` qualquer valor sem prefixo `g1:`, versão desconhecida (`g2:`), espaços,
/// sinais, caracteres não numéricos ou zeros à esquerda não canônicos (ex.: `g1:01`).
pub fn parsear_cursor_publico(bruto: &str) -> Result<CursorPublico, ErroDesktop> {
    let Some(resto) = bruto.strip_prefix(PREFIXO_CURSOR_PUBLICO) else {
        return Err(ErroDesktop::conflito(
            "cursor.versao_invalida",
            "Cursor público deve usar o formato versionado g1:<n>.",
        )
        .com_regra("CM-28.1/CM-29.2"));
    };

    if resto.is_empty() || !resto.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroDesktop::conflito(
            "cursor.formato_invalido",
            "Número de sequência do cursor g1:<n> é inválido.",
        )
        .com_regra("CM-28.1/CM-29.1"));
    }

    if resto.len() > 1 && resto.as_bytes().first() == Some(&b'0') {
        return Err(ErroDesktop::conflito(
            "cursor.formato_nao_canonico",
            "Cursor g1:<n> não aceita zeros à esquerda.",
        )
        .com_regra("CM-29.1"));
    }

    let seq = resto.parse::<u64>().map_err(|_| {
        ErroDesktop::conflito(
            "cursor.fora_do_intervalo",
            "Sequência do cursor g1:<n> excede o limite suportado.",
        )
        .com_regra("CM-29.1")
    })?;

    Ok(CursorPublico::novo(seq))
}

/// Lista fechada de origens de entrada aceitas no contrato `CM-28.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemEntrada {
    App,
    Notificacao,
    FilaOffline,
    Ditado,
    Compartilhar,
}

impl OrigemEntrada {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Notificacao => "notificacao",
            Self::FilaOffline => "fila_offline",
            Self::Ditado => "ditado",
            Self::Compartilhar => "compartilhar",
        }
    }

    pub const fn elegivel_prova_a4(&self) -> bool {
        matches!(self, Self::App)
    }
}

/// Rebaixamento explícito que a camada nativa pode aplicar sobre `origem_entrada` (`CM-28.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebaixamentoOrigem {
    Nenhum,
    FilaOffline,
    Notificacao,
}

/// Aplica rebaixamento unidirecional em `origem_entrada` (`CM-28.2`, `R1-DSK-10`):
/// - `Nenhum`: preserva exatamente a origem recebida da UI.
/// - `FilaOffline`: rebaixa `App` para `FilaOffline`; se já não era `App`, nunca promove.
/// - `Notificacao`: rebaixa `App` para `Notificacao`; se já não era `App`, nunca promove.
pub const fn rebaixar_origem(
    origem_ui: OrigemEntrada,
    rebaixamento: RebaixamentoOrigem,
) -> OrigemEntrada {
    match rebaixamento {
        RebaixamentoOrigem::Nenhum => origem_ui,
        RebaixamentoOrigem::FilaOffline => match origem_ui {
            OrigemEntrada::App => OrigemEntrada::FilaOffline,
            outra => outra,
        },
        RebaixamentoOrigem::Notificacao => match origem_ui {
            OrigemEntrada::App => OrigemEntrada::Notificacao,
            outra => outra,
        },
    }
}

/// Valida uma transição explícita de `origem_entrada` na camada nativa, recusando com `403`
/// qualquer tentativa de promover uma origem não-`app` para `app` (`CM-28.2`, `R1-DSK-10`).
pub fn tentar_alterar_origem(
    atual: OrigemEntrada,
    destino: OrigemEntrada,
) -> Result<OrigemEntrada, ErroDesktop> {
    if atual == destino {
        return Ok(destino);
    }
    if destino == OrigemEntrada::App {
        return Err(ErroDesktop::proibido(
            "a4.promocao_origem_proibida",
            "A camada nativa não pode promover origem_entrada para 'app'.",
        )
        .com_regra("CM-28.2/R1-DSK-10"));
    }
    Ok(destino)
}

/// Rastreador local do último `seq_global` entregue ao aparelho (SSE/delta) separado
/// explicitamente do cursor renderizado na UI (`CM-28.2`, `CM-28.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RastreadorEntregaA4 {
    ultimo_seq_entregue_sse: Option<CursorPublico>,
}

impl RastreadorEntregaA4 {
    pub const fn novo() -> Self {
        Self {
            ultimo_seq_entregue_sse: None,
        }
    }

    /// Registra o recebimento de um evento SSE/delta no transporte nativo.
    /// Este valor **nunca** é injetado em `visto_ate_evento_id`; serve apenas para reconexão
    /// (`Last-Event-ID`) e para barrar cursores adiantados acima do último entregue.
    pub fn registrar_entregue_sse(
        &mut self,
        cursor_bruto: &str,
    ) -> Result<CursorPublico, ErroDesktop> {
        let cursor = parsear_cursor_publico(cursor_bruto)?;
        match self.ultimo_seq_entregue_sse {
            Some(atual) if cursor.seq_global < atual.seq_global => Ok(atual),
            _ => {
                self.ultimo_seq_entregue_sse = Some(cursor);
                Ok(cursor)
            }
        }
    }

    /// Retorna o cursor mais alto entregue no transporte SSE (apenas para `Last-Event-ID` / delta).
    pub const fn ultimo_entregue(&self) -> Option<CursorPublico> {
        self.ultimo_seq_entregue_sse
    }
}

/// Metadados validados pela guarda `A4` prontos para envio ao servidor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadadosA4Validados {
    pub visto_ate_evento_id: Option<String>,
    pub origem_entrada: OrigemEntrada,
    pub auxiliado_por_ditado: bool,
}

/// Prepara os metadados `A4` para encaminhamento pela ponte nativa (`CM-28.2`, `R1-DSK-10`):
/// - Nunca preenche `visto_ate_evento_id` a partir de `rastreador` quando a UI enviou `None`.
/// - Nunca infla o cursor da UI mesmo quando `rastreador.ultimo_entregue()` estiver à frente.
/// - Recusa com `409` se o cursor da UI estiver sem versão ou acima de `rastreador.ultimo_entregue()`.
/// - Aplica apenas rebaixamento seguro em `origem_entrada` (nunca promove para `app`).
pub fn preparar_metadados_a4(
    visto_ate_renderizador: Option<&str>,
    origem_renderizador: OrigemEntrada,
    auxiliado_por_ditado: bool,
    rebaixamento: RebaixamentoOrigem,
    rastreador: &RastreadorEntregaA4,
) -> Result<MetadadosA4Validados, ErroDesktop> {
    let visto_validado = match visto_ate_renderizador {
        None => None,
        Some(bruto) => {
            let cursor = parsear_cursor_publico(bruto)?;
            if let Some(limite) = rastreador.ultimo_entregue()
                && cursor.seq_global > limite.seq_global
            {
                return Err(ErroDesktop::conflito(
                    "cursor.acima_do_entregue",
                    format!(
                        "visto_ate_evento_id ({}) excede o último cursor entregue ({}).",
                        cursor.formatar(),
                        limite.formatar()
                    ),
                )
                .com_regra("CM-28.3/R1-DSK-10"));
            }
            Some(cursor.formatar())
        }
    };

    let origem_final = rebaixar_origem(origem_renderizador, rebaixamento);
    let ditado_final = auxiliado_por_ditado && origem_final == OrigemEntrada::App;

    Ok(MetadadosA4Validados {
        visto_ate_evento_id: visto_validado,
        origem_entrada: origem_final,
        auxiliado_por_ditado: ditado_final,
    })
}

/// Variante de [`preparar_metadados_a4`] para rotas onde `visto_ate_evento_id` vindo do
/// renderizador é obrigatório (recusa `None` sem fabricar cursor pelo SSE).
pub fn preparar_metadados_a4_obrigatorio(
    visto_ate_renderizador: Option<&str>,
    origem_renderizador: OrigemEntrada,
    auxiliado_por_ditado: bool,
    rebaixamento: RebaixamentoOrigem,
    rastreador: &RastreadorEntregaA4,
) -> Result<MetadadosA4Validados, ErroDesktop> {
    let Some(bruto) = visto_ate_renderizador else {
        return Err(ErroDesktop::conflito(
            "a4.cursor_renderizador_ausente",
            "visto_ate_evento_id deve ser informado pelo renderizador e não pode ser fabricado pela camada nativa.",
        )
        .com_regra("CM-28.2/R1-DSK-10"));
    };
    preparar_metadados_a4(
        Some(bruto),
        origem_renderizador,
        auxiliado_por_ditado,
        rebaixamento,
        rastreador,
    )
}

/// Avalia cumulativamente as 4 condições da prova humana de 2 passos (`CM-28.4`).
pub fn satisfaz_prova_2_passos(
    visto_ate_evento_id: &str,
    seq_global_do_pedido: u64,
    ultimo_seq_global_entregue: u64,
    origem_entrada: OrigemEntrada,
    online_sincrono: bool,
    aparelho_desbloqueado: bool,
    tipo_ator: &str,
) -> Result<bool, ErroDesktop> {
    let cursor = parsear_cursor_publico(visto_ate_evento_id)?;
    if cursor.seq_global > ultimo_seq_global_entregue {
        return Err(ErroDesktop::conflito(
            "cursor.acima_do_entregue",
            "visto_ate_evento_id acima do último seq_global entregue.",
        )
        .com_regra("CM-28.3"));
    }

    Ok(cursor.seq_global >= seq_global_do_pedido
        && origem_entrada.elegivel_prova_a4()
        && online_sincrono
        && aparelho_desbloqueado
        && tipo_ator == "pessoa")
}
