#![forbid(unsafe_code)]

//! Estado da bandeja do sistema, proteção ativa ao fechar, autosave atômico de geometria/abas
//! e retomada pós-suspensão (`D-1`, `D-7`, `D-14`, `D-16`, `D-17`, `D-18`, `D-26`, `TD-4`, `TD-6`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use nucleo_arquivos_eventos::texto::{definir_permissao, hex_aleatorio, ler_arquivo_limitado};
use serde::{Deserialize, Serialize};

use crate::desktop_core::ErroDesktop;
use crate::desktop_core::guarda_a4::parsear_cursor_publico;

const LARGURA_MIN_JANELA: u32 = 1024;
const ALTURA_MIN_JANELA: u32 = 600;
const MAX_AUTOSAVE_BYTES: usize = 2 * 1024 * 1024;

/// Topologia de operação do App Desktop (`D-18`, `TD-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologiaDesktop {
    Sozinho,
    No,
    Cliente,
}

/// Estado da conexão com a Base na VPS (`D-14`, `D-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoConexaoBase {
    Conectada,
    Reconectando,
    Offline,
    NaoAplicavel,
}

/// Cor do ponto de estado exibido sobre o ícone dourado da bandeja (`D-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorPontoBandeja {
    Neutro,
    Verde,
    Amarelo,
    Vermelho,
}

/// Ações do menu de contexto nativo da bandeja (`D-14`, `D-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoMenuBandeja {
    AbrirOrquestrador,
    NovoPedido,
    AbrirPorTi,
    StatusTopologiaSomenteLeitura,
    AbrirNoNavegadorReserva,
    SilenciarAvisos1h,
    SairComSeguranca,
}

/// Item renderizável no menu de contexto da bandeja (`D-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMenuBandeja {
    pub rotulo: String,
    pub acao: AcaoMenuBandeja,
    pub clicavel: bool,
}

/// Estado vivo do subsistema residente da bandeja e do ciclo de vida WebView2 (`D-1`, `D-14`, `D-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoBandeja {
    pub por_ti_pendentes: u32,
    pub turnos_locais_ativos: u32,
    pub conexao_base: EstadoConexaoBase,
    pub topologia: TopologiaDesktop,
    pub silenciado_ate_s: Option<i64>,
    pub core_ativo: bool,
    pub webview_hibernada: bool,
    pub webviews_filhas_ativas: u32,
    pub fechar_para_bandeja: bool,
}

impl EstadoBandeja {
    pub fn novo(topologia: TopologiaDesktop) -> Self {
        let conexao_base = match topologia {
            TopologiaDesktop::Sozinho => EstadoConexaoBase::NaoAplicavel,
            TopologiaDesktop::No | TopologiaDesktop::Cliente => EstadoConexaoBase::Conectada,
        };
        Self {
            por_ti_pendentes: 0,
            turnos_locais_ativos: 0,
            conexao_base,
            topologia,
            silenciado_ate_s: None,
            core_ativo: true,
            webview_hibernada: false,
            webviews_filhas_ativas: 0,
            fechar_para_bandeja: true,
        }
    }

    /// Cor de prioridade no ícone da bandeja (`D-14`):
    /// - Vermelho se desconectado da Base nos modos `No`/`Cliente`.
    /// - Amarelo (`#f6d419`) se `Por ti > 0`.
    /// - Verde se há turnos locais ativos rodando no PC.
    /// - Neutro caso contrário.
    pub fn cor_ponto(&self) -> CorPontoBandeja {
        if matches!(
            self.topologia,
            TopologiaDesktop::No | TopologiaDesktop::Cliente
        ) && matches!(
            self.conexao_base,
            EstadoConexaoBase::Offline | EstadoConexaoBase::Reconectando
        ) {
            return CorPontoBandeja::Vermelho;
        }
        if self.por_ti_pendentes > 0 {
            return CorPontoBandeja::Amarelo;
        }
        if self.turnos_locais_ativos > 0 {
            return CorPontoBandeja::Verde;
        }
        CorPontoBandeja::Neutro
    }

    pub fn badge_por_ti(&self) -> Option<u32> {
        (self.por_ti_pendentes > 0).then_some(self.por_ti_pendentes)
    }

    /// Rótulo sincronizado entre `.desk-topo-ind` na rail e a bandeja (`D-18`).
    pub fn rotulo_topologia(&self) -> &'static str {
        match (self.topologia, self.conexao_base) {
            (TopologiaDesktop::Sozinho, _) => "Sozinho · Este PC",
            (TopologiaDesktop::No, EstadoConexaoBase::Conectada) => "Nó · VPS conectada",
            (TopologiaDesktop::No, EstadoConexaoBase::Reconectando) => "Nó · Reconectando…",
            (TopologiaDesktop::No, _) => "Nó · Offline",
            (TopologiaDesktop::Cliente, EstadoConexaoBase::Conectada) => "VPS conectada",
            (TopologiaDesktop::Cliente, EstadoConexaoBase::Reconectando) => "Reconectando…",
            (TopologiaDesktop::Cliente, _) => "Offline",
        }
    }

    /// Indica se o seletor `Onde: VPS | Meu PC` (`Ctrl+L`) está habilitado na Caixa (`D-18`).
    pub const fn seletor_onde_habilitado(&self) -> bool {
        matches!(self.topologia, TopologiaDesktop::No)
    }

    /// Hiberna a janela destruindo a WebView2 principal e todas as webviews filhas (`0 MB`),
    /// mantendo o core Rust e todos os turnos locais rodando intactos (`D-1`, `D-16`).
    pub fn hibernar_webview(&mut self) {
        self.webview_hibernada = true;
        self.webviews_filhas_ativas = 0;
        self.core_ativo = true;
    }

    /// Reabre/recria a janela a partir da bandeja sem reiniciar o core Rust (`D-1`).
    pub fn restaurar_webview(&mut self) {
        self.webview_hibernada = false;
        self.core_ativo = true;
    }

    /// Silencia avisos por 1 hora (`D-14`).
    pub fn silenciar_por_1h(&mut self, agora_s: i64) {
        self.silenciado_ate_s = Some(agora_s.saturating_add(3_600));
    }

    pub fn avisos_silenciados(&self, agora_s: i64) -> bool {
        self.silenciado_ate_s.is_some_and(|ate| agora_s < ate)
    }

    /// Monta os 7 itens oficiais do menu de contexto da bandeja (`D-14`, `D-26`).
    pub fn itens_menu(&self) -> Vec<ItemMenuBandeja> {
        let topologia_nome = match self.topologia {
            TopologiaDesktop::Sozinho => "Sozinho",
            TopologiaDesktop::No => "Nó",
            TopologiaDesktop::Cliente => "Cliente",
        };
        vec![
            ItemMenuBandeja {
                rotulo: "Abrir Orquestrador".to_string(),
                acao: AcaoMenuBandeja::AbrirOrquestrador,
                clicavel: true,
            },
            ItemMenuBandeja {
                rotulo: "Novo pedido".to_string(),
                acao: AcaoMenuBandeja::NovoPedido,
                clicavel: true,
            },
            ItemMenuBandeja {
                rotulo: format!("Por ti ({} pendentes)", self.por_ti_pendentes),
                acao: AcaoMenuBandeja::AbrirPorTi,
                clicavel: true,
            },
            ItemMenuBandeja {
                rotulo: format!("Topologia: {topologia_nome}"),
                acao: AcaoMenuBandeja::StatusTopologiaSomenteLeitura,
                clicavel: false,
            },
            ItemMenuBandeja {
                rotulo: "Abrir no navegador (reserva)".to_string(),
                acao: AcaoMenuBandeja::AbrirNoNavegadorReserva,
                clicavel: true,
            },
            ItemMenuBandeja {
                rotulo: "Silenciar avisos (1 h)".to_string(),
                acao: AcaoMenuBandeja::SilenciarAvisos1h,
                clicavel: true,
            },
            ItemMenuBandeja {
                rotulo: "Sair com segurança".to_string(),
                acao: AcaoMenuBandeja::SairComSeguranca,
                clicavel: true,
            },
        ]
    }
}

/// Riscos ativos verificados no fechamento da janela (`D-16`, `TD-4`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiscoFechamento {
    pub turnos_locais_ativos: u32,
    pub agendamentos_em_curso: u32,
    pub abas_sujas: u32,
    pub ditado_gravando: bool,
    pub envios_em_voo: u32,
}

impl RiscoFechamento {
    pub const fn tem_risco_ativo(&self) -> bool {
        self.turnos_locais_ativos > 0
            || self.agendamentos_em_curso > 0
            || self.abas_sujas > 0
            || self.ditado_gravando
            || self.envios_em_voo > 0
    }

    pub fn motivos(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.turnos_locais_ativos > 0 {
            out.push("turnos_locais_ativos");
        }
        if self.agendamentos_em_curso > 0 {
            out.push("agendamentos_em_curso");
        }
        if self.abas_sujas > 0 {
            out.push("abas_sujas");
        }
        if self.ditado_gravando {
            out.push("ditado_gravando");
        }
        if self.envios_em_voo > 0 {
            out.push("envios_em_voo");
        }
        out
    }
}

/// Ação imediata ao fechar quando não há risco ativo (`D-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoFecharSemRisco {
    HibernarNaBandeja,
    EncerrarLimpo,
}

/// Exatamente as 3 opções do diálogo de proteção ativa ao fechar (`D-16`, `TD-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpcaoDialogoFechamento {
    /// Padrão: destrói WebView2 + filhas (`0 MB`), mantendo o core Rust rodando.
    MinimizarNaBandeja,
    /// Mantém a janela aberta sem fechar.
    ContinuarAberto,
    /// Pausa novos turnos, executa autosave atômico + `wal_checkpoint(TRUNCATE)` e encerra `0` órfãos.
    SalvarTudoEEncerrar,
}

/// Resultado da avaliação de proteção ativa ao solicitar fechamento (`D-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoFechamento {
    ExecutarImediato(AcaoFecharSemRisco),
    ExigirConfirmacao {
        opcoes: [OpcaoDialogoFechamento; 3],
        padrao: OpcaoDialogoFechamento,
        motivos: Vec<String>,
    },
}

/// Avalia a política de proteção ativa ao fechar (`D-16`).
pub fn avaliar_fechamento(risco: &RiscoFechamento, fechar_para_bandeja: bool) -> DecisaoFechamento {
    if !risco.tem_risco_ativo() {
        let acao = if fechar_para_bandeja {
            AcaoFecharSemRisco::HibernarNaBandeja
        } else {
            AcaoFecharSemRisco::EncerrarLimpo
        };
        return DecisaoFechamento::ExecutarImediato(acao);
    }

    DecisaoFechamento::ExigirConfirmacao {
        opcoes: [
            OpcaoDialogoFechamento::MinimizarNaBandeja,
            OpcaoDialogoFechamento::ContinuarAberto,
            OpcaoDialogoFechamento::SalvarTudoEEncerrar,
        ],
        padrao: OpcaoDialogoFechamento::MinimizarNaBandeja,
        motivos: risco.motivos().into_iter().map(str::to_owned).collect(),
    }
}

/// Área útil visível de um monitor conectado (`D-7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetanguloMonitor {
    pub id: String,
    pub x: i32,
    pub y: i32,
    pub largura: u32,
    pub altura: u32,
    pub escala_dpi: f32,
    pub primario: bool,
}

/// Geometria persistida da janela principal (`D-7`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeometriaJanela {
    pub x: i32,
    pub y: i32,
    pub largura: u32,
    pub altura: u32,
    pub maximizada: bool,
    pub monitor_id: Option<String>,
    pub escala_dpi: f32,
}

/// Valida e ajusta a geometria salva contra os monitores atualmente conectados (`D-7`),
/// garantindo que a janela nunca fique presa fora de um monitor desconectado.
pub fn validar_geometria_contra_monitores(
    salva: &GeometriaJanela,
    monitores: &[RetanguloMonitor],
) -> GeometriaJanela {
    let Some(monitor_alvo) = escolher_monitor_visivel(salva, monitores) else {
        return GeometriaJanela {
            x: 64,
            y: 64,
            largura: salva.largura.max(LARGURA_MIN_JANELA),
            altura: salva.altura.max(ALTURA_MIN_JANELA),
            maximizada: salva.maximizada,
            monitor_id: None,
            escala_dpi: if salva.escala_dpi > 0.0 {
                salva.escala_dpi
            } else {
                1.0
            },
        };
    };

    let largura_max = monitor_alvo.largura.max(1);
    let altura_max = monitor_alvo.altura.max(1);
    let largura_min = LARGURA_MIN_JANELA.min(largura_max);
    let altura_min = ALTURA_MIN_JANELA.min(altura_max);
    let largura = salva.largura.clamp(largura_min, largura_max);
    let altura = salva.altura.clamp(altura_min, altura_max);

    let max_x = monitor_alvo
        .x
        .saturating_add((largura_max.saturating_sub(largura)) as i32);
    let max_y = monitor_alvo
        .y
        .saturating_add((altura_max.saturating_sub(altura)) as i32);

    let x = salva.x.clamp(monitor_alvo.x, max_x.max(monitor_alvo.x));
    let y = salva.y.clamp(monitor_alvo.y, max_y.max(monitor_alvo.y));

    GeometriaJanela {
        x,
        y,
        largura,
        altura,
        maximizada: salva.maximizada,
        monitor_id: Some(monitor_alvo.id.clone()),
        escala_dpi: if monitor_alvo.escala_dpi > 0.0 {
            monitor_alvo.escala_dpi
        } else {
            1.0
        },
    }
}

fn escolher_monitor_visivel<'a>(
    salva: &GeometriaJanela,
    monitores: &'a [RetanguloMonitor],
) -> Option<&'a RetanguloMonitor> {
    if monitores.is_empty() {
        return None;
    }

    // Verifica se o canto superior esquerdo + barra de título interceptam algum monitor real.
    let visivel = monitores.iter().find(|m| {
        let direita_m = (m.x as i64) + (m.largura as i64);
        let baixo_m = (m.y as i64) + (m.altura as i64);
        let direita_j = (salva.x as i64) + (salva.largura as i64);
        let topo_visivel = (salva.y as i64) >= (m.y as i64) && (salva.y as i64) < baixo_m - 32;
        let sobrepoe_x = (salva.x as i64) < direita_m - 64 && direita_j > (m.x as i64) + 64;
        topo_visivel && sobrepoe_x
    });

    if visivel.is_some() {
        return visivel;
    }

    if let Some(id) = salva.monitor_id.as_deref()
        && let Some(m) = monitores.iter().find(|m| m.id == id)
    {
        return Some(m);
    }

    monitores
        .iter()
        .find(|m| m.primario)
        .or_else(|| monitores.first())
}

/// Resumo não sensível de uma aba no autosave local (`D-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoAbaAutosave {
    pub id: String,
    pub tipo: String,
    pub rota: String,
    pub titulo: String,
    pub suja: bool,
}

/// Estado não sensível salvo atomicamente em disco para sobreviver à hibernação/crash (`D-7`, `D-17`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EstadoAutosaveDesktop {
    pub versao: u8,
    pub geometria: GeometriaJanela,
    pub abas: Vec<ResumoAbaAutosave>,
    pub aba_ativa_id: Option<String>,
    pub chat_larg: Option<u32>,
    pub tema: String,
    pub ultimo_cursor_publico: Option<String>,
    pub salvo_em_s: i64,
}

/// Salva o estado de abas e geometria de forma estritamente atômica:
/// arquivo temporário exclusivo (`.tmp`, criado já com modo `0600` em Unix; no D2-B Windows
/// aplicar ACL restrita ao usuário) + `sync_all()` (`fsync`) + `rename` (`D-16`, `D-17`).
pub fn salvar_autosave_atomico(
    caminho: &Path,
    estado: &EstadoAutosaveDesktop,
) -> Result<(), ErroDesktop> {
    if let Ok(meta) = fs::symlink_metadata(caminho)
        && meta.file_type().is_symlink()
    {
        return Err(ErroDesktop::proibido(
            "autosave.symlink_proibido",
            "Destino de autosave não pode ser symlink.",
        )
        .com_regra("D-17"));
    }

    let dir_pai = caminho.parent().ok_or_else(|| {
        ErroDesktop::entrada_invalida(
            "autosave.caminho_sem_pai",
            "Caminho de autosave deve possuir diretório pai.",
        )
    })?;

    let nome_base = caminho
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            ErroDesktop::entrada_invalida(
                "autosave.nome_invalido",
                "Nome de arquivo de autosave inválido.",
            )
        })?;

    let payload = serde_json::to_vec_pretty(estado).map_err(|e| {
        ErroDesktop::erro_interno(
            "autosave.serializacao_falhou",
            format!("Falha ao serializar autosave: {e}"),
        )
    })?;

    if payload.len() > MAX_AUTOSAVE_BYTES {
        return Err(ErroDesktop::payload_grande(
            "autosave.muito_grande",
            "Estado de autosave excede o teto máximo permitido.",
        )
        .com_regra("D-17"));
    }

    let sufixo = hex_aleatorio(8).map_err(|e| {
        ErroDesktop::erro_interno(
            "autosave.entropia_falhou",
            format!("Falha ao gerar nome temporário de autosave: {e}"),
        )
    })?;
    let tmp = dir_pai.join(format!(".{nome_base}.{sufixo}.tmp"));

    let resultado = (|| -> Result<(), ErroDesktop> {
        let mut opcoes = OpenOptions::new();
        opcoes.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opcoes.mode(0o600);
        }

        let mut arquivo = opcoes.open(&tmp).map_err(|e| {
            ErroDesktop::erro_interno(
                "autosave.criar_tmp_falhou",
                format!("Falha ao criar arquivo temporário de autosave: {e}"),
            )
        })?;

        arquivo.write_all(&payload).map_err(|e| {
            ErroDesktop::erro_interno(
                "autosave.escrita_falhou",
                format!("Falha ao gravar arquivo temporário de autosave: {e}"),
            )
        })?;

        arquivo.sync_all().map_err(|e| {
            ErroDesktop::erro_interno(
                "autosave.fsync_falhou",
                format!("Falha no fsync do autosave: {e}"),
            )
        })?;

        drop(arquivo);
        let _ = definir_permissao(&tmp, 0o600);

        fs::rename(&tmp, caminho).map_err(|e| {
            ErroDesktop::erro_interno(
                "autosave.rename_falhou",
                format!("Falha ao mover autosave temporário atomicamente: {e}"),
            )
        })?;

        #[cfg(unix)]
        if let Ok(dir) = fs::File::open(dir_pai) {
            let _ = dir.sync_all();
        }

        Ok(())
    })();

    if resultado.is_err() {
        let _ = fs::remove_file(&tmp);
    }

    resultado
}

/// Carrega o autosave salvo anteriormente (recusando symlinks e respeitando teto de tamanho).
pub fn carregar_autosave(caminho: &Path) -> Result<Option<EstadoAutosaveDesktop>, ErroDesktop> {
    match fs::symlink_metadata(caminho) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ErroDesktop::proibido(
                    "autosave.symlink_proibido",
                    "Arquivo de autosave não pode ser symlink.",
                )
                .com_regra("D-17"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ErroDesktop::erro_interno(
                "autosave.leitura_falhou",
                format!("Falha ao inspecionar autosave: {e}"),
            ));
        }
    }

    let bytes = ler_arquivo_limitado(caminho, "autosave", MAX_AUTOSAVE_BYTES).map_err(|e| {
        ErroDesktop::nova(
            e.status,
            "autosave.leitura_falhou",
            e.mensagem,
            Some("D-17"),
        )
    })?;
    let estado = serde_json::from_slice::<EstadoAutosaveDesktop>(&bytes).map_err(|e| {
        ErroDesktop::entrada_invalida(
            "autosave.corrompido",
            format!("Conteúdo de autosave inválido: {e}"),
        )
        .com_regra("D-17")
    })?;
    Ok(Some(estado))
}

/// Modo de ressincronização decidido na retomada pós-suspensão (`D-17`, `CM-29`, `CM-30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoSincronizacaoRetomada {
    Delta { desde_seq: String },
    Ressincronizar,
    OfflineLocalSozinho,
}

/// Plano determinístico executado ao receber `WM_POWERBROADCAST` (`PBT_APMRESUMEAUTOMATIC`, `D-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanoRetomadaPosSuspensao {
    pub reconectar_canal_no: bool,
    pub modo_sincronizacao: ModoSincronizacaoRetomada,
    pub last_event_id_sse: Option<String>,
    pub emitir_evento_app_retomou: bool,
    pub preservar_rascunhos_e_scroll: bool,
}

/// Planeja a retomada após suspensão/hibernação do sistema operacional (`D-17`):
/// - No modo `Sozinho`: opera localmente sem rede.
/// - Em `No`/`Cliente`: cursor versionado `g1:<n>` válido usa `/api/v1/sincronizar/delta?desde_seq=g1:<n>`
///   e reconecta SSE com `Last-Event-ID: g1:<n>`; cursor ausente ou sem versão cai em `Ressincronizar`.
/// - Em `No`: solicita reconexão do canal TLS de nó.
/// - Quando a janela está aberta: emite `app:retomou` preservando rascunho e `scrollTop`.
pub fn planejar_retomada_pos_suspensao(
    topologia: TopologiaDesktop,
    ultimo_cursor_publico: Option<&str>,
    janela_aberta: bool,
) -> PlanoRetomadaPosSuspensao {
    if topologia == TopologiaDesktop::Sozinho {
        return PlanoRetomadaPosSuspensao {
            reconectar_canal_no: false,
            modo_sincronizacao: ModoSincronizacaoRetomada::OfflineLocalSozinho,
            last_event_id_sse: None,
            emitir_evento_app_retomou: janela_aberta,
            preservar_rascunhos_e_scroll: true,
        };
    }

    let (modo_sincronizacao, last_event_id_sse) =
        match ultimo_cursor_publico.and_then(|c| parsear_cursor_publico(c).ok()) {
            Some(cursor) => {
                let formatado = cursor.formatar();
                (
                    ModoSincronizacaoRetomada::Delta {
                        desde_seq: formatado.clone(),
                    },
                    Some(formatado),
                )
            }
            None => (ModoSincronizacaoRetomada::Ressincronizar, None),
        };

    PlanoRetomadaPosSuspensao {
        reconectar_canal_no: topologia == TopologiaDesktop::No,
        modo_sincronizacao,
        last_event_id_sse,
        emitir_evento_app_retomou: janela_aberta,
        preservar_rascunhos_e_scroll: true,
    }
}
