//! Domínio puro do Google Colab no CorpPane.
//!
//! Invariantes estruturais:
//! - Conta estritamente pessoal (`EscopoContaColab::Pessoal`, `QuemUsaColab::Dono` — ToS v6).
//! - Todas as GPUs/TPUs liberadas direto ao titular (`CPU`, `T4`, `L4`, `G4`, `A100`, `H100`,
//!   `V5E1`, `V6E1`), sempre sob teto wall-clock (`15..=86400 s`) e timeout ocioso (`10..=3600 s`).
//! - Seleção explícita de conta/perfil por área ou parâmetro, **ZERO rodízio/failover automático**.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::erro::{CodigoErroColab, ErroColab};

pub const TETO_TOTAL_MIN_S: u32 = 15;
pub const TETO_TOTAL_MAX_S: u32 = 86_400; // 24 h (Google AI Ultra background execution)
pub const TETO_TOTAL_PADRAO_S: u32 = 1_800; // 30 min

pub const TETO_OCIOSO_MIN_S: u32 = 10;
pub const TETO_OCIOSO_MAX_S: u32 = 3_600;
pub const TETO_OCIOSO_PADRAO_S: u32 = 120;

pub const MAX_SESSOES_SIMULTANEAS_MIN: u8 = 1;
pub const MAX_SESSOES_SIMULTANEAS_MAX: u8 = 5;
pub const MAX_SESSOES_SIMULTANEAS_PADRAO: u8 = 2;

/// Aceleradores suportados em `google-colab-cli==0.8.1` — todos liberados ao titular.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AceleradorColab {
    #[serde(rename = "CPU")]
    Cpu,
    #[serde(rename = "T4")]
    T4,
    #[serde(rename = "L4")]
    L4,
    #[serde(rename = "G4")]
    G4,
    #[serde(rename = "A100")]
    A100,
    #[serde(rename = "H100")]
    H100,
    #[serde(rename = "V5E1")]
    V5e1,
    #[serde(rename = "V6E1")]
    V6e1,
}

impl AceleradorColab {
    pub const TODOS: [Self; 8] = [
        Self::Cpu,
        Self::T4,
        Self::L4,
        Self::G4,
        Self::A100,
        Self::H100,
        Self::V5e1,
        Self::V6e1,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::T4 => "T4",
            Self::L4 => "L4",
            Self::G4 => "G4",
            Self::A100 => "A100",
            Self::H100 => "H100",
            Self::V5e1 => "V5E1",
            Self::V6e1 => "V6E1",
        }
    }

    pub fn parse(valor: &str) -> Result<Self, ErroColab> {
        match valor.trim().to_ascii_uppercase().as_str() {
            "CPU" | "NONE" => Ok(Self::Cpu),
            "T4" => Ok(Self::T4),
            "L4" => Ok(Self::L4),
            "G4" => Ok(Self::G4),
            "A100" => Ok(Self::A100),
            "H100" => Ok(Self::H100),
            "V5E1" => Ok(Self::V5e1),
            "V6E1" => Ok(Self::V6e1),
            outro => Err(ErroColab::novo(
                CodigoErroColab::AceleradorInvalido,
                format!(
                    "Acelerador inválido '{outro}'. Suportados: CPU, T4, L4, G4, A100, H100, V5E1, V6E1."
                ),
            )),
        }
    }

    /// Flags CLI (`--gpu` / `--tpu`) para `google-colab-cli`. CPU omite ambos.
    pub const fn flags_cli(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Cpu => None,
            Self::T4 => Some(("--gpu", "T4")),
            Self::L4 => Some(("--gpu", "L4")),
            Self::G4 => Some(("--gpu", "G4")),
            Self::A100 => Some(("--gpu", "A100")),
            Self::H100 => Some(("--gpu", "H100")),
            Self::V5e1 => Some(("--tpu", "V5E1")),
            Self::V6e1 => Some(("--tpu", "V6E1")),
        }
    }

    /// Aceleradores que só possuem shape único (`colab_cli/client.py:97`: `--high-mem` ignorado).
    pub const fn ignora_high_mem(self) -> bool {
        matches!(self, Self::L4 | Self::V5e1 | Self::V6e1)
    }
}

/// Escopo fechado: contas Colab são **estritamente pessoais** (ToS v6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EscopoContaColab {
    #[default]
    Pessoal,
}

impl EscopoContaColab {
    pub const fn as_str(self) -> &'static str {
        "pessoal"
    }
}

/// Quem pode usar a conta: **somente o titular dono** (ToS v6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuemUsaColab {
    #[default]
    Dono,
}

impl QuemUsaColab {
    pub const fn as_str(self) -> &'static str {
        "dono"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoContaColab {
    Ativa,
    LoginVencido,
    Pausada,
    Erro,
    Removendo,
}

impl EstadoContaColab {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ativa => "ativa",
            Self::LoginVencido => "login_vencido",
            Self::Pausada => "pausada",
            Self::Erro => "erro",
            Self::Removendo => "removendo",
        }
    }

    pub fn parse(valor: &str) -> Option<Self> {
        match valor.trim() {
            "ativa" => Some(Self::Ativa),
            "login_vencido" => Some(Self::LoginVencido),
            "pausada" => Some(Self::Pausada),
            "erro" => Some(Self::Erro),
            "removendo" => Some(Self::Removendo),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoLoginColab {
    AguardandoPessoa,
    TrocandoCodigo,
    Concluido,
    Falhou,
    Cancelado,
    Expirado,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemExecucaoColab {
    Mcp,
    Codemode,
    Rotina,
    ApiHumana,
}

impl OrigemExecucaoColab {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Codemode => "codemode",
            Self::Rotina => "rotina",
            Self::ApiHumana => "api_humana",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoExecucaoColab {
    Alocando,
    Rodando,
    Encerrando,
    Concluida,
    Falhou,
    TimeoutTotal,
    TimeoutOcioso,
    Cancelada,
    LoginVencido,
    OrfaEncerrada,
}

impl EstadoExecucaoColab {
    pub const fn eh_terminal(self) -> bool {
        !matches!(self, Self::Alocando | Self::Rodando | Self::Encerrando)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alocando => "alocando",
            Self::Rodando => "rodando",
            Self::Encerrando => "encerrando",
            Self::Concluida => "concluida",
            Self::Falhou => "falhou",
            Self::TimeoutTotal => "timeout_total",
            Self::TimeoutOcioso => "timeout_ocioso",
            Self::Cancelada => "cancelada",
            Self::LoginVencido => "login_vencido",
            Self::OrfaEncerrada => "orfa_encerrada",
        }
    }
}

/// Eventos append-only gravados em `eventos.db` (`colab_auditoria`, migração `013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventoAuditoriaColab {
    ContaConectada,
    ContaReautenticada,
    ContaAlterada,
    ContaRemovida,
    PadraoDefinido,
    LoginVencido,
    ExecucaoIniciada,
    ExecucaoConcluida,
    ExecucaoFalhou,
    ExecucaoTimeout,
    ExecucaoCancelada,
    ArquivoBloqueadoSegredo,
    ConversaContaminadaBloqueada,
    OrfaDetectada,
    OrfaEncerrada,
    UsoMedido,
}

impl EventoAuditoriaColab {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContaConectada => "conta_conectada",
            Self::ContaReautenticada => "conta_reautenticada",
            Self::ContaAlterada => "conta_alterada",
            Self::ContaRemovida => "conta_removida",
            Self::PadraoDefinido => "padrao_definido",
            Self::LoginVencido => "login_vencido",
            Self::ExecucaoIniciada => "execucao_iniciada",
            Self::ExecucaoConcluida => "execucao_concluida",
            Self::ExecucaoFalhou => "execucao_falhou",
            Self::ExecucaoTimeout => "execucao_timeout",
            Self::ExecucaoCancelada => "execucao_cancelada",
            Self::ArquivoBloqueadoSegredo => "arquivo_bloqueado_segredo",
            Self::ConversaContaminadaBloqueada => "conversa_contaminada_bloqueada",
            Self::OrfaDetectada => "orfa_detectada",
            Self::OrfaEncerrada => "orfa_encerrada",
            Self::UsoMedido => "uso_medido",
        }
    }
}

/// Resumo público da política em vigor devolvido em `GET /api/v1/conexoes/colab`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliticaColabResumo {
    pub todas_gpus_liberadas: bool,
    pub rodizio_automatico: bool,
    pub conta_estritamente_pessoal: bool,
}

impl Default for PoliticaColabResumo {
    fn default() -> Self {
        Self {
            todas_gpus_liberadas: true,
            rodizio_automatico: true,
            conta_estritamente_pessoal: true,
        }
    }
}

/// Metadados seguros de uma conta Colab cadastrada (nunca contém `refresh_token` nem `client_secret`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContaColab {
    pub id: String,
    pub escopo_conta: EscopoContaColab,
    pub quem_usa: QuemUsaColab,
    pub dono_pessoa: String,
    pub perfil_slug: String,
    pub apelido: String,
    pub area_id: Option<String>,
    pub chave_cofre_id: String,
    pub identificacao_mascarada: String,
    pub impressao_identidade: String,
    pub estado: EstadoContaColab,
    pub motivo_estado: String,
    pub usar_public_api: bool,
    pub teto_padrao_min: u32,
    pub timeout_ocioso_padrao_s: u32,
    pub max_sessoes_simultaneas: u8,
    pub cu_saldo: Option<f64>,
    pub cu_taxa_hora: Option<f64>,
    pub cu_medido_em: Option<i64>,
    pub ultima_conferencia_em: Option<i64>,
    pub etag: String,
    pub criado_em: i64,
    pub atualizado_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PadraoAreaColab {
    pub dono_pessoa: String,
    pub area_id: String,
    pub conta_id: String,
    pub definido_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecucaoColab {
    pub id: String,
    pub conta_id: String,
    pub dono_pessoa: String,
    pub area_id: Option<String>,
    pub conversa_id: Option<i64>,
    pub rotina_id: Option<String>,
    pub origem: OrigemExecucaoColab,
    pub sessao_colab: String,
    pub endpoint_remoto: String,
    pub acelerador: AceleradorColab,
    pub high_mem: bool,
    pub teto_total_s: u32,
    pub timeout_ocioso_s: u32,
    pub script_sha256: String,
    pub estado: EstadoExecucaoColab,
    pub codigo_saida: Option<i32>,
    pub motivo_erro: String,
    pub saida_resumo: String,
    pub contaminada: bool,
    pub iniciada_em: i64,
    pub encerrada_em: Option<i64>,
    pub atualizado_em: i64,
}

/// Origem da seleção de conta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemSelecaoConta {
    Explicita,
    PadraoArea,
    PadraoTitular,
    UnicaContaTitular,
    RotacaoDisponibilidade,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolucaoContaColab<'a> {
    pub conta: &'a ContaColab,
    pub origem: OrigemSelecaoConta,
}

/// Aviso pronto para emissão no sino central (`avisos_central`, compatível com `crates/agenda`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvisoSinoColab {
    pub destinatario: String,
    pub origem_tipo: &'static str,
    pub gravidade: &'static str,
    pub chave_dedupe: String,
    pub rota_destino: &'static str,
    pub titulo: String,
    pub detalhe: String,
}

/// Valida `perfil_slug`: 1..=32 chars `[a-z0-9_-]`, começando por `[a-z0-9]`.
pub fn validar_perfil_slug(slug: &str) -> Result<String, ErroColab> {
    let s = slug.trim();
    let bytes = s.as_bytes();
    if !(1..=32).contains(&bytes.len()) {
        return Err(ErroColab::novo(
            CodigoErroColab::PerfilInvalido,
            "O perfil deve ter entre 1 e 32 caracteres ([a-z0-9_-]).",
        ));
    }
    let primeiro_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let resto_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !primeiro_ok || !resto_ok {
        return Err(ErroColab::novo(
            CodigoErroColab::PerfilInvalido,
            "Perfil inválido: use apenas letras minúsculas, números, '_' e '-', começando por letra ou número.",
        ));
    }
    Ok(s.to_owned())
}

/// Valida apelido visível da conta (`1..=60` chars, sem e-mail cru nem caracteres de controle).
pub fn validar_apelido(apelido: &str) -> Result<String, ErroColab> {
    let limpo = apelido.trim();
    let chars = limpo.chars().count();
    if !(1..=60).contains(&chars) {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            "O apelido da conta deve ter entre 1 e 60 caracteres.",
        ));
    }
    if limpo.chars().any(|c| c.is_control()) {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            "O apelido não pode conter caracteres de controle.",
        ));
    }
    if parece_email_cru(limpo) {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            "Use um apelido curto no lugar do endereço de e-mail completo.",
        ));
    }
    Ok(limpo.to_owned())
}

/// Alinhado 1:1 com a restrição SQLite `CHECK (apelido NOT GLOB '*?@?*.?*')` (`094-colab-gpu.sql`)
/// para que nenhum apelido que passe na validação de domínio dispare erro `500` do SQLite.
fn parece_email_cru(texto: &str) -> bool {
    for (idx, ch) in texto.char_indices() {
        if ch != '@' || idx == 0 {
            continue;
        }
        let depois = &texto[idx + 1..];
        if depois
            .char_indices()
            .any(|(dot, c)| c == '.' && dot > 0 && dot + 1 < depois.len())
        {
            return true;
        }
    }
    false
}

/// Valida nome de sessão Colab (`cp-...`, `2..=48` chars seguros).
pub fn validar_sessao_colab(sessao: &str) -> Result<String, ErroColab> {
    let s = sessao.trim();
    let bytes = s.as_bytes();
    if !(2..=48).contains(&bytes.len()) {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            "Nome de sessão Colab inválido (2..=48 caracteres).",
        ));
    }
    let primeiro_ok = bytes.first().is_some_and(u8::is_ascii_alphanumeric);
    let resto_ok = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if !primeiro_ok || !resto_ok || s.contains("..") {
        return Err(ErroColab::novo(
            CodigoErroColab::EntradaInvalida,
            "Nome de sessão Colab contém caracteres não permitidos.",
        ));
    }
    Ok(s.to_owned())
}

/// Valida os dois limites obrigatórios de tempo: wall-clock e ociosidade.
pub fn validar_tetos(teto_total_s: u32, timeout_ocioso_s: u32) -> Result<(), ErroColab> {
    if !(TETO_TOTAL_MIN_S..=TETO_TOTAL_MAX_S).contains(&teto_total_s) {
        return Err(ErroColab::novo(
            CodigoErroColab::TetoInvalido,
            format!(
                "teto_total_s deve estar entre {TETO_TOTAL_MIN_S} e {TETO_TOTAL_MAX_S} segundos."
            ),
        ));
    }
    if !(TETO_OCIOSO_MIN_S..=TETO_OCIOSO_MAX_S).contains(&timeout_ocioso_s) {
        return Err(ErroColab::novo(
            CodigoErroColab::TetoInvalido,
            format!(
                "timeout_ocioso_s deve estar entre {TETO_OCIOSO_MIN_S} e {TETO_OCIOSO_MAX_S} segundos."
            ),
        ));
    }
    Ok(())
}

/// Mascara e-mail Google no formato `le•••@gmail.com` (mesma invariante de `agentes_contas`).
pub fn mascarar_email(email: &str) -> String {
    let limpo = email.trim().to_ascii_lowercase();
    let Some((local, dominio)) = limpo.split_once('@') else {
        return String::new();
    };
    if local.is_empty() || dominio.is_empty() {
        return String::new();
    }
    let prefixo: String = local.chars().take(2).collect();
    let sufixo: String = if local.chars().count() > 4 {
        local.chars().rev().take(1).collect()
    } else {
        String::new()
    };
    let mut out = format!("{prefixo}•••{sufixo}@{dominio}");
    if out.chars().count() > 64 {
        out = out.chars().take(64).collect();
    }
    out
}

/// Impressão digital determinística SHA-256 hex (64 chars) do e-mail normalizado.
pub fn impressao_identidade_email(email: &str) -> String {
    let norm = email.trim().to_ascii_lowercase();
    let digest = Sha256::digest(norm.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Ordena as contas pessoais ativas do titular por disponibilidade e prioridade.
///
/// - Se `conta_pedida` for explicitamente informada (e diferente de `"auto"`), valida apenas essa
///   conta (falhando com o estado específico dela caso esteja vencida, pausada ou lotada).
/// - Sem `conta_pedida` (ou `"auto"`): filtra contas `Ativa` com vaga abaixo de
///   `max_sessoes_simultaneas`, prioriza saldo `> 0` / desconhecido antes de `<= 0.0`, balanceia por
///   menor quantidade de sessões ativas e desempata por padrão da área -> padrão global `*` ->
///   mesma área -> maior `cu_saldo` -> `criado_em` crescente.
pub fn ordenar_contas_disponiveis<'a>(
    dono_pessoa: &str,
    area_id: Option<&str>,
    conta_pedida: Option<&str>,
    contas: &'a [ContaColab],
    padroes: &[PadraoAreaColab],
    sessoes_ativas_por_conta: &[(String, u32)],
) -> Result<Vec<ResolucaoContaColab<'a>>, ErroColab> {
    let proprias: Vec<&'a ContaColab> = contas
        .iter()
        .filter(|c| {
            c.dono_pessoa.eq_ignore_ascii_case(dono_pessoa)
                && c.escopo_conta == EscopoContaColab::Pessoal
                && c.quem_usa == QuemUsaColab::Dono
                && c.estado != EstadoContaColab::Removendo
        })
        .collect();

    if proprias.is_empty() {
        return Err(ErroColab::novo(
            CodigoErroColab::ContaNaoEncontrada,
            "Nenhuma conta Google Colab conectada. Conecte sua conta em Conexões → Colab.",
        ));
    }

    let sessoes_de = |id: &str| -> u32 {
        sessoes_ativas_por_conta
            .iter()
            .find(|(cid, _)| cid == id)
            .map_or(0, |(_, n)| *n)
    };

    if let Some(alvo) = conta_pedida
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
    {
        let encontrada = proprias
            .iter()
            .copied()
            .find(|c| c.id == alvo || c.perfil_slug.eq_ignore_ascii_case(alvo))
            .ok_or_else(|| {
                ErroColab::novo(
                    CodigoErroColab::ContaNaoEncontrada,
                    format!("Conta Google Colab '{alvo}' não encontrada para este titular."),
                )
            })?;
        return match encontrada.estado {
            EstadoContaColab::Ativa => Ok(vec![ResolucaoContaColab {
                conta: encontrada,
                origem: OrigemSelecaoConta::Explicita,
            }]),
            EstadoContaColab::LoginVencido => Err(ErroColab::novo(
                CodigoErroColab::LoginVencido,
                format!(
                    "A sessão Google Colab da conta '{}' venceu. Reautentique em Conexões → Colab.",
                    encontrada.perfil_slug
                ),
            )
            .com_detalhes(json!({
                "conta_id": encontrada.id,
                "perfil_slug": encontrada.perfil_slug,
            }))),
            EstadoContaColab::Pausada => Err(ErroColab::novo(
                CodigoErroColab::ContaPausada,
                format!(
                    "A conta Google Colab '{}' está pausada. Reative-a ou omita a conta para alternar automaticamente.",
                    encontrada.perfil_slug
                ),
            )
            .com_detalhes(json!({
                "conta_id": encontrada.id,
                "perfil_slug": encontrada.perfil_slug,
            }))),
            EstadoContaColab::Erro | EstadoContaColab::Removendo => Err(ErroColab::novo(
                CodigoErroColab::ContaNaoEncontrada,
                format!(
                    "A conta Google Colab '{}' não está pronta para uso (estado: {}).",
                    encontrada.perfil_slug,
                    encontrada.estado.as_str()
                ),
            )),
        };
    }

    let area_limpa = area_id.map(str::trim).filter(|s| !s.is_empty());
    let padrao_area_id = area_limpa.and_then(|area| {
        padroes
            .iter()
            .find(|p| p.dono_pessoa.eq_ignore_ascii_case(dono_pessoa) && p.area_id == area)
            .map(|p| p.conta_id.as_str())
    });
    let padrao_titular_id = padroes
        .iter()
        .find(|p| p.dono_pessoa.eq_ignore_ascii_case(dono_pessoa) && p.area_id == "*")
        .map(|p| p.conta_id.as_str());

    let unica_conta = proprias.len() == 1;
    let pref_e_origem = |c: &ContaColab| -> (u8, OrigemSelecaoConta) {
        if padrao_area_id == Some(c.id.as_str()) {
            (0, OrigemSelecaoConta::PadraoArea)
        } else if padrao_titular_id == Some(c.id.as_str()) {
            (1, OrigemSelecaoConta::PadraoTitular)
        } else if unica_conta {
            (2, OrigemSelecaoConta::UnicaContaTitular)
        } else if area_limpa.is_some_and(|a| c.area_id.as_deref() == Some(a)) {
            (2, OrigemSelecaoConta::RotacaoDisponibilidade)
        } else {
            (3, OrigemSelecaoConta::RotacaoDisponibilidade)
        }
    };

    let ativas: Vec<&'a ContaColab> = proprias
        .iter()
        .copied()
        .filter(|c| c.estado == EstadoContaColab::Ativa)
        .collect();

    if ativas.is_empty() {
        let mut ordenadas_indisp = proprias;
        ordenadas_indisp.sort_by(|a, b| {
            let (pa, _) = pref_e_origem(a);
            let (pb, _) = pref_e_origem(b);
            pa.cmp(&pb)
                .then_with(|| a.criado_em.cmp(&b.criado_em))
                .then_with(|| a.id.cmp(&b.id))
        });
        let escolhida = ordenadas_indisp[0];
        return match escolhida.estado {
            EstadoContaColab::LoginVencido => Err(ErroColab::novo(
                CodigoErroColab::LoginVencido,
                format!(
                    "A sessão Google Colab da conta '{}' venceu e não há outra conta ativa disponível. Reautentique em Conexões → Colab.",
                    escolhida.perfil_slug
                ),
            )
            .com_detalhes(json!({
                "conta_id": escolhida.id,
                "perfil_slug": escolhida.perfil_slug,
            }))),
            EstadoContaColab::Pausada => Err(ErroColab::novo(
                CodigoErroColab::ContaPausada,
                format!(
                    "Todas as contas Google Colab disponíveis estão pausadas (principal: '{}'). Reative uma conta em Conexões → Colab.",
                    escolhida.perfil_slug
                ),
            )
            .com_detalhes(json!({
                "conta_id": escolhida.id,
                "perfil_slug": escolhida.perfil_slug,
            }))),
            EstadoContaColab::Ativa | EstadoContaColab::Erro | EstadoContaColab::Removendo => {
                Err(ErroColab::novo(
                    CodigoErroColab::ContaNaoEncontrada,
                    format!(
                        "Nenhuma conta Google Colab está pronta para uso agora (estado de '{}': {}).",
                        escolhida.perfil_slug,
                        escolhida.estado.as_str()
                    ),
                ))
            }
        };
    }

    let mut com_vaga: Vec<(&'a ContaColab, u8, OrigemSelecaoConta, u32)> = ativas
        .into_iter()
        .filter_map(|c| {
            let em_uso = sessoes_de(&c.id);
            if em_uso < u32::from(c.max_sessoes_simultaneas) {
                let (pref, origem) = pref_e_origem(c);
                Some((c, pref, origem, em_uso))
            } else {
                None
            }
        })
        .collect();

    if com_vaga.is_empty() {
        return Err(ErroColab::novo(
            CodigoErroColab::LimiteSessoes,
            "Todas as contas Google Colab ativas estão no limite de sessões simultâneas. Aguarde ou encerre uma sessão antes de abrir outra.",
        ));
    }

    com_vaga.sort_by(|(ca, pa, _, at_a), (cb, pb, _, at_b)| {
        let zer_a = u8::from(matches!(ca.cu_saldo, Some(v) if v <= 0.0));
        let zer_b = u8::from(matches!(cb.cu_saldo, Some(v) if v <= 0.0));
        let cu_a = ca.cu_saldo.filter(|v| v.is_finite()).unwrap_or(f64::MIN);
        let cu_b = cb.cu_saldo.filter(|v| v.is_finite()).unwrap_or(f64::MIN);
        zer_a
            .cmp(&zer_b)
            .then_with(|| at_a.cmp(at_b))
            .then_with(|| pa.cmp(pb))
            .then_with(|| cu_b.total_cmp(&cu_a))
            .then_with(|| ca.criado_em.cmp(&cb.criado_em))
            .then_with(|| ca.id.cmp(&cb.id))
    });

    Ok(com_vaga
        .into_iter()
        .map(|(conta, _, origem, _)| ResolucaoContaColab { conta, origem })
        .collect())
}

/// Seleciona a melhor conta pessoal do titular segundo a política atual:
/// usa `conta_pedida` se informada explicitamente; caso contrário escolhe a conta padrão ou a
/// próxima conta ativa disponível por disponibilidade.
pub fn resolver_conta_explicita<'a>(
    dono_pessoa: &str,
    area_id: Option<&str>,
    conta_pedida: Option<&str>,
    contas: &'a [ContaColab],
    padroes: &[PadraoAreaColab],
) -> Result<ResolucaoContaColab<'a>, ErroColab> {
    let lista =
        ordenar_contas_disponiveis(dono_pessoa, area_id, conta_pedida, contas, padroes, &[])?;
    lista.into_iter().next().ok_or_else(|| {
        ErroColab::novo(
            CodigoErroColab::ContaNaoEncontrada,
            "Nenhuma conta Google Colab disponível para seleção.",
        )
    })
}

/// Constrói o aviso dedupado para o sino central quando ocorre `401`/`invalid_grant`.
pub fn aviso_sino_login_vencido(conta: &ContaColab, rotina_id: Option<&str>) -> AvisoSinoColab {
    let origem_tipo = if rotina_id.is_some() {
        "rotina"
    } else {
        "sistema"
    };
    let mut titulo = format!("Sessão Google Colab vencida ({})", conta.apelido);
    if titulo.chars().count() > 140 {
        titulo = titulo.chars().take(140).collect();
    }
    let mut detalhe = format!(
        "A conta '{}' precisa ser reautenticada em Conexões → Colab. Novas execuções automáticas alternam para outra conta disponível.",
        conta.perfil_slug
    );
    if let Some(rot) = rotina_id {
        detalhe.push_str(&format!(" Rotina interrompida: {rot}."));
    }
    if detalhe.chars().count() > 300 {
        detalhe = detalhe.chars().take(300).collect();
    }
    AvisoSinoColab {
        destinatario: conta.dono_pessoa.clone(),
        origem_tipo,
        gravidade: "atencao",
        chave_dedupe: format!("colab-login-vencido:{}", conta.id),
        rota_destino: "/conexoes/colab",
        titulo,
        detalhe,
    }
}
