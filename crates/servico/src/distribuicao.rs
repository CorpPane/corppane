//! Distribuição de trabalho entre nós (fatia D2, `docs/distribuicao-entre-nos.md` 3.2 e 3.3).
//!
//! Núcleo **puro**: sem `Srv`, sem banco, sem relógio, sem I/O. Quem chama (despachante e
//! abertura pela rota, na D5) junta os fatos de cada nó e guarda o [`Historico`] de carga de
//! cada um entre as batidas; aqui só se decide, de forma determinística:
//!
//! 1. [`avaliar_carga`]: o retrato `no.estado` (com o bloco `carga` da revisão 9) vira
//!    `Livre | Ocupado | Saturado | Desconhecido`, com histerese. **Desconhecido nunca recebe
//!    trabalho redistribuído** (falha fechada): sem bloco `carga` (motor antigo), sem memória
//!    lida, retrato velho ou nó desconectado.
//! 2. [`decidir`]: filtros obrigatórios (acesso, área, pasta, agente, conta, teto da área,
//!    conexão, carga), depois afinidade (fixado, sessão de referência, nó de casa, o único nó
//!    próprio de hoje), depois desempate (dono antes de autorizado, maior folga, `no_id`).
//!    Fica no nó de maior afinidade enquanto ele não estiver Saturado; todos saturados → fila.
//!
//! Compatibilidade (3.8): pessoa com um nó próprio conectado e sem área ligada escolhe esse
//! nó como hoje, mesmo com carga desconhecida; Saturado vira fila, nunca recusa. Dois ou mais
//! nós sem nada que escolha continuam na recusa de hoje (`escolha o servidor`).
//!
//! Os códigos (`codigo()`) são fechados e vão para a auditoria (D4) como estão.

use std::cmp::Ordering;

use motor_contrato::contrato::CargaNo;
use serde_json::Value;

// ------------------------------------------------------------------ carga

/// Limiares da classificação de carga (padrões do desenho; `[distribuicao.limiares]` na D5).
#[derive(Debug, Clone, Copy, PartialEq, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limiares {
    /// Retrato mais velho que isto é desconhecido (2,5 batidas de 30 s).
    pub frescor_ms: i64,
    pub livre_min_fracao: f64,
    pub livre_min_bytes: u64,
    pub psi_mem_max: f64,
    pub carga_por_cpu_max: f64,
    /// Batidas seguidas com `carga_1m / cpus` acima do máximo para saturar por CPU.
    pub batidas_cpu: u8,
    pub disco_min_bytes: u64,
    /// Batidas seguidas abaixo dos limiares para sair de Saturado.
    pub batidas_saida: u8,
    pub ocupado_fracao_sessoes: f64,
    pub ocupado_cpu_pct: f64,
    pub ocupado_mem_fracao: f64,
}

impl Default for Limiares {
    fn default() -> Self {
        Self {
            frescor_ms: 75_000,
            livre_min_fracao: 0.10,
            livre_min_bytes: 1 << 30,
            psi_mem_max: 20.0,
            carga_por_cpu_max: 1.5,
            batidas_cpu: 2,
            disco_min_bytes: 2 << 30,
            batidas_saida: 2,
            ocupado_fracao_sessoes: 0.8,
            ocupado_cpu_pct: 80.0,
            ocupado_mem_fracao: 0.25,
        }
    }
}

/// Por que o nó está saturado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotivoSaturado {
    /// O próprio nó disse `saturado` (vale o pior dos dois).
    DoNo,
    TetoSessoes,
    TetoMemoria,
    MemoriaHost,
    PressaoMemoria,
    Cpu,
    Disco,
    Fila,
    /// Já estava saturado e ainda não completou as batidas de saída (histerese).
    Histerese,
}

impl MotivoSaturado {
    pub fn codigo(self) -> &'static str {
        match self {
            Self::DoNo => "do_no",
            Self::TetoSessoes => "teto_sessoes",
            Self::TetoMemoria => "teto_memoria",
            Self::MemoriaHost => "memoria_host",
            Self::PressaoMemoria => "pressao_memoria",
            Self::Cpu => "cpu",
            Self::Disco => "disco",
            Self::Fila => "fila",
            Self::Histerese => "histerese",
        }
    }
}

/// Por que a carga é desconhecida.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotivoDesconhecido {
    Desconectado,
    SemCarga,
    SemMemoria,
    HoraInvalida,
    RetratoVelho,
}

impl MotivoDesconhecido {
    pub fn codigo(self) -> &'static str {
        match self {
            Self::Desconectado => "desconectado",
            Self::SemCarga => "sem_carga",
            Self::SemMemoria => "sem_memoria",
            Self::HoraInvalida => "hora_invalida",
            Self::RetratoVelho => "retrato_velho",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EstadoCarga {
    /// Com a folga (0..=1) usada no desempate.
    Livre {
        folga: f64,
    },
    Ocupado {
        folga: f64,
    },
    Saturado(MotivoSaturado),
    Desconhecido(MotivoDesconhecido),
}

impl EstadoCarga {
    pub fn codigo(&self) -> &'static str {
        match self {
            Self::Livre { .. } => "livre",
            Self::Ocupado { .. } => "ocupado",
            Self::Saturado(_) => "saturado",
            Self::Desconhecido(_) => "desconhecido",
        }
    }

    pub fn folga(&self) -> Option<f64> {
        match self {
            Self::Livre { folga } | Self::Ocupado { folga } => Some(*folga),
            _ => None,
        }
    }

    /// Livre ou Ocupado: carga conhecida e com vaga.
    pub fn aceita(&self) -> bool {
        self.folga().is_some()
    }

    pub fn saturado(&self) -> bool {
        matches!(self, Self::Saturado(_))
    }
}

/// Memória entre batidas de um nó: guardada por quem chama, uma por nó.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Historico {
    pub saturado: bool,
    pub cpu_alta_seguidas: u8,
    pub abaixo_seguidas: u8,
    /// `lido_em` da última leitura contada: avaliar o mesmo retrato de novo não avança nada.
    pub ultimo_lido_em: Option<String>,
}

/// O que interessa do retrato `no.estado` guardado do nó.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Retrato {
    pub sessoes_acordadas: Option<u32>,
    pub memoria_bytes: Option<u64>,
    pub carga: Option<CargaNo>,
}

impl Retrato {
    /// Lê de `No.ultimo_no_estado`. Bloco `carga` inválido conta como ausente.
    pub fn de_valor(v: &Value) -> Self {
        Self {
            sessoes_acordadas: v["sessoes_acordadas"]
                .as_u64()
                .and_then(|x| u32::try_from(x).ok()),
            memoria_bytes: v["memoria_bytes"].as_u64(),
            carga: v
                .get("carga")
                .and_then(|c| serde_json::from_value(c.clone()).ok()),
        }
    }
}

/// Hora RFC 3339 do contrato em milissegundos Unix.
pub fn ms_de_hora(h: &str) -> Option<i64> {
    let t = time::OffsetDateTime::parse(h, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok()
}

fn fracao(a: u64, b: u64) -> Option<f64> {
    (b > 0).then(|| a as f64 / b as f64)
}

/// Saturação da leitura, sem histerese. `cpu_alta` já conta a batida corrente.
fn saturacao_instantanea(
    r: &Retrato,
    c: &CargaNo,
    cpu_alta: u8,
    lim: &Limiares,
) -> Option<MotivoSaturado> {
    let acordadas = r.sessoes_acordadas.unwrap_or(0);
    if c.tetos.sessoes_acordadas > 0 && acordadas >= c.tetos.sessoes_acordadas {
        return Some(MotivoSaturado::TetoSessoes);
    }
    if c.tetos.memoria_no_mb > 0
        && r.memoria_bytes.unwrap_or(0) >= c.tetos.memoria_no_mb.saturating_mul(1 << 20)
    {
        return Some(MotivoSaturado::TetoMemoria);
    }
    if let (Some(total), Some(livre)) = (c.mem_total_bytes, c.mem_disponivel_bytes) {
        let piso = ((total as f64 * lim.livre_min_fracao) as u64).max(lim.livre_min_bytes);
        if livre < piso {
            return Some(MotivoSaturado::MemoriaHost);
        }
    }
    if c.psi_mem_some10.is_some_and(|p| p > lim.psi_mem_max) {
        return Some(MotivoSaturado::PressaoMemoria);
    }
    if cpu_alta >= lim.batidas_cpu.max(1) {
        return Some(MotivoSaturado::Cpu);
    }
    if c.disco_livre_bytes.is_some_and(|d| d < lim.disco_min_bytes) {
        return Some(MotivoSaturado::Disco);
    }
    if c.fila_local > 0 {
        return Some(MotivoSaturado::Fila);
    }
    if c.saturado {
        return Some(MotivoSaturado::DoNo);
    }
    None
}

/// Folga 0..=1: o menor entre vagas livres, memória livre e CPU livre (o que houver).
fn folga(r: &Retrato, c: &CargaNo) -> f64 {
    let mut partes = Vec::with_capacity(3);
    if c.tetos.sessoes_acordadas > 0 {
        let usadas = r
            .sessoes_acordadas
            .unwrap_or(0)
            .min(c.tetos.sessoes_acordadas);
        partes.push(
            f64::from(c.tetos.sessoes_acordadas - usadas) / f64::from(c.tetos.sessoes_acordadas),
        );
    }
    if let (Some(total), Some(livre)) = (c.mem_total_bytes, c.mem_disponivel_bytes)
        && let Some(f) = fracao(livre.min(total), total)
    {
        partes.push(f);
    }
    if let Some(p) = c.cpu_pct.filter(|p| p.is_finite()) {
        partes.push(1.0 - (p / 100.0).clamp(0.0, 1.0));
    }
    let m = partes.into_iter().fold(1.0_f64, f64::min);
    // Quatro casas: a mesma leitura dá sempre o mesmo desempate.
    (m.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0
}

fn ocupado(r: &Retrato, c: &CargaNo, lim: &Limiares) -> bool {
    let teto = c.tetos.sessoes_acordadas;
    if teto > 0
        && f64::from(r.sessoes_acordadas.unwrap_or(0))
            >= lim.ocupado_fracao_sessoes * f64::from(teto)
    {
        return true;
    }
    if c.cpu_pct.is_some_and(|p| p > lim.ocupado_cpu_pct) {
        return true;
    }
    matches!(
        (c.mem_disponivel_bytes, c.mem_total_bytes),
        (Some(l), Some(t)) if fracao(l, t).is_some_and(|f| f < lim.ocupado_mem_fracao)
    )
}

/// Classifica o nó e devolve o histórico atualizado.
///
/// `conectado`: há conexão de pé agora. `agora_ms`: relógio de quem chama.
pub fn avaliar_carga(
    r: &Retrato,
    conectado: bool,
    agora_ms: i64,
    hist: &Historico,
    lim: &Limiares,
) -> (EstadoCarga, Historico) {
    use MotivoDesconhecido as D;
    let desconhecido = |m| (EstadoCarga::Desconhecido(m), hist.clone());
    if !conectado {
        return desconhecido(D::Desconectado);
    }
    let Some(c) = &r.carga else {
        return desconhecido(D::SemCarga);
    };
    if c.mem_total_bytes.is_none() || c.mem_disponivel_bytes.is_none() {
        return desconhecido(D::SemMemoria);
    }
    let Some(lido_ms) = ms_de_hora(&c.lido_em) else {
        return desconhecido(D::HoraInvalida);
    };
    if agora_ms.saturating_sub(lido_ms) > lim.frescor_ms {
        return desconhecido(D::RetratoVelho);
    }

    // Leitura nova avança os contadores; a mesma leitura reavaliada não.
    let nova = hist.ultimo_lido_em.as_deref() != Some(c.lido_em.as_str());
    let mut h = hist.clone();
    if nova {
        let cpu_alta = match (c.carga_1m, c.cpus) {
            (Some(l), Some(n)) if n > 0 => l / f64::from(n) > lim.carga_por_cpu_max,
            _ => false,
        };
        h.cpu_alta_seguidas = if cpu_alta {
            h.cpu_alta_seguidas.saturating_add(1)
        } else {
            0
        };
        h.ultimo_lido_em = Some(c.lido_em.clone());
    }
    let inst = saturacao_instantanea(r, c, h.cpu_alta_seguidas, lim);
    if nova {
        match inst {
            Some(_) => {
                h.saturado = true;
                h.abaixo_seguidas = 0;
            }
            None if h.saturado => {
                h.abaixo_seguidas = h.abaixo_seguidas.saturating_add(1);
                if h.abaixo_seguidas >= lim.batidas_saida.max(1) {
                    h.saturado = false;
                    h.abaixo_seguidas = 0;
                }
            }
            None => {}
        }
    }
    let estado = match inst {
        Some(m) => EstadoCarga::Saturado(m),
        None if h.saturado => EstadoCarga::Saturado(MotivoSaturado::Histerese),
        None if ocupado(r, c, lim) => EstadoCarga::Ocupado { folga: folga(r, c) },
        None => EstadoCarga::Livre { folga: folga(r, c) },
    };
    (estado, h)
}

// ------------------------------------------------------------------ decisão

/// "Onde roda" do trabalho (3.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modo {
    Automatico,
    /// Sempre este nó; saturado ou fora, espera nele.
    Fixo(String),
    /// Como `Fixo`, e proíbe sucessão e subchat em outro nó (D8, D10).
    SoEste(String),
}

impl Modo {
    pub fn codigo(&self) -> &'static str {
        match self {
            Self::Automatico => "auto",
            Self::Fixo(_) => "fixo",
            Self::SoEste(_) => "so_este",
        }
    }

    fn no_fixado(&self) -> Option<&str> {
        match self {
            Self::Automatico => None,
            Self::Fixo(n) | Self::SoEste(n) => Some(n),
        }
    }
}

/// Vínculo do nó com a área do trabalho (`nos_areas`, D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VinculoArea {
    /// Ligado à área pelo dono do nó: pode receber redistribuição.
    Ligado,
    /// Nó sem nenhuma linha em `nos_areas`, de que a pessoa é dona: vale como hoje, mas só
    /// como afinidade, nunca como alternativa automática (3.8).
    LegadoDoDono,
    Nao,
}

/// Fatos de um nó para este pedido, juntados por quem chama (D5).
#[derive(Debug, Clone, PartialEq)]
pub struct Candidato {
    pub no: String,
    /// `pode_usar_no` e `estado = ativo`.
    pub acesso: bool,
    /// A pessoa do pedido é a dona do nó (não só autorizada).
    pub dono: bool,
    pub area: VinculoArea,
    /// A pasta pedida tem raiz neste nó e cai nas pastas permitidas.
    pub pasta: bool,
    /// Agente instalado, permitido e com provedor ligado neste nó.
    pub agente: bool,
    /// A conta resolvida (ou outra da fila da pessoa) tem perfil pronto neste nó.
    pub conta: bool,
    /// O teto da área neste nó já está cheio.
    pub teto_area_cheio: bool,
    /// É o nó de casa da pessoa para a área.
    pub casa: bool,
    pub conectado: bool,
    pub carga: EstadoCarga,
}

/// O pedido de lugar para um trabalho novo.
#[derive(Debug, Clone, PartialEq)]
pub struct Pedido {
    pub modo: Modo,
    /// Nó da sessão de referência (mãe na delegação e no subchat, a que quebrou no bastão).
    pub no_referencia: Option<String>,
    /// A pessoa aceita redistribuição para nós em que é só autorizada (padrão: não).
    pub incluir_autorizados: bool,
    /// Quantas sessões a pessoa ainda pode ter em nós que não são dela (3.6).
    pub vagas_em_nos_alheios: u32,
    /// Quando o nó de `Casa` (nova conversa sem `no_referencia`) já está `Ocupado`,
    /// redistribui proativamente para outro nó elegível que esteja `Livre`.
    pub balancear_casa_ocupada: bool,
}

/// Por que um nó ficou de fora (ordem dos filtros).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusao {
    Acesso,
    Area,
    Pasta,
    Agente,
    Conta,
    TetoArea,
    /// Nó alheio sem opção da pessoa, ou sem vaga de redistribuição para ela.
    NoAlheio,
    /// Área só por legado: vale como afinidade, não como alternativa.
    SoAfinidade,
    Conexao,
    Carga,
}

impl Exclusao {
    pub fn codigo(self) -> &'static str {
        match self {
            Self::Acesso => "acesso",
            Self::Area => "area",
            Self::Pasta => "pasta",
            Self::Agente => "agente",
            Self::Conta => "conta",
            Self::TetoArea => "teto_area",
            Self::NoAlheio => "no_alheio",
            Self::SoAfinidade => "so_afinidade",
            Self::Conexao => "conexao",
            Self::Carga => "carga",
        }
    }
}

/// Afinidade de um nó com o pedido (menor = mais forte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Afinidade {
    Fixado,
    Referencia,
    Casa,
    /// O único nó próprio, ativo e conectado: a regra de hoje.
    UnicoProprio,
    Nenhuma,
}

impl Afinidade {
    pub fn codigo(self) -> &'static str {
        match self {
            Self::Fixado => "fixado",
            Self::Referencia => "referencia",
            Self::Casa => "casa",
            Self::UnicoProprio => "unico_proprio",
            Self::Nenhuma => "nenhuma",
        }
    }
}

/// Um nó avaliado, para a auditoria.
#[derive(Debug, Clone, PartialEq)]
pub struct Avaliado {
    pub no: String,
    pub afinidade: Afinidade,
    /// Primeiro filtro que reprovou o nó como alternativa automática (`None` = elegível).
    pub excluido_por: Option<Exclusao>,
    pub carga: EstadoCarga,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resultado {
    Escolhido { no: String, motivo: &'static str },
    Fila { no: String, motivo: &'static str },
    Recusado { motivo: &'static str },
}

impl Resultado {
    pub fn codigo(&self) -> &'static str {
        match self {
            Self::Escolhido { .. } => "escolhido",
            Self::Fila { .. } => "fila",
            Self::Recusado { .. } => "recusado",
        }
    }

    pub fn no(&self) -> Option<&str> {
        match self {
            Self::Escolhido { no, .. } | Self::Fila { no, .. } => Some(no),
            Self::Recusado { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decisao {
    pub resultado: Resultado,
    /// Todos os nós vistos, em ordem de `no` (auditoria).
    pub candidatos: Vec<Avaliado>,
}

/// Motivos de [`Resultado`] (fechados).
pub mod motivo {
    pub const FIXADO: &str = "fixado";
    pub const FIXADO_SATURADO: &str = "fixado_saturado";
    pub const FIXADO_INDISPONIVEL: &str = "fixado_indisponivel";
    pub const FIXADO_INELEGIVEL: &str = "fixado_inelegivel";
    pub const FIXADO_INEXISTENTE: &str = "fixado_inexistente";
    pub const AFINIDADE: &str = "afinidade";
    pub const REDISTRIBUIDO: &str = "redistribuido";
    pub const AUTOMATICO: &str = "automatico";
    pub const AFINIDADE_SATURADA: &str = "afinidade_saturada";
    pub const TODOS_SATURADOS: &str = "todos_saturados";
    /// O de hoje: nada escolhe por você (vira `ERRO_ESCOLHA_SERVIDOR` na D5).
    pub const ESCOLHA_SERVIDOR: &str = "escolha_servidor";
}

/// Filtros que não dependem de carga nem de conexão (o mínimo até para o nó fixado).
fn filtro_base(c: &Candidato) -> Option<Exclusao> {
    if !c.acesso {
        Some(Exclusao::Acesso)
    } else if c.area == VinculoArea::Nao {
        Some(Exclusao::Area)
    } else if !c.pasta {
        Some(Exclusao::Pasta)
    } else if !c.agente {
        Some(Exclusao::Agente)
    } else if !c.conta {
        Some(Exclusao::Conta)
    } else if c.teto_area_cheio {
        Some(Exclusao::TetoArea)
    } else {
        None
    }
}

/// Filtro completo de uma **alternativa** automática (nó que não era do trabalho).
fn filtro_alternativa(c: &Candidato, p: &Pedido) -> Option<Exclusao> {
    if let Some(e) = filtro_base(c) {
        return Some(e);
    }
    if !c.dono && (!p.incluir_autorizados || p.vagas_em_nos_alheios == 0) {
        return Some(Exclusao::NoAlheio);
    }
    if c.area != VinculoArea::Ligado {
        return Some(Exclusao::SoAfinidade);
    }
    if !c.conectado {
        return Some(Exclusao::Conexao);
    }
    if !c.carga.aceita() {
        return Some(Exclusao::Carga);
    }
    None
}

fn afinidade_de(c: &Candidato, p: &Pedido, unico_proprio: Option<&str>) -> Afinidade {
    if p.modo.no_fixado() == Some(c.no.as_str()) {
        Afinidade::Fixado
    } else if p.no_referencia.as_deref() == Some(c.no.as_str()) {
        Afinidade::Referencia
    } else if c.casa {
        Afinidade::Casa
    } else if unico_proprio == Some(c.no.as_str()) {
        Afinidade::UnicoProprio
    } else {
        Afinidade::Nenhuma
    }
}

/// Desempate entre alternativas: dono antes de autorizado, maior folga, menor `no`.
fn melhor_alternativa<'a>(v: impl Iterator<Item = &'a Candidato>) -> Option<&'a Candidato> {
    v.min_by(|a, b| {
        b.dono
            .cmp(&a.dono)
            .then_with(|| {
                let fa = a.carga.folga().unwrap_or(0.0);
                let fb = b.carga.folga().unwrap_or(0.0);
                fb.partial_cmp(&fa).unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.no.cmp(&b.no))
    })
}

/// Decide o nó de um trabalho novo. Determinística: mesma entrada, mesma saída.
pub fn decidir(p: &Pedido, candidatos: &[Candidato]) -> Decisao {
    let mut ordem: Vec<&Candidato> = candidatos.iter().collect();
    ordem.sort_by(|a, b| a.no.cmp(&b.no));
    ordem.dedup_by(|a, b| a.no == b.no);

    // A regra de hoje: o único nó de que a pessoa é dona, ativo e conectado.
    let proprios: Vec<&str> = ordem
        .iter()
        .filter(|c| c.acesso && c.dono && c.conectado)
        .map(|c| c.no.as_str())
        .collect();
    let unico_proprio = match proprios.as_slice() {
        [um] => Some(*um),
        _ => {
            // Sem nenhum nó próprio ligado à área em `nos_areas`, um segundo nó conectado
            // que não passa nos filtros base (ex.: sem conta/agente/pasta) não anula o único
            // nó próprio legado realmente elegível. Quando já há nó ligado à área, a escolha
            // segue normalmente para a etapa automática (preservando `motivo::AUTOMATICO`).
            let algum_ligado = ordem
                .iter()
                .any(|c| c.acesso && c.dono && c.conectado && c.area == VinculoArea::Ligado);
            if algum_ligado {
                None
            } else {
                let elegiveis_legado: Vec<&str> = ordem
                    .iter()
                    .filter(|c| {
                        c.acesso
                            && c.dono
                            && c.conectado
                            && c.area == VinculoArea::LegadoDoDono
                            && filtro_base(c).is_none()
                    })
                    .map(|c| c.no.as_str())
                    .collect();
                match elegiveis_legado.as_slice() {
                    [um] => Some(*um),
                    _ => None,
                }
            }
        }
    };

    let candidatos_aud: Vec<Avaliado> = ordem
        .iter()
        .map(|c| Avaliado {
            no: c.no.clone(),
            afinidade: afinidade_de(c, p, unico_proprio),
            excluido_por: filtro_alternativa(c, p),
            carga: c.carga,
        })
        .collect();
    let feito = |resultado| Decisao {
        resultado,
        candidatos: candidatos_aud.clone(),
    };

    // 1. Fixado: nunca sai dele.
    if let Some(fixo) = p.modo.no_fixado() {
        let Some(c) = ordem.iter().find(|c| c.no == fixo) else {
            return feito(Resultado::Recusado {
                motivo: motivo::FIXADO_INEXISTENTE,
            });
        };
        if filtro_base(c).is_some() {
            return feito(Resultado::Recusado {
                motivo: motivo::FIXADO_INELEGIVEL,
            });
        }
        let no = c.no.clone();
        return feito(if !c.conectado {
            Resultado::Fila {
                no,
                motivo: motivo::FIXADO_INDISPONIVEL,
            }
        } else if c.carga.saturado() {
            Resultado::Fila {
                no,
                motivo: motivo::FIXADO_SATURADO,
            }
        } else {
            Resultado::Escolhido {
                no,
                motivo: motivo::FIXADO,
            }
        });
    }

    // 2. Afinidade: referência, casa, único próprio; o primeiro que passa nos filtros base.
    let mut com_afinidade: Vec<(&Candidato, Afinidade)> = ordem
        .iter()
        .map(|c| (*c, afinidade_de(c, p, unico_proprio)))
        .filter(|(c, a)| *a != Afinidade::Nenhuma && filtro_base(c).is_none())
        .collect();
    com_afinidade.sort_by(|(a, x), (b, y)| x.cmp(y).then_with(|| a.no.cmp(&b.no)));
    let preferido_par = com_afinidade.first().copied();
    let preferido = preferido_par.map(|(c, _)| c);
    let afinidade_preferido = preferido_par.map(|(_, a)| a);

    // Balanceamento proativo: quando o nó de `Casa` (nova conversa sem `no_referencia`) já está
    // `Ocupado` e há outro nó elegível `Livre`, redistribui antes de a casa saturar.
    if p.balancear_casa_ocupada
        && afinidade_preferido == Some(Afinidade::Casa)
        && preferido.is_some_and(|c| c.conectado && matches!(c.carga, EstadoCarga::Ocupado { .. }))
    {
        let livres = ordem
            .iter()
            .copied()
            .filter(|c| Some(c.no.as_str()) != preferido.map(|x| x.no.as_str()))
            .filter(|c| filtro_alternativa(c, p).is_none())
            .filter(|c| matches!(c.carga, EstadoCarga::Livre { .. }));
        if let Some(alt) = melhor_alternativa(livres) {
            return feito(Resultado::Escolhido {
                no: alt.no.clone(),
                motivo: motivo::REDISTRIBUIDO,
            });
        }
    }

    // Fica nele enquanto não está saturado. Carga desconhecida aqui é o comportamento de
    // hoje (o trabalho já era dele), mas precisa de conexão.
    if let Some(c) = preferido
        && c.conectado
        && !c.carga.saturado()
    {
        return feito(Resultado::Escolhido {
            no: c.no.clone(),
            motivo: motivo::AFINIDADE,
        });
    }

    // 3. Alternativas: elegíveis por inteiro (carga conhecida, com vaga).
    let alternativas = ordem
        .iter()
        .copied()
        .filter(|c| Some(c.no.as_str()) != preferido.map(|x| x.no.as_str()))
        .filter(|c| filtro_alternativa(c, p).is_none());
    if let Some(alt) = melhor_alternativa(alternativas) {
        return feito(Resultado::Escolhido {
            no: alt.no.clone(),
            motivo: if preferido.is_some() {
                motivo::REDISTRIBUIDO
            } else {
                motivo::AUTOMATICO
            },
        });
    }

    // 4. Ninguém com vaga: espera no preferido (saturado ou fora), senão no melhor saturado.
    if let Some(c) = preferido {
        return feito(Resultado::Fila {
            no: c.no.clone(),
            motivo: motivo::AFINIDADE_SATURADA,
        });
    }
    let saturados = ordem.iter().copied().filter(|c| {
        filtro_base(c).is_none()
            && c.area == VinculoArea::Ligado
            && c.conectado
            && c.carga.saturado()
            && (c.dono || (p.incluir_autorizados && p.vagas_em_nos_alheios > 0))
    });
    if let Some(c) = melhor_alternativa(saturados) {
        return feito(Resultado::Fila {
            no: c.no.clone(),
            motivo: motivo::TODOS_SATURADOS,
        });
    }
    feito(Resultado::Recusado {
        motivo: motivo::ESCOLHA_SERVIDOR,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use motor_contrato::contrato::TetosCarga;

    const T0: &str = "2026-12-08T12:00:00.000Z";
    const GIB: u64 = 1 << 30;

    fn agora() -> i64 {
        ms_de_hora(T0).unwrap()
    }

    fn carga(lido_em: &str) -> CargaNo {
        CargaNo {
            lido_em: lido_em.into(),
            cpus: Some(8),
            carga_1m: Some(1.0),
            cpu_pct: Some(20.0),
            mem_total_bytes: Some(16 * GIB),
            mem_disponivel_bytes: Some(12 * GIB),
            ram_pct: None,
            psi_cpu_some10: Some(0.0),
            psi_mem_some10: Some(0.0),
            disco_total_bytes: None,
            disco_livre_bytes: Some(100 * GIB),
            disco_pct: None,
            rede_rx_bps: None,
            rede_tx_bps: None,
            fila_local: 0,
            tetos: TetosCarga {
                sessoes_acordadas: 10,
                memoria_no_mb: 8192,
            },
            saturado: false,
            motivo: String::new(),
        }
    }

    fn retrato(c: CargaNo) -> Retrato {
        Retrato {
            sessoes_acordadas: Some(2),
            memoria_bytes: Some(GIB),
            carga: Some(c),
        }
    }

    fn avaliar(r: &Retrato) -> EstadoCarga {
        avaliar_carga(
            r,
            true,
            agora(),
            &Historico::default(),
            &Limiares::default(),
        )
        .0
    }

    // ---------------------------------------------------------- estado de carga

    #[test]
    fn retrato_de_valor_le_campos_e_ignora_carga_invalida() {
        let v = serde_json::json!({"sessoes_acordadas": 3, "memoria_bytes": 5,
            "carga": serde_json::to_value(carga(T0)).unwrap()});
        let r = Retrato::de_valor(&v);
        assert_eq!(r.sessoes_acordadas, Some(3));
        assert_eq!(r.carga.as_ref().unwrap().cpus, Some(8));
        let r = Retrato::de_valor(&serde_json::json!({"carga": {"lido_em": T0}}));
        assert!(
            r.carga.is_none(),
            "bloco sem obrigatórios conta como ausente"
        );
        assert!(Retrato::de_valor(&Value::Null).carga.is_none());
    }

    #[test]
    fn desconhecido_falha_fechada() {
        let lim = Limiares::default();
        let h = Historico::default();
        let r = retrato(carga(T0));
        let casos: Vec<(Retrato, bool, i64, MotivoDesconhecido)> = vec![
            (r.clone(), false, agora(), MotivoDesconhecido::Desconectado),
            (
                Retrato {
                    carga: None,
                    ..r.clone()
                },
                true,
                agora(),
                MotivoDesconhecido::SemCarga,
            ),
            (
                retrato(CargaNo {
                    mem_disponivel_bytes: None,
                    ..carga(T0)
                }),
                true,
                agora(),
                MotivoDesconhecido::SemMemoria,
            ),
            (
                retrato(carga("ontem")),
                true,
                agora(),
                MotivoDesconhecido::HoraInvalida,
            ),
            (
                r.clone(),
                true,
                agora() + 75_001,
                MotivoDesconhecido::RetratoVelho,
            ),
        ];
        for (r, con, t, m) in casos {
            let (e, h2) = avaliar_carga(&r, con, t, &h, &lim);
            assert_eq!(e, EstadoCarga::Desconhecido(m));
            assert!(!e.aceita());
            assert_eq!(h2, h, "desconhecido não mexe no histórico");
        }
        // No limite do frescor ainda vale.
        assert!(
            avaliar_carga(&r, true, agora() + 75_000, &h, &lim)
                .0
                .aceita()
        );
    }

    #[test]
    fn saturado_por_cada_motivo() {
        let base = carga(T0);
        let casos: Vec<(Retrato, MotivoSaturado)> = vec![
            (
                Retrato {
                    sessoes_acordadas: Some(10),
                    ..retrato(base.clone())
                },
                MotivoSaturado::TetoSessoes,
            ),
            (
                Retrato {
                    memoria_bytes: Some(8192 << 20),
                    ..retrato(base.clone())
                },
                MotivoSaturado::TetoMemoria,
            ),
            (
                retrato(CargaNo {
                    mem_disponivel_bytes: Some(GIB),
                    ..base.clone()
                }),
                MotivoSaturado::MemoriaHost,
            ),
            (
                retrato(CargaNo {
                    mem_total_bytes: Some(4 * GIB),
                    mem_disponivel_bytes: Some(GIB - 1),
                    ..base.clone()
                }),
                MotivoSaturado::MemoriaHost,
            ),
            (
                retrato(CargaNo {
                    psi_mem_some10: Some(20.5),
                    ..base.clone()
                }),
                MotivoSaturado::PressaoMemoria,
            ),
            (
                retrato(CargaNo {
                    disco_livre_bytes: Some(GIB),
                    ..base.clone()
                }),
                MotivoSaturado::Disco,
            ),
            (
                retrato(CargaNo {
                    fila_local: 1,
                    ..base.clone()
                }),
                MotivoSaturado::Fila,
            ),
            (
                retrato(CargaNo {
                    saturado: true,
                    motivo: "fila".into(),
                    ..base.clone()
                }),
                MotivoSaturado::DoNo,
            ),
        ];
        for (r, m) in casos {
            assert_eq!(avaliar(&r), EstadoCarga::Saturado(m), "{m:?}");
        }
    }

    #[test]
    fn cpu_satura_so_com_duas_batidas_seguidas() {
        let lim = Limiares::default();
        let alta = |t: &str| {
            retrato(CargaNo {
                carga_1m: Some(13.0),
                ..carga(t)
            })
        };
        let t1 = "2026-12-08T12:00:00.000Z";
        let t2 = "2026-12-08T12:00:30.000Z";
        let (e1, h1) = avaliar_carga(&alta(t1), true, agora(), &Historico::default(), &lim);
        assert!(e1.aceita(), "uma batida alta não satura: {e1:?}");
        // Reavaliar a mesma leitura não conta outra batida.
        let (e1b, h1b) = avaliar_carga(&alta(t1), true, agora(), &h1, &lim);
        assert!(e1b.aceita());
        assert_eq!(h1b, h1);
        let (e2, h2) = avaliar_carga(&alta(t2), true, agora() + 30_000, &h1, &lim);
        assert_eq!(e2, EstadoCarga::Saturado(MotivoSaturado::Cpu));
        assert!(h2.saturado);
        // Sem `cpus` não dá para julgar CPU: não satura por ela.
        let sem_cpus = retrato(CargaNo {
            cpus: None,
            carga_1m: Some(99.0),
            ..carga(t2)
        });
        assert!(
            avaliar_carga(&sem_cpus, true, agora(), &h1, &lim)
                .0
                .aceita()
        );
    }

    #[test]
    fn histerese_de_saida() {
        let lim = Limiares::default();
        let horas = [
            "2026-12-08T12:00:00.000Z",
            "2026-12-08T12:00:30.000Z",
            "2026-12-08T12:01:00.000Z",
        ];
        let cheio = retrato(CargaNo {
            fila_local: 2,
            ..carga(horas[0])
        });
        let (e, h) = avaliar_carga(&cheio, true, agora(), &Historico::default(), &lim);
        assert!(e.saturado());
        let ok1 = retrato(carga(horas[1]));
        let (e, h) = avaliar_carga(&ok1, true, agora() + 30_000, &h, &lim);
        assert_eq!(
            e,
            EstadoCarga::Saturado(MotivoSaturado::Histerese),
            "1 batida abaixo"
        );
        let (e, h) = avaliar_carga(&ok1, true, agora() + 30_000, &h, &lim);
        assert_eq!(
            e,
            EstadoCarga::Saturado(MotivoSaturado::Histerese),
            "mesma leitura"
        );
        let ok2 = retrato(carga(horas[2]));
        let (e, h) = avaliar_carga(&ok2, true, agora() + 60_000, &h, &lim);
        assert!(e.aceita(), "2 batidas abaixo: sai ({e:?})");
        assert!(!h.saturado);
        // Recaída zera a contagem de saída.
        let mut h3 = h.clone();
        h3.saturado = true;
        h3.abaixo_seguidas = 1;
        let recai = retrato(CargaNo {
            fila_local: 1,
            ..carga("2026-12-08T12:01:30.000Z")
        });
        let (_, h4) = avaliar_carga(&recai, true, agora() + 90_000, &h3, &lim);
        assert_eq!(h4.abaixo_seguidas, 0);
    }

    #[test]
    fn ocupado_e_folga() {
        let r = Retrato {
            sessoes_acordadas: Some(8),
            ..retrato(carga(T0))
        };
        assert_eq!(avaliar(&r), EstadoCarga::Ocupado { folga: 0.2 });
        let r = retrato(CargaNo {
            cpu_pct: Some(85.0),
            ..carga(T0)
        });
        assert_eq!(avaliar(&r), EstadoCarga::Ocupado { folga: 0.15 });
        let r = retrato(CargaNo {
            mem_disponivel_bytes: Some(3 * GIB),
            ..carga(T0)
        });
        assert_eq!(avaliar(&r), EstadoCarga::Ocupado { folga: 0.1875 });
        // Livre: min(8/10, 12/16, 0.8) = 0.75.
        assert_eq!(
            avaliar(&retrato(carga(T0))),
            EstadoCarga::Livre { folga: 0.75 }
        );
        // Sem cpu_pct (primeira batida) a folga usa o resto.
        let r = retrato(CargaNo {
            cpu_pct: None,
            ..carga(T0)
        });
        assert_eq!(avaliar(&r), EstadoCarga::Livre { folga: 0.75 });
    }

    // ---------------------------------------------------------- decisão

    fn livre(f: f64) -> EstadoCarga {
        EstadoCarga::Livre { folga: f }
    }

    const SAT: EstadoCarga = EstadoCarga::Saturado(MotivoSaturado::Fila);
    const DESC: EstadoCarga = EstadoCarga::Desconhecido(MotivoDesconhecido::SemCarga);

    fn no(id: &str, carga: EstadoCarga) -> Candidato {
        Candidato {
            no: id.into(),
            acesso: true,
            dono: true,
            area: VinculoArea::Ligado,
            pasta: true,
            agente: true,
            conta: true,
            teto_area_cheio: false,
            casa: false,
            conectado: true,
            carga,
        }
    }

    fn auto() -> Pedido {
        Pedido {
            modo: Modo::Automatico,
            no_referencia: None,
            incluir_autorizados: false,
            vagas_em_nos_alheios: 4,
            balancear_casa_ocupada: false,
        }
    }

    fn escolhido(no: &str, motivo: &'static str) -> Resultado {
        Resultado::Escolhido {
            no: no.into(),
            motivo,
        }
    }

    fn fila(no: &str, motivo: &'static str) -> Resultado {
        Resultado::Fila {
            no: no.into(),
            motivo,
        }
    }

    #[test]
    fn cada_filtro_obrigatorio_exclui_com_o_seu_codigo() {
        type Mexe = fn(&mut Candidato);
        let casos: [(Mexe, Exclusao); 10] = [
            (|c| c.acesso = false, Exclusao::Acesso),
            (|c| c.area = VinculoArea::Nao, Exclusao::Area),
            (|c| c.pasta = false, Exclusao::Pasta),
            (|c| c.agente = false, Exclusao::Agente),
            (|c| c.conta = false, Exclusao::Conta),
            (|c| c.teto_area_cheio = true, Exclusao::TetoArea),
            (|c| c.dono = false, Exclusao::NoAlheio),
            (
                |c| c.area = VinculoArea::LegadoDoDono,
                Exclusao::SoAfinidade,
            ),
            (|c| c.conectado = false, Exclusao::Conexao),
            (|c| c.carga = SAT, Exclusao::Carga),
        ];
        for (mexe, excl) in casos {
            let mut b = no("b", livre(0.9));
            mexe(&mut b);
            // `a` é a referência saturada: a decisão procura alternativa e avalia `b`.
            let p = Pedido {
                no_referencia: Some("a".into()),
                ..auto()
            };
            let d = decidir(&p, &[no("a", SAT), b]);
            let vb = d.candidatos.iter().find(|x| x.no == "b").unwrap();
            assert_eq!(vb.excluido_por, Some(excl), "{}", excl.codigo());
            assert_eq!(
                d.resultado,
                fila("a", motivo::AFINIDADE_SATURADA),
                "{excl:?}"
            );
        }
    }

    #[test]
    fn desconhecido_nunca_recebe_redistribuicao() {
        let p = Pedido {
            no_referencia: Some("a".into()),
            ..auto()
        };
        let d = decidir(&p, &[no("a", SAT), no("b", DESC)]);
        assert_eq!(d.resultado, fila("a", motivo::AFINIDADE_SATURADA));
        // Sem afinidade nenhuma: nem desconhecido nem saturado recebem; recusa de hoje.
        let d = decidir(&auto(), &[no("b", DESC), no("c", DESC)]);
        assert_eq!(
            d.resultado,
            Resultado::Recusado {
                motivo: motivo::ESCOLHA_SERVIDOR
            }
        );
    }

    #[test]
    fn compatibilidade_um_no_proprio_igual_a_hoje() {
        // Motor antigo (sem carga) e nó sem área ligada: escolhido como hoje.
        let mut a = no("a", DESC);
        a.area = VinculoArea::LegadoDoDono;
        let d = decidir(&auto(), std::slice::from_ref(&a));
        assert_eq!(d.resultado, escolhido("a", motivo::AFINIDADE));
        assert_eq!(d.candidatos[0].afinidade, Afinidade::UnicoProprio);
        // Saturado: fila, nunca recusa.
        a.carga = SAT;
        let d = decidir(&auto(), &[a.clone()]);
        assert_eq!(d.resultado, fila("a", motivo::AFINIDADE_SATURADA));
        // Um nó alheio conectado não muda o "único próprio".
        let mut alheio = no("z", DESC);
        alheio.dono = false;
        a.carga = DESC;
        let d = decidir(&auto(), &[a, alheio]);
        assert_eq!(d.resultado, escolhido("a", motivo::AFINIDADE));
        // Dois próprios sem nada que escolha: a recusa de hoje.
        let mut b = no("b", DESC);
        b.area = VinculoArea::LegadoDoDono;
        let mut a = no("a", DESC);
        a.area = VinculoArea::LegadoDoDono;
        let d = decidir(&auto(), &[a, b]);
        assert_eq!(
            d.resultado,
            Resultado::Recusado {
                motivo: motivo::ESCOLHA_SERVIDOR
            }
        );
    }

    #[test]
    fn afinidade_fica_enquanto_nao_satura_mesmo_ocupado() {
        let p = Pedido {
            no_referencia: Some("a".into()),
            ..auto()
        };
        let ocup = EstadoCarga::Ocupado { folga: 0.05 };
        let d = decidir(&p, &[no("a", ocup), no("b", livre(0.99))]);
        assert_eq!(d.resultado, escolhido("a", motivo::AFINIDADE));
        // Referência saturada: redistribui para a melhor alternativa.
        let d = decidir(
            &p,
            &[no("a", SAT), no("b", livre(0.3)), no("c", livre(0.6))],
        );
        assert_eq!(d.resultado, escolhido("c", motivo::REDISTRIBUIDO));
        // Referência fora do ar: idem (a carga desconhecida dela não importa).
        let mut a = no("a", DESC);
        a.conectado = false;
        let d = decidir(&p, &[a, no("b", livre(0.3))]);
        assert_eq!(d.resultado, escolhido("b", motivo::REDISTRIBUIDO));
    }

    #[test]
    fn ordem_de_afinidade_referencia_casa_unico() {
        let mut casa = no("c", livre(0.5));
        casa.casa = true;
        let p = Pedido {
            no_referencia: Some("r".into()),
            ..auto()
        };
        let d = decidir(&p, &[casa.clone(), no("r", livre(0.1))]);
        assert_eq!(
            d.resultado,
            escolhido("r", motivo::AFINIDADE),
            "referência antes de casa"
        );
        let d = decidir(&auto(), &[casa.clone(), no("x", livre(0.9))]);
        assert_eq!(
            d.resultado,
            escolhido("c", motivo::AFINIDADE),
            "casa antes da folga"
        );
        // Referência que não passa no filtro base (sem a pasta) não é afinidade: vai para a casa.
        let mut r = no("r", livre(0.9));
        r.pasta = false;
        let d = decidir(&p, &[casa, r]);
        assert_eq!(d.resultado, escolhido("c", motivo::AFINIDADE));
    }

    #[test]
    fn desempate_dono_folga_e_no_id() {
        let mut alheio = no("a", livre(0.99));
        alheio.dono = false;
        let p = Pedido {
            incluir_autorizados: true,
            ..auto()
        };
        // Dois próprios + um alheio, sem afinidade: dono primeiro, depois folga.
        let d = decidir(
            &p,
            &[
                alheio.clone(),
                no("b", livre(0.2)),
                no("c", livre(0.4)),
                no("d", livre(0.1)),
            ],
        );
        // Com 3 próprios conectados não há "único próprio".
        assert_eq!(d.resultado, escolhido("c", motivo::AUTOMATICO));
        // Empate de folga: menor `no`.
        let d = decidir(&p, &[no("y", livre(0.4)), no("x", livre(0.4))]);
        assert_eq!(d.resultado, escolhido("x", motivo::AUTOMATICO));
        // Só o alheio tem vaga: vai nele com opção e vaga; sem opção, fila.
        let mut ref_sat = no("r", SAT);
        ref_sat.casa = true;
        let d = decidir(&p, &[alheio.clone(), ref_sat.clone()]);
        assert_eq!(d.resultado, escolhido("a", motivo::REDISTRIBUIDO));
        let sem_vaga = Pedido {
            vagas_em_nos_alheios: 0,
            ..p.clone()
        };
        let d = decidir(&sem_vaga, &[alheio.clone(), ref_sat.clone()]);
        assert_eq!(d.resultado, fila("r", motivo::AFINIDADE_SATURADA));
        let d = decidir(&auto(), &[alheio, ref_sat]);
        assert_eq!(d.resultado, fila("r", motivo::AFINIDADE_SATURADA));
    }

    #[test]
    fn todos_saturados_vai_para_fila() {
        let d = decidir(&auto(), &[no("b", SAT), no("a", SAT)]);
        assert_eq!(d.resultado, fila("a", motivo::TODOS_SATURADOS));
        let p = Pedido {
            no_referencia: Some("b".into()),
            ..auto()
        };
        let d = decidir(&p, &[no("b", SAT), no("a", SAT)]);
        assert_eq!(d.resultado, fila("b", motivo::AFINIDADE_SATURADA));
    }

    #[test]
    fn fixado_e_so_este_nunca_saem() {
        for modo in [Modo::Fixo("a".into()), Modo::SoEste("a".into())] {
            let p = Pedido {
                modo: modo.clone(),
                ..auto()
            };
            let d = decidir(&p, &[no("a", livre(0.1)), no("b", livre(0.9))]);
            assert_eq!(d.resultado, escolhido("a", motivo::FIXADO));
            let d = decidir(&p, &[no("a", SAT), no("b", livre(0.9))]);
            assert_eq!(d.resultado, fila("a", motivo::FIXADO_SATURADO));
            let mut fora = no("a", DESC);
            fora.conectado = false;
            let d = decidir(&p, &[fora, no("b", livre(0.9))]);
            assert_eq!(d.resultado, fila("a", motivo::FIXADO_INDISPONIVEL));
            // Desconhecido conectado: fixado é escolha da pessoa, roda como hoje.
            let d = decidir(&p, &[no("a", DESC)]);
            assert_eq!(d.resultado, escolhido("a", motivo::FIXADO));
            let mut sem_conta = no("a", livre(0.9));
            sem_conta.conta = false;
            let d = decidir(&p, &[sem_conta, no("b", livre(0.9))]);
            assert_eq!(
                d.resultado,
                Resultado::Recusado {
                    motivo: motivo::FIXADO_INELEGIVEL
                }
            );
            let d = decidir(&p, &[no("b", livre(0.9))]);
            assert_eq!(
                d.resultado,
                Resultado::Recusado {
                    motivo: motivo::FIXADO_INEXISTENTE
                }
            );
        }
    }

    #[test]
    fn area_de_outro_no_nunca_recebe() {
        // Pessoa com acesso às áreas A e B; o nó "b" só está ligado a B. Pedido em A com o nó
        // de A saturado: fila em A, nunca "b".
        let mut so_b = no("b", livre(0.99));
        so_b.area = VinculoArea::Nao;
        let mut a = no("a", SAT);
        a.casa = true;
        let d = decidir(&auto(), &[a, so_b]);
        assert_eq!(d.resultado, fila("a", motivo::AFINIDADE_SATURADA));
        assert_eq!(d.candidatos[1].excluido_por, Some(Exclusao::Area));
    }

    #[test]
    fn deterministica_e_auditoria_completa() {
        let p = Pedido {
            no_referencia: Some("m".into()),
            ..auto()
        };
        let nos = vec![no("z", livre(0.5)), no("m", SAT), no("k", livre(0.5))];
        let d1 = decidir(&p, &nos);
        let mut inverso = nos.clone();
        inverso.reverse();
        assert_eq!(
            d1.resultado,
            escolhido("k", motivo::REDISTRIBUIDO),
            "empate: menor no"
        );
        assert_eq!(
            decidir(&p, &inverso),
            d1,
            "a ordem da entrada não muda nada"
        );
        // Nó repetido na entrada (defeito de quem chama): vale o primeiro, sem duplicar.
        let mut repetido = nos.clone();
        repetido.push(no("k", livre(0.1)));
        let d2 = decidir(&p, &repetido);
        assert_eq!(d2.resultado, d1.resultado);
        let d1 = d2;
        let nomes: Vec<&str> = d1.candidatos.iter().map(|c| c.no.as_str()).collect();
        assert_eq!(nomes, ["k", "m", "z"], "auditoria em ordem, sem duplicata");
        assert_eq!(d1.candidatos[1].afinidade, Afinidade::Referencia);
        assert_eq!(d1.candidatos[1].excluido_por, Some(Exclusao::Carga));
        // Códigos fechados e estáveis.
        assert_eq!(d1.resultado.codigo(), "escolhido");
        assert_eq!(SAT.codigo(), "saturado");
        assert_eq!(Modo::SoEste("x".into()).codigo(), "so_este");
    }

    #[test]
    fn segundo_no_sem_conta_nao_anula_unico_proprio_legado() {
        let mut no_vps = no("no-vps", livre(0.42));
        no_vps.area = VinculoArea::LegadoDoDono;
        let mut no_pc = no("no-pc", livre(0.88));
        no_pc.area = VinculoArea::LegadoDoDono;
        no_pc.conta = false;

        let d = decidir(&auto(), &[no_vps, no_pc]);
        assert_eq!(d.resultado, escolhido("no-vps", motivo::AFINIDADE));
        let vps_aud = d.candidatos.iter().find(|c| c.no == "no-vps").unwrap();
        let pc_aud = d.candidatos.iter().find(|c| c.no == "no-pc").unwrap();
        assert_eq!(vps_aud.afinidade, Afinidade::UnicoProprio);
        assert_eq!(pc_aud.excluido_por, Some(Exclusao::Conta));
    }

    #[test]
    fn balanceamento_proativo_casa_ocupada_redistribui_para_livre_sem_quebrar_referencia() {
        let mut casa_ocup = no("vps", EstadoCarga::Ocupado { folga: 0.18 });
        casa_ocup.casa = true;
        let pc_livre = no("pc", livre(0.91));
        let nb_livre = no("nb", livre(0.70));
        let pc_ocup = no("pc", EstadoCarga::Ocupado { folga: 0.40 });

        let p_bal = Pedido {
            balancear_casa_ocupada: true,
            ..auto()
        };
        // Casa ocupada + alternativas livres: redistribui proativamente para o livre com maior folga.
        let d = decidir(&p_bal, &[casa_ocup.clone(), nb_livre, pc_livre.clone()]);
        assert_eq!(d.resultado, escolhido("pc", motivo::REDISTRIBUIDO));

        // Casa ocupada + só alternativa também ocupada: mantém na casa.
        let d_sem_livre = decidir(&p_bal, &[casa_ocup.clone(), pc_ocup]);
        assert_eq!(d_sem_livre.resultado, escolhido("vps", motivo::AFINIDADE));

        // Casa livre: mantém na casa mesmo com outra máquina ainda mais livre.
        let mut casa_livre = no("vps", livre(0.55));
        casa_livre.casa = true;
        let d_livre = decidir(&p_bal, &[casa_livre, pc_livre.clone()]);
        assert_eq!(d_livre.resultado, escolhido("vps", motivo::AFINIDADE));

        // Referência (subchat/mesma conversa) ocupada: permanece no nó de referência.
        let p_ref = Pedido {
            no_referencia: Some("vps".into()),
            balancear_casa_ocupada: true,
            ..auto()
        };
        let d_ref = decidir(&p_ref, &[casa_ocup, pc_livre]);
        assert_eq!(d_ref.resultado, escolhido("vps", motivo::AFINIDADE));
    }
}
