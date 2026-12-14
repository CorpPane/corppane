//! Lista única de bloqueios (`rede_bloqueios`), proteções fixas e dinâmicas (`rede_protegidos`),
//! lotes do `ajudante` com teto global `65.536` e taxa `600/h`, índice L7 em trie binária
//! comprimida `O(32)`/`O(128)`, escudo L7 fail-closed com LRU e escudo L4 `/32`+`/64`
//! (`C11-21..C11-26`, `C11-36..C11-37`, `C11-42`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c11::firewall_e_emergencia::{OrigensPorta, isencao_emergencia_ativa};
use crate::c11::{
    CidrCanonico, ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO, ERRO_BLOQUEIO_COBRE_PROTEGIDO,
    ERRO_BLOQUEIO_DERRUBA_SESSAO, ERRO_BLOQUEIO_FAIXA_RESERVADA, ERRO_BLOQUEIOS_MAXIMO,
    ERRO_CONFLITO, ERRO_ENTRADA_INVALIDA, ERRO_HASH_DIVERGENTE, ERRO_ORIGEM_BLOQUEADA,
    ERRO_ORIGEM_INVALIDA, ERRO_PROTEGIDOS_MAXIMO, ERRO_RATE_LIMIT, ERRO_REQUER_NIVEL3, ErroC11,
    EscopoFaixaReservada, FamiliaIp, OrigemAutorizacaoAjudante, classificar_faixa_reservada,
    contem_controle, igual_tempo_constante, normalizar_ip, prefixo_l4_ou_prova, sha256_hex,
    validar_hash_sha256_hex,
};

// ── Constantes normativas (`C11-21..C11-26`, `C11-36..C11-37`) ──────────────────────────────

pub const BLOQUEIOS_MAXIMO_ATIVOS: usize = 65_536;
pub const PROTEGIDOS_MAXIMO_BANCO: usize = 1_024;
pub const PROTEGIDOS_MAXIMO_AJUDANTE: usize = 64;

pub const BLOQUEIO_MANUAL_MAX_S: i64 = 31_536_000; // 365 dias
pub const BLOQUEIO_MANUAL_SEM_N3_MAX_S: i64 = 604_800; // 7 dias
pub const BLOQUEIO_AUTO_MAX_S: i64 = 86_400; // 24 h
pub const PROTECAO_DINAMICA_JANELA_S: i64 = 86_400; // 24 h

pub const BLOQUEIO_DELTA_INLINE_MAX: usize = 256;
pub const BLOQUEIO_DELTA_ARQUIVO_MAX: usize = 8_192;
pub const BLOQUEIO_DELTA_ARQUIVO_MAX_BYTES: usize = 1_048_576; // 1 MiB

pub const BLOQUEIO_AUTO_POR_CHAMADA_MAX: usize = 64;
pub const BLOQUEIO_AUTO_POR_HORA_MAX: usize = 600;
pub const BLOQUEIO_AUTO_JANELA_S: i64 = 3_600;

pub const ESCUDO_L7_INICIAL_S: i64 = 900; // 15 min
pub const ESCUDO_L7_REINCIDENCIA_JANELA_S: i64 = 604_800; // 7 dias
pub const ESCUDO_L7_TETO_S: i64 = 86_400; // 24 h
pub const ESCUDO_L7_MAX_ORIGENS_PADRAO: usize = 8_192;

pub const ESCUDO_L4_BLOQUEIO_S: i64 = 600; // 10 min
pub const ESCUDO_L4_MAX_ORIGENS_PADRAO: usize = 8_192;

// ── Tipos de bloqueio e proteção (`C11-21`) ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CamadaBloqueio {
    L4,
    L7,
    Ambas,
}

impl CamadaBloqueio {
    pub const fn inclui_l4(self) -> bool {
        matches!(self, Self::L4 | Self::Ambas)
    }

    pub const fn inclui_l7(self) -> bool {
        matches!(self, Self::L7 | Self::Ambas)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemBloqueio {
    Manual,
    AutoL4,
    AutoL7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoEscudo {
    Desligado,
    Observar,
    Ligado,
}

/// Verdadeiro para bloqueios amplos (`< /24` em IPv4 ou `< /48` em IPv6 — `C11-21.2`).
pub const fn eh_bloqueio_amplo(cidr: &CidrCanonico) -> bool {
    match cidr.familia() {
        FamiliaIp::Ipv4 => cidr.prefixo() < 24,
        FamiliaIp::Ipv6 => cidr.prefixo() < 48,
    }
}

/// Sessão administrativa recente ou nó pareado conectado para proteção dinâmica (`C11-21.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct OrigemDinamicaProtegida {
    pub ip: IpAddr,
    pub rotulo: String,
    /// `None` para nós atualmente conectados; `Some(ts)` para último acesso de administrador.
    pub ultimo_acesso_em: Option<i64>,
}

impl OrigemDinamicaProtegida {
    /// Fail-closed: sob recuo de relógio (`ultimo_acesso_em > agora_s`), mantém proteção ativa
    /// para nunca derrubar sessão administrativa por desvio de relógio.
    pub fn ativa_em(&self, agora_s: i64) -> bool {
        match self.ultimo_acesso_em {
            None => true,
            Some(ts) => {
                if ts > agora_s {
                    true
                } else {
                    agora_s.saturating_sub(ts) <= PROTECAO_DINAMICA_JANELA_S
                }
            }
        }
    }
}

/// Entrada de criação de bloqueio (`POST /api/v1/config/rede/bloqueios` ou vigia interno).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EntradaNovoBloqueio {
    pub cidr: String,
    pub camada: CamadaBloqueio,
    pub origem: OrigemBloqueio,
    pub motivo: String,
    #[serde(default)]
    pub expira_em: Option<i64>,
    #[serde(default)]
    pub confirmar_derrubar: bool,
    #[serde(default)]
    pub alteracao_id: Option<String>,
}

/// Contexto para validar um novo bloqueio (`C11-21`, `C11-37`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextoValidacaoBloqueio {
    pub tem_nivel3: bool,
    pub total_ativos_atual: usize,
    pub duplicado_ativo: bool,
    pub protegidos_fixos: Vec<CidrCanonico>,
    pub protegidos_ajudante: Vec<CidrCanonico>,
    pub protecoes_dinamicas: Vec<OrigemDinamicaProtegida>,
    pub ips_locais_maquina: Vec<IpAddr>,
    pub alteracao_bloqueio_amplo_aberta_id: Option<String>,
    pub exigir_alteracao_amplo_aberta: bool,
}

/// Resultado validado pronto para persistência e aplicação no kernel / trie L7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloqueioValidado {
    pub cidr: CidrCanonico,
    pub camada: CamadaBloqueio,
    pub origem: OrigemBloqueio,
    pub motivo: String,
    pub expira_em: Option<i64>,
    pub eh_amplo: bool,
    pub exige_duas_fases: bool,
    pub exige_prova_ssh: bool,
    pub sessoes_derrubadas: Vec<String>,
}

/// Valida integralmente um novo bloqueio segundo `C11-21`, `C11-26` e `C11-37`.
pub fn validar_novo_bloqueio(
    entrada: &EntradaNovoBloqueio,
    ctx: &ContextoValidacaoBloqueio,
    agora_s: i64,
) -> Result<BloqueioValidado, ErroC11> {
    let motivo = entrada.motivo.trim();
    if motivo.is_empty() || motivo.chars().count() > 200 || contem_controle(motivo) {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Motivo do bloqueio deve ter entre 1 e 200 caracteres sem controle.",
        )
        .com_regra("C11-21.1"));
    }

    let cidr = CidrCanonico::parse(&entrada.cidr)?;
    let prefixo_geral_ok = match cidr.familia() {
        FamiliaIp::Ipv4 => (8..=32).contains(&cidr.prefixo()),
        FamiliaIp::Ipv6 => (16..=128).contains(&cidr.prefixo()),
    };
    if !prefixo_geral_ok {
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_INVALIDA,
            "Prefixo de bloqueio fora do intervalo permitido (/8..=/32 IPv4, /16..=/128 IPv6).",
        )
        .com_regra("C11-21.2"));
    }

    // Consistência origem × camada (`C11-40`).
    match entrada.origem {
        OrigemBloqueio::AutoL4 if entrada.camada != CamadaBloqueio::L4 => {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Bloqueio auto_l4 só pode usar camada l4.",
            )
            .com_regra("C11-40"));
        }
        OrigemBloqueio::AutoL7 if entrada.camada != CamadaBloqueio::L7 => {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Bloqueio auto_l7 só pode usar camada l7.",
            )
            .com_regra("C11-40"));
        }
        _ => {}
    }

    let amplo = eh_bloqueio_amplo(&cidr);

    // Regras específicas de bloqueio automático vs manual (`C11-21.2`).
    match entrada.origem {
        OrigemBloqueio::AutoL4 | OrigemBloqueio::AutoL7 => {
            let prefixo_auto_ok = match cidr.familia() {
                FamiliaIp::Ipv4 => cidr.prefixo() == 32,
                FamiliaIp::Ipv6 => cidr.prefixo() >= 64,
            };
            if !prefixo_auto_ok {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ORIGEM_INVALIDA,
                    "Bloqueio automático aceita apenas /32 em IPv4 ou /64..=/128 em IPv6.",
                )
                .com_regra("C11-21.2"));
            }
            let Some(exp) = entrada.expira_em else {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Bloqueio automático não pode ser permanente.",
                )
                .com_regra("C11-21.2"));
            };
            if exp <= agora_s || exp.saturating_sub(agora_s) > BLOQUEIO_AUTO_MAX_S {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Bloqueio automático exige prazo futuro de no máximo 24 horas.",
                )
                .com_regra("C11-21.2"));
            }
        }
        OrigemBloqueio::Manual => {
            match entrada.expira_em {
                None => {
                    if !ctx.tem_nivel3 {
                        return Err(ErroC11::proibido(
                            ERRO_REQUER_NIVEL3,
                            "Bloqueio permanente exige confirmação de Nível 3.",
                        )
                        .com_regra("C11-21.2"));
                    }
                }
                Some(exp) => {
                    if exp <= agora_s {
                        return Err(ErroC11::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "expira_em deve ser estritamente posterior ao instante atual.",
                        )
                        .com_regra("C11-21.2"));
                    }
                    let duracao = exp.saturating_sub(agora_s);
                    if duracao > BLOQUEIO_MANUAL_MAX_S {
                        return Err(ErroC11::entrada_invalida(
                            ERRO_ENTRADA_INVALIDA,
                            "Bloqueio manual tem duração máxima de 365 dias.",
                        )
                        .com_regra("C11-21.2"));
                    }
                    if duracao > BLOQUEIO_MANUAL_SEM_N3_MAX_S && !ctx.tem_nivel3 {
                        return Err(ErroC11::proibido(
                            ERRO_REQUER_NIVEL3,
                            "Bloqueio manual acima de 7 dias exige confirmação de Nível 3.",
                        )
                        .com_regra("C11-21.2"));
                    }
                }
            }

            if amplo && !ctx.tem_nivel3 {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_NIVEL3,
                    "Bloqueio amplo (< /24 IPv4 ou < /48 IPv6) exige Nível 3 e duas fases.",
                )
                .com_regra("C11-21.2"));
            }
        }
    }

    // Faixas reservadas (`C11-21.4`) e endereços da própria máquina (`C11-37.2`).
    if let Some(reservada) = classificar_faixa_reservada(&cidr) {
        let recusar = match reservada.escopo {
            EscopoFaixaReservada::Sempre => true,
            EscopoFaixaReservada::Privada => {
                entrada.origem != OrigemBloqueio::Manual || !ctx.tem_nivel3
            }
        };
        if recusar {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_FAIXA_RESERVADA,
                format!(
                    "Bloqueio incide sobre faixa reservada ({}).",
                    reservada.rotulo
                ),
            )
            .com_regra("C11-21.4"));
        }
    }
    if ctx.ips_locais_maquina.iter().any(|&ip| cidr.contem_ip(ip)) {
        return Err(ErroC11::conflito(
            ERRO_BLOQUEIO_FAIXA_RESERVADA,
            "Não é permitido bloquear endereço pertencente à própria máquina.",
        )
        .com_regra("C11-37.2"));
    }

    // Proteções fixas (`rede_protegidos` + cópia do `ajudante`, `C11-21.3`, `C11-37.4`).
    if ctx
        .protegidos_fixos
        .iter()
        .chain(ctx.protegidos_ajudante.iter())
        .any(|p| cidr.intercepta(p))
    {
        return Err(ErroC11::conflito(
            ERRO_BLOQUEIO_COBRE_PROTEGIDO,
            "Bloqueio intercepta faixa protegida.",
        )
        .com_regra("C11-21.3"));
    }

    // Proteções dinâmicas (`C11-21.5`): admins das últimas 24h + nós pareados conectados.
    let sessoes_afetadas: Vec<String> = ctx
        .protecoes_dinamicas
        .iter()
        .filter(|d| d.ativa_em(agora_s) && cidr.contem_ip(d.ip))
        .map(|d| d.rotulo.clone())
        .collect();
    if !sessoes_afetadas.is_empty() {
        if entrada.origem != OrigemBloqueio::Manual {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_COBRE_PROTEGIDO,
                "Escudo automático não bloqueia origem de administrador recente ou nó conectado.",
            )
            .com_regra("C11-21.5"));
        }
        if !entrada.confirmar_derrubar {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_DERRUBA_SESSAO,
                "Este bloqueio derruba sessão ativa de administrador ou nó conectado; envie confirmar_derrubar: true.",
            )
            .com_regra("C11-21.5")
            .com_detalhes(json!({ "sessoes_afetadas": sessoes_afetadas })));
        }
    }

    // Bloqueio amplo exige alteração `bloqueio_amplo` aberta ao persistir (`C11-21.2`, `C11-40`).
    if amplo
        && (ctx.exigir_alteracao_amplo_aberta
            || ctx.alteracao_bloqueio_amplo_aberta_id.is_some()
            || entrada.alteracao_id.is_some())
    {
        let valido = match (
            &ctx.alteracao_bloqueio_amplo_aberta_id,
            &entrada.alteracao_id,
        ) {
            (Some(aberta), Some(informada)) => aberta == informada,
            _ => false,
        };
        if !valido {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_AMPLO_SEM_ALTERACAO,
                "Bloqueio amplo exige vínculo com a alteração bloqueio_amplo aberta.",
            )
            .com_regra("C11-21.2"));
        }
    }

    if ctx.duplicado_ativo {
        return Err(ErroC11::conflito(
            ERRO_CONFLITO,
            "Já existe um bloqueio ativo idêntico para esta faixa e camada.",
        )
        .com_regra("C11-40"));
    }

    if ctx.total_ativos_atual >= BLOQUEIOS_MAXIMO_ATIVOS {
        return Err(ErroC11::conflito(
            ERRO_BLOQUEIOS_MAXIMO,
            "Teto global de 65.536 bloqueios ativos atingido.",
        )
        .com_regra("C11-21.2"));
    }

    Ok(BloqueioValidado {
        cidr,
        camada: entrada.camada,
        origem: entrada.origem,
        motivo: motivo.to_owned(),
        expira_em: entrada.expira_em,
        eh_amplo: amplo,
        exige_duas_fases: amplo,
        exige_prova_ssh: amplo && entrada.camada.inclui_l4(),
        sessoes_derrubadas: sessoes_afetadas,
    })
}

/// Bloqueio ativo resumido usado na inserção de nova proteção (`C11-21.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloqueioAtivoRef {
    pub id: String,
    pub cidr: CidrCanonico,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoNovaProtecao {
    pub cidr: CidrCanonico,
    pub motivo: String,
    /// IDs de bloqueios ativos que encostam na nova proteção e DEVEM ser encerrados na mesma transação.
    pub bloqueios_a_encerrar: Vec<String>,
}

/// Valida nova proteção em `rede_protegidos` e devolve bloqueios ativos cobertos a encerrar (`C11-21.3`, `TC11-10`).
pub fn validar_nova_protecao(
    cidr_str: &str,
    motivo: &str,
    total_protegidos_atual: usize,
    bloqueios_ativos: &[BloqueioAtivoRef],
) -> Result<ResultadoNovaProtecao, ErroC11> {
    if total_protegidos_atual >= PROTEGIDOS_MAXIMO_BANCO {
        return Err(ErroC11::conflito(
            ERRO_PROTEGIDOS_MAXIMO,
            "Teto de 1.024 proteções fixas atingido.",
        )
        .com_regra("C11-40"));
    }
    let motivo_limpo = motivo.trim();
    if motivo_limpo.is_empty()
        || motivo_limpo.chars().count() > 120
        || contem_controle(motivo_limpo)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Motivo da proteção deve ter entre 1 e 120 caracteres sem controle.",
        )
        .com_regra("C11-21.3"));
    }
    let cidr = CidrCanonico::parse(cidr_str)?;
    let pref_ok = match cidr.familia() {
        FamiliaIp::Ipv4 => (8..=32).contains(&cidr.prefixo()),
        FamiliaIp::Ipv6 => (16..=128).contains(&cidr.prefixo()),
    };
    if !pref_ok {
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_INVALIDA,
            "Prefixo de proteção fora de /8..=/32 (IPv4) ou /16..=/128 (IPv6).",
        )
        .com_regra("C11-21.3"));
    }

    let bloqueios_a_encerrar = bloqueios_ativos
        .iter()
        .filter(|b| cidr.intercepta(&b.cidr))
        .map(|b| b.id.clone())
        .collect();

    Ok(ResultadoNovaProtecao {
        cidr,
        motivo: motivo_limpo.to_owned(),
        bloqueios_a_encerrar,
    })
}

/// Valida a cópia própria de proteções mantida em `ajudante.toml` (`<= 64` faixas, `C11-37.4`).
pub fn validar_copia_protegidos_ajudante(cidrs: &[String]) -> Result<Vec<CidrCanonico>, ErroC11> {
    if cidrs.len() > PROTEGIDOS_MAXIMO_AJUDANTE {
        return Err(ErroC11::conflito(
            ERRO_PROTEGIDOS_MAXIMO,
            "Cópia própria de proteções do ajudante aceita no máximo 64 faixas.",
        )
        .com_regra("C11-37.4"));
    }
    let mut out = Vec::with_capacity(cidrs.len());
    let mut vistas = BTreeSet::new();
    for s in cidrs {
        let cidr = CidrCanonico::parse(s)?;
        let pref_ok = match cidr.familia() {
            FamiliaIp::Ipv4 => (8..=32).contains(&cidr.prefixo()),
            FamiliaIp::Ipv6 => (16..=128).contains(&cidr.prefixo()),
        };
        if !pref_ok {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Prefixo inválido na lista protegidos do ajudante.",
            )
            .com_regra("C11-37.4"));
        }
        if vistas.insert(cidr.clone()) {
            out.push(cidr);
        }
    }
    Ok(out)
}

// ── Lotes `bloqueio_delta` e `bloqueio_auto` no `ajudante` (`C11-36.1`, `C11-37.8`) ─────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ItemAdicionarBloqueioDelta {
    pub cidr: String,
    #[serde(default)]
    pub prazo_s: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct CorpoBloqueioDelta {
    #[serde(default)]
    pub adicionar: Vec<ItemAdicionarBloqueioDelta>,
    #[serde(default)]
    pub remover: Vec<String>,
}

/// Quadro `rede_aplicar { modo: "bloqueio_delta" }` (`C11-36.1`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PedidoBloqueioDelta {
    #[serde(default)]
    pub itens: Option<CorpoBloqueioDelta>,
    #[serde(default)]
    pub lote_rel: Option<String>,
    #[serde(default)]
    pub hash_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloqueioDeltaValidado {
    pub adicionar: Vec<(CidrCanonico, Option<u64>)>,
    pub remover: Vec<CidrCanonico>,
    pub total_ativos_resultante: usize,
}

/// Valida o formato estrito de `lote_rel`: `rede/bloqueios-[a-zA-Z0-9._-]+.json` (`C11-36.1`).
fn validar_lote_rel_bloqueio_delta(rel: &str) -> Result<(), ErroC11> {
    let Some(resto) = rel.strip_prefix("rede/bloqueios-") else {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "lote_rel deve seguir o padrão rede/bloqueios-<nome>.json.",
        )
        .com_regra("C11-36.1"));
    };
    let Some(miolo) = resto.strip_suffix(".json") else {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "lote_rel deve seguir o padrão rede/bloqueios-<nome>.json.",
        )
        .com_regra("C11-36.1"));
    };
    if miolo.is_empty()
        || miolo.len() > 128
        || miolo.contains("..")
        || !miolo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "lote_rel contém caracteres inválidos ou travessia de caminho.",
        )
        .com_regra("C11-36.1"));
    }
    Ok(())
}

/// Impõe que um CIDR de `bloqueio_delta` (em `adicionar` ou `remover`) seja específico
/// (`/24..=/32` IPv4 ou `/48..=/128` IPv6) e respeite faixas reservadas/privadas conforme `origem`
/// (`C11-36.1`, `C11-36.4`, `C11-37.2`).
fn validar_cidr_e_escopo_bloqueio_delta(
    cidr: &CidrCanonico,
    origem: OrigemAutorizacaoAjudante,
) -> Result<(), ErroC11> {
    let especifico_ok = match cidr.familia() {
        FamiliaIp::Ipv4 => (24..=32).contains(&cidr.prefixo()),
        FamiliaIp::Ipv6 => (48..=128).contains(&cidr.prefixo()),
    };
    if !especifico_ok {
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_INVALIDA,
            "bloqueio_delta aceita apenas bloqueios específicos (/24..=/32 IPv4 ou /48..=/128 IPv6).",
        )
        .com_regra("C11-36.1"));
    }
    if let Some(def) = classificar_faixa_reservada(cidr) {
        let recusar = match def.escopo {
            EscopoFaixaReservada::Sempre => true,
            EscopoFaixaReservada::Privada => origem != OrigemAutorizacaoAjudante::Nivel3Direto,
        };
        if recusar {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_FAIXA_RESERVADA,
                "bloqueio_delta incide sobre faixa reservada.",
            )
            .com_regra("C11-37.2"));
        }
    }
    Ok(())
}

/// Valida `bloqueio_delta` (inline `<= 256` ou arquivo `<= 8.192` e `<= 1 MiB` com hash,
/// somente específicos, respeitando protegidos do ajudante e teto global `65.536`, `TC11-11`).
#[allow(clippy::too_many_arguments)]
pub fn validar_pedido_bloqueio_delta(
    pedido: &PedidoBloqueioDelta,
    bytes_arquivo_lote: Option<&[u8]>,
    origem: OrigemAutorizacaoAjudante,
    total_ativos_kernel: usize,
    removidos_ja_ativos: usize,
    protegidos_ajudante: &[CidrCanonico],
    ips_locais_maquina: &[IpAddr],
) -> Result<BloqueioDeltaValidado, ErroC11> {
    if !matches!(
        origem,
        OrigemAutorizacaoAjudante::Nivel3Direto | OrigemAutorizacaoAjudante::AdminSessao
    ) {
        return Err(ErroC11::proibido(
            ERRO_REQUER_NIVEL3,
            "bloqueio_delta só aceita origem nivel3_direto ou admin_sessao.",
        )
        .com_regra("C11-36.4"));
    }

    let (corpo, limite_itens) = match (&pedido.itens, &pedido.lote_rel, &pedido.hash_sha256) {
        (Some(itens), None, None) => (itens.clone(), BLOQUEIO_DELTA_INLINE_MAX),
        (None, Some(rel), Some(hash_esp)) => {
            validar_lote_rel_bloqueio_delta(rel)?;
            let Some(bytes) = bytes_arquivo_lote else {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Conteúdo do arquivo de lote obrigatório quando lote_rel é informado.",
                )
                .com_regra("C11-36.1"));
            };
            if bytes.len() > BLOQUEIO_DELTA_ARQUIVO_MAX_BYTES {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Arquivo de lote bloqueio_delta excede 1 MiB.",
                )
                .com_regra("C11-36.1"));
            }
            validar_hash_sha256_hex(hash_esp)?;
            let hash_real = sha256_hex(bytes);
            if !igual_tempo_constante(hash_real.as_bytes(), hash_esp.as_bytes()) {
                return Err(ErroC11::entrada_invalida(
                    ERRO_HASH_DIVERGENTE,
                    "Hash SHA-256 do arquivo de lote diverge do declarado.",
                )
                .com_regra("C11-36.1"));
            }
            let decodificado: CorpoBloqueioDelta = serde_json::from_slice(bytes).map_err(|e| {
                ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    format!("Arquivo de lote bloqueio_delta inválido: {e}"),
                )
                .com_regra("C11-36.1")
            })?;
            (decodificado, BLOQUEIO_DELTA_ARQUIVO_MAX)
        }
        _ => {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Informe exclusivamente itens inline ou (lote_rel + hash_sha256).",
            )
            .com_regra("C11-36.1"));
        }
    };

    let total_itens = corpo.adicionar.len().saturating_add(corpo.remover.len());
    if total_itens == 0 || total_itens > limite_itens {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Quantidade de itens fora do limite permitido (1..={limite_itens})."),
        )
        .com_regra("C11-36.1"));
    }

    let mut adicionar = Vec::with_capacity(corpo.adicionar.len());
    for item in &corpo.adicionar {
        let cidr = CidrCanonico::parse(&item.cidr)?;
        validar_cidr_e_escopo_bloqueio_delta(&cidr, origem)?;
        if let Some(p) = item.prazo_s {
            if p == 0 || p > BLOQUEIO_MANUAL_MAX_S as u64 {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "prazo_s de bloqueio fora de 1..=31536000 s.",
                )
                .com_regra("C11-21.2"));
            }
            if origem == OrigemAutorizacaoAjudante::AdminSessao
                && p > BLOQUEIO_MANUAL_SEM_N3_MAX_S as u64
            {
                return Err(ErroC11::proibido(
                    ERRO_REQUER_NIVEL3,
                    "admin_sessao só pode adicionar bloqueios com prazo <= 7 dias.",
                )
                .com_regra("C11-36.4"));
            }
        } else if origem == OrigemAutorizacaoAjudante::AdminSessao {
            return Err(ErroC11::proibido(
                ERRO_REQUER_NIVEL3,
                "admin_sessao não pode adicionar bloqueio permanente.",
            )
            .com_regra("C11-36.4"));
        }

        if ips_locais_maquina.iter().any(|&ip| cidr.contem_ip(ip)) {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_FAIXA_RESERVADA,
                "bloqueio_delta cobre endereço da própria máquina.",
            )
            .com_regra("C11-37.2"));
        }
        if protegidos_ajudante.iter().any(|p| cidr.intercepta(p)) {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_COBRE_PROTEGIDO,
                "bloqueio_delta intercepta faixa protegida do ajudante.",
            )
            .com_regra("C11-37.4"));
        }
        adicionar.push((cidr, item.prazo_s));
    }

    let mut remover = Vec::with_capacity(corpo.remover.len());
    for s in &corpo.remover {
        let cidr = CidrCanonico::parse(s)?;
        validar_cidr_e_escopo_bloqueio_delta(&cidr, origem)?;
        remover.push(cidr);
    }

    // `C11-37.8`: teto global de `65.536` elementos somados nos 4 conjuntos no kernel.
    let base_apos_remocao =
        total_ativos_kernel.saturating_sub(removidos_ja_ativos.min(remover.len()));
    let total_resultante = base_apos_remocao.saturating_add(adicionar.len());
    if total_resultante > BLOQUEIOS_MAXIMO_ATIVOS {
        return Err(ErroC11::conflito(
            ERRO_BLOQUEIOS_MAXIMO,
            "Aplicação excederia o teto global de 65.536 elementos ativos nos conjuntos de bloqueio.",
        )
        .com_regra("C11-37.8"));
    }

    Ok(BloqueioDeltaValidado {
        adicionar,
        remover,
        total_ativos_resultante: total_resultante,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ItemBloqueioAuto {
    pub cidr: String,
    pub prazo_s: u64,
}

/// Quadro `rede_aplicar { modo: "bloqueio_auto" }` (`C11-36.1`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PedidoBloqueioAuto {
    pub adicionar: Vec<ItemBloqueioAuto>,
}

/// Estado persistível do teto horário `600/h` de `bloqueio_auto` (`root:root 0600`, sobrevive à
/// religada do `ajudante`, `C11-36.1`, `TC11-32`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EstadoTaxaBloqueioAuto {
    /// Lista de pares `(timestamp_s, quantidade)` dentro da janela móvel de 1 hora.
    pub registros: Vec<(i64, u32)>,
}

impl EstadoTaxaBloqueioAuto {
    /// Remove apenas entradas comprovadamente vencidas (`agora_s >= ts + 3600`).
    /// Fail-closed sob recuo de relógio: entradas com `ts > agora_s` NUNCA são descartadas.
    pub fn podar_vencidas(&mut self, agora_s: i64) {
        self.registros
            .retain(|&(ts, _)| agora_s < ts || agora_s.saturating_sub(ts) < BLOQUEIO_AUTO_JANELA_S);
    }

    /// Total de itens consumidos na janela ativa (incluindo entradas futuras sob recuo de relógio).
    pub fn usados_na_janela(&self, agora_s: i64) -> usize {
        self.registros
            .iter()
            .filter(|&&(ts, _)| agora_s < ts || agora_s.saturating_sub(ts) < BLOQUEIO_AUTO_JANELA_S)
            .fold(0usize, |acc, &(_, qtd)| acc.saturating_add(qtd as usize))
    }

    /// Valida e consome um lote `bloqueio_auto` (`<= 64`/chamada, `<= 600/h`, teto global `65.536`).
    pub fn validar_e_consumir(
        &mut self,
        pedido: &PedidoBloqueioAuto,
        total_ativos_kernel: usize,
        protegidos_ajudante: &[CidrCanonico],
        ips_locais_maquina: &[IpAddr],
        agora_s: i64,
    ) -> Result<Vec<(CidrCanonico, u64)>, ErroC11> {
        if pedido.adicionar.is_empty() || pedido.adicionar.len() > BLOQUEIO_AUTO_POR_CHAMADA_MAX {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "bloqueio_auto aceita entre 1 e 64 itens por chamada.",
            )
            .com_regra("C11-36.1"));
        }

        self.podar_vencidas(agora_s);
        let usados = self.usados_na_janela(agora_s);
        if usados.saturating_add(pedido.adicionar.len()) > BLOQUEIO_AUTO_POR_HORA_MAX {
            return Err(ErroC11::muitas_requisicoes(
                ERRO_RATE_LIMIT,
                "Teto de 600 itens por hora de bloqueio_auto excedido.",
            )
            .com_regra("C11-36.1"));
        }

        if total_ativos_kernel.saturating_add(pedido.adicionar.len()) > BLOQUEIOS_MAXIMO_ATIVOS {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIOS_MAXIMO,
                "Teto global de 65.536 bloqueios ativos no kernel excedido.",
            )
            .com_regra("C11-37.8"));
        }

        let mut validados = Vec::with_capacity(pedido.adicionar.len());
        for item in &pedido.adicionar {
            let cidr = CidrCanonico::parse(&item.cidr)?;
            let pref_ok = match cidr.familia() {
                FamiliaIp::Ipv4 => cidr.prefixo() == 32,
                FamiliaIp::Ipv6 => cidr.prefixo() >= 64,
            };
            if !pref_ok {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ORIGEM_INVALIDA,
                    "bloqueio_auto aceita somente /32 IPv4 ou /64..=/128 IPv6.",
                )
                .com_regra("C11-36.1"));
            }
            if item.prazo_s == 0 || item.prazo_s > BLOQUEIO_AUTO_MAX_S as u64 {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "prazo_s de bloqueio_auto deve estar entre 1 e 86.400 segundos.",
                )
                .com_regra("C11-36.1"));
            }
            // Só faixa pública (rejeita `Sempre` e `Privada`).
            if classificar_faixa_reservada(&cidr).is_some() {
                return Err(ErroC11::conflito(
                    ERRO_BLOQUEIO_FAIXA_RESERVADA,
                    "bloqueio_auto só aceita endereços públicos.",
                )
                .com_regra("C11-36.1"));
            }
            if ips_locais_maquina.iter().any(|&ip| cidr.contem_ip(ip)) {
                return Err(ErroC11::conflito(
                    ERRO_BLOQUEIO_FAIXA_RESERVADA,
                    "bloqueio_auto não pode bloquear endereço da própria máquina.",
                )
                .com_regra("C11-37.2"));
            }
            if protegidos_ajudante.iter().any(|p| cidr.intercepta(p)) {
                return Err(ErroC11::conflito(
                    ERRO_BLOQUEIO_COBRE_PROTEGIDO,
                    "bloqueio_auto intercepta faixa protegida do ajudante.",
                )
                .com_regra("C11-37.4"));
            }
            validados.push((cidr, item.prazo_s));
        }

        let ts_efetivo = self
            .registros
            .iter()
            .map(|&(t, _)| t)
            .max()
            .map_or(agora_s, |ultimo| ultimo.max(agora_s));
        self.registros.push((ts_efetivo, validados.len() as u32));
        Ok(validados)
    }
}

// ── Índice L7 em memória — Trie binária comprimida `O(32)`/`O(128)` (`C11-23`, `C11-42`) ───

const NENHUM_NO: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
struct NoTrieV4 {
    prefixo: u32,
    len: u8,
    bloqueado: bool,
    filhos: [u32; 2],
}

#[derive(Debug, Clone)]
struct TrieV4 {
    nos: Vec<NoTrieV4>,
    livres: Vec<u32>,
}

impl Default for TrieV4 {
    fn default() -> Self {
        Self::nova()
    }
}

impl TrieV4 {
    fn nova() -> Self {
        Self {
            nos: vec![NoTrieV4 {
                prefixo: 0,
                len: 0,
                bloqueado: false,
                filhos: [NENHUM_NO, NENHUM_NO],
            }],
            livres: Vec::new(),
        }
    }

    fn alocar(&mut self, no: NoTrieV4) -> u32 {
        if let Some(livre) = self.livres.pop()
            && let Some(slot) = self.nos.get_mut(livre as usize)
        {
            *slot = no;
            return livre;
        }
        let idx = self.nos.len() as u32;
        self.nos.push(no);
        idx
    }

    fn nos_ativos(&self) -> usize {
        self.nos.len().saturating_sub(self.livres.len())
    }

    #[inline]
    fn bit_em(val: u32, pos: u8) -> usize {
        ((val >> (31 - pos)) & 1) as usize
    }

    #[inline]
    fn mascara_topo(val: u32, len: u8) -> u32 {
        if len == 0 {
            0
        } else {
            val & (u32::MAX << (32 - len))
        }
    }

    #[inline]
    fn lcp(a: u32, len_a: u8, b: u32, len_b: u8) -> u8 {
        let lim = len_a.min(len_b);
        ((a ^ b).leading_zeros() as u8).min(lim)
    }

    fn inserir(&mut self, net: u32, plen: u8) -> bool {
        let net = Self::mascara_topo(net, plen);
        let mut idx: usize = 0;
        loop {
            let Some(atual) = self.nos.get(idx).copied() else {
                return false;
            };
            if atual.len == plen {
                let novo = !atual.bloqueado;
                if let Some(n) = self.nos.get_mut(idx) {
                    n.bloqueado = true;
                }
                return novo;
            }
            let b = Self::bit_em(net, atual.len);
            let filho_idx = atual.filhos[b];
            if filho_idx == NENHUM_NO {
                let novo_idx = self.alocar(NoTrieV4 {
                    prefixo: net,
                    len: plen,
                    bloqueado: true,
                    filhos: [NENHUM_NO, NENHUM_NO],
                });
                if let Some(n) = self.nos.get_mut(idx) {
                    n.filhos[b] = novo_idx;
                }
                return true;
            }
            let Some(filho) = self.nos.get(filho_idx as usize).copied() else {
                return false;
            };
            let comum = Self::lcp(net, plen, filho.prefixo, filho.len);
            if comum == filho.len {
                idx = filho_idx as usize;
                continue;
            }
            let prefixo_split = Self::mascara_topo(net, comum);
            if comum == plen {
                let b_filho = Self::bit_em(filho.prefixo, comum);
                let mut filhos_split = [NENHUM_NO, NENHUM_NO];
                filhos_split[b_filho] = filho_idx;
                let split_idx = self.alocar(NoTrieV4 {
                    prefixo: prefixo_split,
                    len: comum,
                    bloqueado: true,
                    filhos: filhos_split,
                });
                if let Some(n) = self.nos.get_mut(idx) {
                    n.filhos[b] = split_idx;
                }
                return true;
            }
            let leaf_idx = self.alocar(NoTrieV4 {
                prefixo: net,
                len: plen,
                bloqueado: true,
                filhos: [NENHUM_NO, NENHUM_NO],
            });
            let b_filho = Self::bit_em(filho.prefixo, comum);
            let b_leaf = Self::bit_em(net, comum);
            let mut filhos_split = [NENHUM_NO, NENHUM_NO];
            filhos_split[b_filho] = filho_idx;
            filhos_split[b_leaf] = leaf_idx;
            let split_idx = self.alocar(NoTrieV4 {
                prefixo: prefixo_split,
                len: comum,
                bloqueado: false,
                filhos: filhos_split,
            });
            if let Some(n) = self.nos.get_mut(idx) {
                n.filhos[b] = split_idx;
            }
            return true;
        }
    }

    fn remover(&mut self, net: u32, plen: u8) -> bool {
        let net = Self::mascara_topo(net, plen);
        let mut idx: usize = 0;
        let mut caminho: Vec<(usize, usize, usize)> = Vec::new();
        loop {
            let Some(atual) = self.nos.get(idx).copied() else {
                return false;
            };
            if atual.len == plen {
                if atual.prefixo == net && atual.bloqueado {
                    if let Some(n) = self.nos.get_mut(idx) {
                        n.bloqueado = false;
                    }
                    for &(pai_idx, ramo, no_idx) in caminho.iter().rev() {
                        let Some(no) = self.nos.get(no_idx).copied() else {
                            break;
                        };
                        if no.bloqueado {
                            break;
                        }
                        match (no.filhos[0], no.filhos[1]) {
                            (NENHUM_NO, NENHUM_NO) => {
                                if let Some(pai) = self.nos.get_mut(pai_idx) {
                                    pai.filhos[ramo] = NENHUM_NO;
                                }
                                self.livres.push(no_idx as u32);
                            }
                            (unico, NENHUM_NO) | (NENHUM_NO, unico) => {
                                if let Some(pai) = self.nos.get_mut(pai_idx) {
                                    pai.filhos[ramo] = unico;
                                }
                                self.livres.push(no_idx as u32);
                                break;
                            }
                            _ => break,
                        }
                    }
                    return true;
                }
                return false;
            }
            if atual.len > plen {
                return false;
            }
            let b = Self::bit_em(net, atual.len);
            let filho_idx = atual.filhos[b];
            if filho_idx == NENHUM_NO {
                return false;
            }
            let Some(filho) = self.nos.get(filho_idx as usize).copied() else {
                return false;
            };
            if Self::lcp(net, plen, filho.prefixo, filho.len) < filho.len {
                return false;
            }
            caminho.push((idx, b, filho_idx as usize));
            idx = filho_idx as usize;
        }
    }

    #[inline]
    fn contem(&self, ip: u32) -> bool {
        let mut idx: usize = 0;
        loop {
            let Some(atual) = self.nos.get(idx) else {
                return false;
            };
            if atual.bloqueado {
                return true;
            }
            if atual.len == 32 {
                return false;
            }
            let b = Self::bit_em(ip, atual.len);
            let filho_idx = atual.filhos[b];
            if filho_idx == NENHUM_NO {
                return false;
            }
            let Some(filho) = self.nos.get(filho_idx as usize) else {
                return false;
            };
            if Self::lcp(ip, 32, filho.prefixo, filho.len) < filho.len {
                return false;
            }
            idx = filho_idx as usize;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct NoTrieV6 {
    prefixo: u128,
    len: u8,
    bloqueado: bool,
    filhos: [u32; 2],
}

#[derive(Debug, Clone)]
struct TrieV6 {
    nos: Vec<NoTrieV6>,
    livres: Vec<u32>,
}

impl Default for TrieV6 {
    fn default() -> Self {
        Self::nova()
    }
}

impl TrieV6 {
    fn nova() -> Self {
        Self {
            nos: vec![NoTrieV6 {
                prefixo: 0,
                len: 0,
                bloqueado: false,
                filhos: [NENHUM_NO, NENHUM_NO],
            }],
            livres: Vec::new(),
        }
    }

    fn alocar(&mut self, no: NoTrieV6) -> u32 {
        if let Some(livre) = self.livres.pop()
            && let Some(slot) = self.nos.get_mut(livre as usize)
        {
            *slot = no;
            return livre;
        }
        let idx = self.nos.len() as u32;
        self.nos.push(no);
        idx
    }

    fn nos_ativos(&self) -> usize {
        self.nos.len().saturating_sub(self.livres.len())
    }

    #[inline]
    fn bit_em(val: u128, pos: u8) -> usize {
        ((val >> (127 - pos)) & 1) as usize
    }

    #[inline]
    fn mascara_topo(val: u128, len: u8) -> u128 {
        if len == 0 {
            0
        } else {
            val & (u128::MAX << (128 - len))
        }
    }

    #[inline]
    fn lcp(a: u128, len_a: u8, b: u128, len_b: u8) -> u8 {
        let lim = len_a.min(len_b);
        ((a ^ b).leading_zeros() as u8).min(lim)
    }

    fn inserir(&mut self, net: u128, plen: u8) -> bool {
        let net = Self::mascara_topo(net, plen);
        let mut idx: usize = 0;
        loop {
            let Some(atual) = self.nos.get(idx).copied() else {
                return false;
            };
            if atual.len == plen {
                let novo = !atual.bloqueado;
                if let Some(n) = self.nos.get_mut(idx) {
                    n.bloqueado = true;
                }
                return novo;
            }
            let b = Self::bit_em(net, atual.len);
            let filho_idx = atual.filhos[b];
            if filho_idx == NENHUM_NO {
                let novo_idx = self.alocar(NoTrieV6 {
                    prefixo: net,
                    len: plen,
                    bloqueado: true,
                    filhos: [NENHUM_NO, NENHUM_NO],
                });
                if let Some(n) = self.nos.get_mut(idx) {
                    n.filhos[b] = novo_idx;
                }
                return true;
            }
            let Some(filho) = self.nos.get(filho_idx as usize).copied() else {
                return false;
            };
            let comum = Self::lcp(net, plen, filho.prefixo, filho.len);
            if comum == filho.len {
                idx = filho_idx as usize;
                continue;
            }
            let prefixo_split = Self::mascara_topo(net, comum);
            if comum == plen {
                let b_filho = Self::bit_em(filho.prefixo, comum);
                let mut filhos_split = [NENHUM_NO, NENHUM_NO];
                filhos_split[b_filho] = filho_idx;
                let split_idx = self.alocar(NoTrieV6 {
                    prefixo: prefixo_split,
                    len: comum,
                    bloqueado: true,
                    filhos: filhos_split,
                });
                if let Some(n) = self.nos.get_mut(idx) {
                    n.filhos[b] = split_idx;
                }
                return true;
            }
            let leaf_idx = self.alocar(NoTrieV6 {
                prefixo: net,
                len: plen,
                bloqueado: true,
                filhos: [NENHUM_NO, NENHUM_NO],
            });
            let b_filho = Self::bit_em(filho.prefixo, comum);
            let b_leaf = Self::bit_em(net, comum);
            let mut filhos_split = [NENHUM_NO, NENHUM_NO];
            filhos_split[b_filho] = filho_idx;
            filhos_split[b_leaf] = leaf_idx;
            let split_idx = self.alocar(NoTrieV6 {
                prefixo: prefixo_split,
                len: comum,
                bloqueado: false,
                filhos: filhos_split,
            });
            if let Some(n) = self.nos.get_mut(idx) {
                n.filhos[b] = split_idx;
            }
            return true;
        }
    }

    fn remover(&mut self, net: u128, plen: u8) -> bool {
        let net = Self::mascara_topo(net, plen);
        let mut idx: usize = 0;
        let mut caminho: Vec<(usize, usize, usize)> = Vec::new();
        loop {
            let Some(atual) = self.nos.get(idx).copied() else {
                return false;
            };
            if atual.len == plen {
                if atual.prefixo == net && atual.bloqueado {
                    if let Some(n) = self.nos.get_mut(idx) {
                        n.bloqueado = false;
                    }
                    for &(pai_idx, ramo, no_idx) in caminho.iter().rev() {
                        let Some(no) = self.nos.get(no_idx).copied() else {
                            break;
                        };
                        if no.bloqueado {
                            break;
                        }
                        match (no.filhos[0], no.filhos[1]) {
                            (NENHUM_NO, NENHUM_NO) => {
                                if let Some(pai) = self.nos.get_mut(pai_idx) {
                                    pai.filhos[ramo] = NENHUM_NO;
                                }
                                self.livres.push(no_idx as u32);
                            }
                            (unico, NENHUM_NO) | (NENHUM_NO, unico) => {
                                if let Some(pai) = self.nos.get_mut(pai_idx) {
                                    pai.filhos[ramo] = unico;
                                }
                                self.livres.push(no_idx as u32);
                                break;
                            }
                            _ => break,
                        }
                    }
                    return true;
                }
                return false;
            }
            if atual.len > plen {
                return false;
            }
            let b = Self::bit_em(net, atual.len);
            let filho_idx = atual.filhos[b];
            if filho_idx == NENHUM_NO {
                return false;
            }
            let Some(filho) = self.nos.get(filho_idx as usize).copied() else {
                return false;
            };
            if Self::lcp(net, plen, filho.prefixo, filho.len) < filho.len {
                return false;
            }
            caminho.push((idx, b, filho_idx as usize));
            idx = filho_idx as usize;
        }
    }

    #[inline]
    fn contem(&self, ip: u128) -> bool {
        let mut idx: usize = 0;
        loop {
            let Some(atual) = self.nos.get(idx) else {
                return false;
            };
            if atual.bloqueado {
                return true;
            }
            if atual.len == 128 {
                return false;
            }
            let b = Self::bit_em(ip, atual.len);
            let filho_idx = atual.filhos[b];
            if filho_idx == NENHUM_NO {
                return false;
            }
            let Some(filho) = self.nos.get(filho_idx as usize) else {
                return false;
            };
            if Self::lcp(ip, 128, filho.prefixo, filho.len) < filho.len {
                return false;
            }
            idx = filho_idx as usize;
        }
    }
}

/// Índice de bloqueios L7 em memória baseado em trie binária comprimida (`O(32)`/`O(128)`,
/// sem varredura linear `O(N)`, `C11-23`, `C11-42`).
#[derive(Debug, Clone, Default)]
pub struct IndiceBloqueiosL7 {
    v4: TrieV4,
    v6: TrieV6,
    total_inseridos: usize,
}

impl IndiceBloqueiosL7 {
    pub fn novo() -> Self {
        Self::default()
    }

    /// Insere uma faixa CIDR no índice L7.
    pub fn inserir(&mut self, cidr: &CidrCanonico) {
        let novo = match cidr.familia() {
            FamiliaIp::Ipv4 => self.v4.inserir(cidr.inicio_u128() as u32, cidr.prefixo()),
            FamiliaIp::Ipv6 => self.v6.inserir(cidr.inicio_u128(), cidr.prefixo()),
        };
        if novo {
            self.total_inseridos = self.total_inseridos.saturating_add(1);
        }
    }

    /// Remove uma faixa CIDR exata do índice L7 (podando e reciclando nós mortos).
    pub fn remover(&mut self, cidr: &CidrCanonico) -> bool {
        let ok = match cidr.familia() {
            FamiliaIp::Ipv4 => self.v4.remover(cidr.inicio_u128() as u32, cidr.prefixo()),
            FamiliaIp::Ipv6 => self.v6.remover(cidr.inicio_u128(), cidr.prefixo()),
        };
        if ok {
            self.total_inseridos = self.total_inseridos.saturating_sub(1);
        }
        ok
    }

    /// Reconstrói o índice apenas com entradas `l7`/`ambas` ativas em `agora_s`.
    pub fn reconstruir<'a>(
        entradas: impl IntoIterator<Item = (&'a CidrCanonico, CamadaBloqueio, Option<i64>)>,
        agora_s: i64,
    ) -> Self {
        let mut idx = Self::novo();
        for (cidr, camada, expira_em) in entradas {
            if !camada.inclui_l7() {
                continue;
            }
            if let Some(exp) = expira_em
                && exp <= agora_s
            {
                continue;
            }
            idx.inserir(cidr);
        }
        idx
    }

    /// Consulta em tempo `O(32)`/`O(128)` normalizando IPv4-mapped `::ffff:` para IPv4.
    #[inline]
    pub fn contem_ip(&self, ip: IpAddr) -> bool {
        match normalizar_ip(ip) {
            IpAddr::V4(v4) => self.v4.contem(u32::from(v4)),
            IpAddr::V6(v6) => self.v6.contem(u128::from(v6)),
        }
    }

    /// Decisão HTTP L7 (`C11-23`):
    /// - Pedido sem IP (soquete local `S-20`, nó por soquete) -> `Ok(())`;
    /// - Origem bloqueada -> `403 rede.origem_bloqueada` sem expor prazo.
    pub fn decidir_requisicao_http(&self, ip_cliente: Option<IpAddr>) -> Result<(), ErroC11> {
        let Some(ip) = ip_cliente else {
            return Ok(());
        };
        if self.contem_ip(ip) {
            return Err(
                ErroC11::proibido(ERRO_ORIGEM_BLOQUEADA, "Origem bloqueada.").com_regra("C11-23"),
            );
        }
        Ok(())
    }

    pub fn total_nos_v4(&self) -> usize {
        self.v4.nos.len()
    }

    pub fn total_nos_v6(&self) -> usize {
        self.v6.nos.len()
    }

    pub fn total_nos_ativos_v4(&self) -> usize {
        self.v4.nos_ativos()
    }

    pub fn total_nos_ativos_v6(&self) -> usize {
        self.v6.nos_ativos()
    }
}

// ── Escudo L7 automático (`C11-24`, janela deslizante fail-closed + LRU anti-DoS) ───────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigEscudoL7 {
    pub modo: ModoEscudo,
    pub por_min: u32,
    pub por_hora: u32,
    pub max_origens_em_memoria: usize,
}

impl Default for ConfigEscudoL7 {
    fn default() -> Self {
        Self {
            modo: ModoEscudo::Desligado,
            por_min: 1_200,
            por_hora: 20_000,
            max_origens_em_memoria: ESCUDO_L7_MAX_ORIGENS_PADRAO,
        }
    }
}

impl ConfigEscudoL7 {
    pub fn validar(&self) -> Result<(), ErroC11> {
        if !(60..=60_000).contains(&self.por_min) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "escudo_l7_por_min deve estar entre 60 e 60.000.",
            )
            .com_regra("C11-40"));
        }
        if !(600..=1_000_000).contains(&self.por_hora) || self.por_hora < self.por_min {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "escudo_l7_por_hora deve estar entre 600 e 1.000.000 e ser >= escudo_l7_por_min.",
            )
            .com_regra("C11-40"));
        }
        if self.max_origens_em_memoria == 0 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "max_origens_em_memoria deve ser >= 1.",
            )
            .com_regra("C11-24"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventoHttpL7 {
    pub ip_cliente: Option<IpAddr>,
    pub autenticado: bool,
    pub credencial_valida: bool,
    pub status_http: u16,
    pub protegido_fixo_ou_dinamico: bool,
    pub agora_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoEscudoL7 {
    Ignorado,
    Contabilizado {
        total_minuto: u32,
        total_hora: u32,
    },
    Observado {
        cidr: CidrCanonico,
        duracao_s: i64,
        reincidencias: u32,
        total_minuto: u32,
        total_hora: u32,
    },
    Bloquear {
        cidr: CidrCanonico,
        duracao_s: i64,
        expira_em: i64,
        reincidencias: u32,
        total_minuto: u32,
        total_hora: u32,
    },
}

#[derive(Debug, Clone)]
struct EstadoOrigemL7 {
    ultimo_s: i64,
    ultimo_min_idx: i64,
    baldes_seg: [u16; 60],
    baldes_min: [u32; 60],
    reincidencias: u32,
    ultima_infracao_em: Option<i64>,
    seq_uso: u64,
}

impl EstadoOrigemL7 {
    fn novo(agora_s: i64, seq_uso: u64) -> Self {
        Self {
            ultimo_s: agora_s,
            ultimo_min_idx: agora_s.div_euclid(60),
            baldes_seg: [0; 60],
            baldes_min: [0; 60],
            reincidencias: 0,
            ultima_infracao_em: None,
            seq_uso,
        }
    }

    /// Avança janelas deslizantes de forma **fail-closed**: se `agora_s < ultimo_s` (recuo de
    /// relógio), mantém `ultimo_s` sem zerar contadores nem abrir a trava.
    fn registrar_hit(&mut self, agora_s: i64, seq_uso: u64) -> (i64, u32, u32) {
        self.seq_uso = seq_uso;
        let t = if agora_s < self.ultimo_s {
            self.ultimo_s
        } else {
            agora_s
        };

        // Avançar anel de 60 segundos
        let delta_s = t.saturating_sub(self.ultimo_s);
        if delta_s >= 60 {
            self.baldes_seg = [0; 60];
        } else if delta_s > 0 {
            for passo in 1..=delta_s {
                let slot = (self.ultimo_s.saturating_add(passo)).rem_euclid(60) as usize;
                self.baldes_seg[slot] = 0;
            }
        }
        self.ultimo_s = t;
        let slot_s = t.rem_euclid(60) as usize;
        self.baldes_seg[slot_s] = self.baldes_seg[slot_s].saturating_add(1);

        // Avançar anel de 60 minutos (1 hora)
        let min_atual = t.div_euclid(60);
        let delta_m = min_atual.saturating_sub(self.ultimo_min_idx);
        if delta_m >= 60 {
            self.baldes_min = [0; 60];
        } else if delta_m > 0 {
            for passo in 1..=delta_m {
                let slot = (self.ultimo_min_idx.saturating_add(passo)).rem_euclid(60) as usize;
                self.baldes_min[slot] = 0;
            }
        }
        self.ultimo_min_idx = min_atual;
        let slot_m = min_atual.rem_euclid(60) as usize;
        self.baldes_min[slot_m] = self.baldes_min[slot_m].saturating_add(1);

        let total_minuto: u32 = self.baldes_seg.iter().map(|&v| u32::from(v)).sum();
        let total_hora: u32 = self
            .baldes_min
            .iter()
            .fold(0u32, |acc, &v| acc.saturating_add(v));
        (t, total_minuto, total_hora)
    }

    fn calcular_duracao_e_marcar_infracao(&mut self, t: i64) -> (i64, u32) {
        let dentro_7d = match self.ultima_infracao_em {
            None => false,
            Some(prev) => t < prev || t.saturating_sub(prev) <= ESCUDO_L7_REINCIDENCIA_JANELA_S,
        };
        if dentro_7d {
            self.reincidencias = self.reincidencias.saturating_add(1);
        } else {
            self.reincidencias = 0;
        }
        self.ultima_infracao_em = Some(t);

        let fator = 1i64
            .checked_shl(self.reincidencias.min(10))
            .unwrap_or(1_024);
        let duracao = ESCUDO_L7_INICIAL_S
            .saturating_mul(fator)
            .min(ESCUDO_L7_TETO_S);
        // Reiniciar contadores de rajada após disparo para que nova rajada só reative após acumular novamente
        self.baldes_seg = [0; 60];
        self.baldes_min = [0; 60];
        (duracao, self.reincidencias)
    }
}

/// Motor em memória do escudo L7 (`C11-24`, `TC11-13`) com teto LRU `O(log N)` anti-DoS.
#[derive(Debug, Clone)]
pub struct EscudoL7 {
    config: ConfigEscudoL7,
    origens: HashMap<IpAddr, EstadoOrigemL7>,
    lru: BTreeMap<(u64, IpAddr), ()>,
    seq_global: u64,
}

impl EscudoL7 {
    pub fn novo(config: ConfigEscudoL7) -> Result<Self, ErroC11> {
        config.validar()?;
        Ok(Self {
            config,
            origens: HashMap::new(),
            lru: BTreeMap::new(),
            seq_global: 0,
        })
    }

    pub fn config(&self) -> ConfigEscudoL7 {
        self.config
    }

    pub fn total_origens_rastreadas(&self) -> usize {
        self.origens.len()
    }

    /// Avalia um evento HTTP segundo `C11-24.1..C11-24.3`.
    pub fn registrar_evento(&mut self, ev: EventoHttpL7) -> DecisaoEscudoL7 {
        if self.config.modo == ModoEscudo::Desligado {
            return DecisaoEscudoL7::Ignorado;
        }
        let Some(ip_bruto) = ev.ip_cliente else {
            return DecisaoEscudoL7::Ignorado;
        };
        // `C11-24.3`: pessoa autenticada e proteções fixas/dinâmicas nunca são contadas/bloqueadas.
        if ev.autenticado || ev.protegido_fixo_ou_dinamico {
            return DecisaoEscudoL7::Ignorado;
        }
        // `C11-24.2`: conta pedidos sem credencial válida OU com status 401/403/404/429.
        let conta_evento = !ev.credencial_valida || matches!(ev.status_http, 401 | 403 | 404 | 429);
        if !conta_evento {
            return DecisaoEscudoL7::Ignorado;
        }

        let ip = normalizar_ip(ip_bruto);
        let cidr = CidrCanonico::de_ip(ip);
        // Bloqueio automático só incide em endereço público (`C11-21.4`).
        if classificar_faixa_reservada(&cidr).is_some() {
            return DecisaoEscudoL7::Ignorado;
        }

        self.seq_global = self.seq_global.saturating_add(1);
        let seq = self.seq_global;

        if let Some(est) = self.origens.get(&ip) {
            self.lru.remove(&(est.seq_uso, ip));
        } else if self.origens.len() >= self.config.max_origens_em_memoria
            && let Some((chave_mais_antiga, ())) = self.lru.pop_first()
        {
            self.origens.remove(&chave_mais_antiga.1);
        }

        let est = self
            .origens
            .entry(ip)
            .or_insert_with(|| EstadoOrigemL7::novo(ev.agora_s, seq));
        let (t_efetivo, total_minuto, total_hora) = est.registrar_hit(ev.agora_s, seq);
        self.lru.insert((seq, ip), ());

        let disparou = total_minuto > self.config.por_min || total_hora > self.config.por_hora;
        if !disparou {
            return DecisaoEscudoL7::Contabilizado {
                total_minuto,
                total_hora,
            };
        }

        let (duracao_s, reincidencias) = est.calcular_duracao_e_marcar_infracao(t_efetivo);
        match self.config.modo {
            ModoEscudo::Observar => DecisaoEscudoL7::Observado {
                cidr,
                duracao_s,
                reincidencias,
                total_minuto,
                total_hora,
            },
            ModoEscudo::Ligado => DecisaoEscudoL7::Bloquear {
                cidr,
                duracao_s,
                expira_em: t_efetivo.saturating_add(duracao_s),
                reincidencias,
                total_minuto,
                total_hora,
            },
            ModoEscudo::Desligado => DecisaoEscudoL7::Ignorado,
        }
    }
}

// ── Escudo L4 (`C11-25`, `C11-18.5`, `C11-18.6`, `TC11-14`, `TC11-21`) ──────────────────────

const fn escudo_l4_max_origens_padrao() -> usize {
    ESCUDO_L4_MAX_ORIGENS_PADRAO
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigEscudoL4 {
    pub modo: ModoEscudo,
    pub novas_por_min: u32,
    #[serde(default)]
    pub max_conexoes_simultaneas: Option<u32>,
    #[serde(default = "escudo_l4_max_origens_padrao")]
    pub max_origens_em_memoria: usize,
}

impl Default for ConfigEscudoL4 {
    fn default() -> Self {
        Self {
            modo: ModoEscudo::Desligado,
            novas_por_min: 30,
            max_conexoes_simultaneas: None,
            max_origens_em_memoria: ESCUDO_L4_MAX_ORIGENS_PADRAO,
        }
    }
}

impl ConfigEscudoL4 {
    pub fn validar(&self) -> Result<(), ErroC11> {
        if !(5..=6_000).contains(&self.novas_por_min) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "escudo_l4_novas_por_min deve estar entre 5 e 6.000.",
            )
            .com_regra("C11-40"));
        }
        if self.max_origens_em_memoria == 0 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "max_origens_em_memoria deve ser >= 1.",
            )
            .com_regra("C11-25"));
        }
        Ok(())
    }
}

/// Normaliza a origem no escudo L4: IPv4 `/32` e IPv6 `/64` (`C11-25.2`, `TC11-14`).
pub fn normalizar_origem_escudo_l4(ip: IpAddr) -> CidrCanonico {
    prefixo_l4_ou_prova(ip)
}

/// Decide se o escudo L4 está ativo numa porta (`C11-18.6`: desligado automaticamente quando há
/// gestor de banimento ativo na porta).
pub fn escudo_l4_ativo_na_porta(modo: ModoEscudo, gestor_banimento_ativo_na_porta: bool) -> bool {
    modo != ModoEscudo::Desligado && !gestor_banimento_ativo_na_porta
}

/// Decide se uma origem passa antes da contagem do escudo L4 (`C11-18.5`, `C11-25.2`):
/// - `protegidos` (fixas + ajudante + dinâmicas): SEMPRE isentas (incluindo colisão de chave `/64`
///   sobre `/128` protegido para impedir bloqueio automático de faixa que derrube protegido);
/// - `emergencia_origens`: SOMENTE na porta de emergência E quando `!= ["qualquer"]`.
pub fn origem_isenta_no_escudo_l4(
    ip: IpAddr,
    eh_porta_emergencia: bool,
    protegidos: &[CidrCanonico],
    emergencia_origens: &OrigensPorta,
) -> bool {
    let chave = normalizar_origem_escudo_l4(ip);
    if protegidos
        .iter()
        .any(|p| p.contem_ip(ip) || p.intercepta(&chave))
    {
        return true;
    }
    if eh_porta_emergencia
        && isencao_emergencia_ativa(emergencia_origens)
        && let OrigensPorta::Cidrs(cidrs_em) = emergencia_origens
    {
        return cidrs_em
            .iter()
            .any(|c| c.contem_ip(ip) || c.intercepta(&chave));
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoEscudoL4 {
    DesligadoOuDelegadoBanimento,
    Isento,
    Permitido {
        chave: CidrCanonico,
        novas_no_minuto: u32,
    },
    Observado {
        chave: CidrCanonico,
        novas_no_minuto: u32,
    },
    BloquearAutoL4 {
        chave: CidrCanonico,
        duracao_s: i64,
        expira_em: i64,
        motivo: &'static str,
    },
}

#[derive(Debug, Clone)]
struct JanelaL4 {
    ultimo_s: i64,
    baldes_seg: [u16; 60],
    seq_uso: u64,
}

impl JanelaL4 {
    fn nova(agora_s: i64, seq_uso: u64) -> Self {
        Self {
            ultimo_s: agora_s,
            baldes_seg: [0; 60],
            seq_uso,
        }
    }

    fn registrar(&mut self, agora_s: i64, seq_uso: u64) -> (i64, u32) {
        self.seq_uso = seq_uso;
        let t = if agora_s < self.ultimo_s {
            self.ultimo_s
        } else {
            agora_s
        };
        let delta = t.saturating_sub(self.ultimo_s);
        if delta >= 60 {
            self.baldes_seg = [0; 60];
        } else if delta > 0 {
            for passo in 1..=delta {
                let slot = (self.ultimo_s.saturating_add(passo)).rem_euclid(60) as usize;
                self.baldes_seg[slot] = 0;
            }
        }
        self.ultimo_s = t;
        let slot = t.rem_euclid(60) as usize;
        self.baldes_seg[slot] = self.baldes_seg[slot].saturating_add(1);
        let soma: u32 = self.baldes_seg.iter().map(|&v| u32::from(v)).sum();
        (t, soma)
    }
}

/// Avaliador puro de domínio do escudo L4 (`C11-25`, `TC11-14`, `TC11-21`) com teto LRU `O(log N)`.
#[derive(Debug, Clone)]
pub struct AvaliadorEscudoL4 {
    config: ConfigEscudoL4,
    janelas: HashMap<CidrCanonico, JanelaL4>,
    lru: BTreeMap<(u64, CidrCanonico), ()>,
    seq_global: u64,
}

impl AvaliadorEscudoL4 {
    pub fn novo(config: ConfigEscudoL4) -> Result<Self, ErroC11> {
        config.validar()?;
        Ok(Self {
            config,
            janelas: HashMap::new(),
            lru: BTreeMap::new(),
            seq_global: 0,
        })
    }

    pub fn config(&self) -> ConfigEscudoL4 {
        self.config
    }

    pub fn total_origens_rastreadas(&self) -> usize {
        self.janelas.len()
    }

    /// Avalia uma nova conexão TCP/UDP vinda da WAN para a porta especificada.
    #[allow(clippy::too_many_arguments)]
    pub fn avaliar_nova_conexao(
        &mut self,
        ip_origem: IpAddr,
        eh_porta_emergencia: bool,
        gestor_banimento_ativo_na_porta: bool,
        protegidos: &[CidrCanonico],
        emergencia_origens: &OrigensPorta,
        conexoes_simultaneas_atuais: u32,
        agora_s: i64,
    ) -> DecisaoEscudoL4 {
        if !escudo_l4_ativo_na_porta(self.config.modo, gestor_banimento_ativo_na_porta) {
            return DecisaoEscudoL4::DesligadoOuDelegadoBanimento;
        }
        if origem_isenta_no_escudo_l4(
            ip_origem,
            eh_porta_emergencia,
            protegidos,
            emergencia_origens,
        ) {
            return DecisaoEscudoL4::Isento;
        }

        let chave = normalizar_origem_escudo_l4(ip_origem);
        if classificar_faixa_reservada(&chave).is_some() {
            return DecisaoEscudoL4::Isento;
        }

        if let Some(teto_sim) = self.config.max_conexoes_simultaneas
            && conexoes_simultaneas_atuais > teto_sim
        {
            return match self.config.modo {
                ModoEscudo::Ligado => DecisaoEscudoL4::BloquearAutoL4 {
                    chave,
                    duracao_s: ESCUDO_L4_BLOQUEIO_S,
                    expira_em: agora_s.saturating_add(ESCUDO_L4_BLOQUEIO_S),
                    motivo: "escudo_l4_conexoes_simultaneas",
                },
                ModoEscudo::Observar => DecisaoEscudoL4::Observado {
                    chave,
                    novas_no_minuto: conexoes_simultaneas_atuais,
                },
                ModoEscudo::Desligado => DecisaoEscudoL4::DesligadoOuDelegadoBanimento,
            };
        }

        self.seq_global = self.seq_global.saturating_add(1);
        let seq = self.seq_global;

        if let Some(j) = self.janelas.get(&chave) {
            self.lru.remove(&(j.seq_uso, chave.clone()));
        } else if self.janelas.len() >= self.config.max_origens_em_memoria
            && let Some((chave_mais_antiga, ())) = self.lru.pop_first()
        {
            self.janelas.remove(&chave_mais_antiga.1);
        }

        let janela = self
            .janelas
            .entry(chave.clone())
            .or_insert_with(|| JanelaL4::nova(agora_s, seq));
        let (t, novas_no_minuto) = janela.registrar(agora_s, seq);
        self.lru.insert((seq, chave.clone()), ());

        if novas_no_minuto <= self.config.novas_por_min {
            return DecisaoEscudoL4::Permitido {
                chave,
                novas_no_minuto,
            };
        }

        match self.config.modo {
            ModoEscudo::Observar => DecisaoEscudoL4::Observado {
                chave,
                novas_no_minuto,
            },
            ModoEscudo::Ligado => DecisaoEscudoL4::BloquearAutoL4 {
                chave,
                duracao_s: ESCUDO_L4_BLOQUEIO_S,
                expira_em: t.saturating_add(ESCUDO_L4_BLOQUEIO_S),
                motivo: "escudo_l4_taxa_conexoes",
            },
            ModoEscudo::Desligado => DecisaoEscudoL4::DesligadoOuDelegadoBanimento,
        }
    }
}
