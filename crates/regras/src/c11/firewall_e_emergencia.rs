//! Firewall gerido, detecção de gestor, deriva de política, `rede_portas`, porta de emergência,
//! alterações em duas fases com prova de acesso (`ct mark`), receita `firewall_base` (`ufw_base`)
//! e compilador JSON tipado para `nft` (`C11-06`, `C11-14..C11-20`, `C11-36..C11-37`, `C11-43`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c11::banda_e_contagem::parse_porta_local_ref;
use crate::c11::bloqueios_e_escudos::eh_bloqueio_amplo;
use crate::c11::{
    CONJUNTO_BLOQUEIO_AMPLO_V4, CONJUNTO_BLOQUEIO_AMPLO_V6, CONJUNTO_BLOQUEIO_AUTO_V4,
    CONJUNTO_BLOQUEIO_AUTO_V6, CONJUNTO_BLOQUEIO_V4, CONJUNTO_BLOQUEIO_V6, CONJUNTO_EMERGENCIA_V4,
    CONJUNTO_EMERGENCIA_V6, CONJUNTO_ESCUDO_METER_V4, CONJUNTO_ESCUDO_METER_V6,
    CONJUNTO_PROTEGIDOS_V4, CONJUNTO_PROTEGIDOS_V6, CONJUNTO_PROVA_TAMANHO, CONJUNTO_PROVA_V4,
    CONJUNTO_PROVA_V6, CONJUNTO_TAMANHO_PADRAO, CidrCanonico, ERRO_ALTERACAO_EM_ANDAMENTO,
    ERRO_ALTERACAO_VENCIDA, ERRO_APLICACAO_PENDENTE, ERRO_BLOQUEIO_COBRE_PROTEGIDO,
    ERRO_BLOQUEIO_FAIXA_RESERVADA, ERRO_CONFLITO, ERRO_EMERGENCIA_COBERTA_POR_FECHAR,
    ERRO_EMERGENCIA_DIVERGENTE, ERRO_EMERGENCIA_SEM_PROVA, ERRO_ENTRADA_INVALIDA,
    ERRO_EXIGE_DUAS_FASES, ERRO_GARANTIAS_ACIMA_DE_100, ERRO_GESTAO_SOMENTE_LEITURA,
    ERRO_HASH_DIVERGENTE, ERRO_INTERATIVO_ABAIXO_DO_PISO, ERRO_ITEM_INTERATIVO,
    ERRO_LIMITES_MAXIMO, ERRO_ORIGEM_INVALIDA, ERRO_ORIGEM_PROVA_INVALIDA, ERRO_PORTA_PROIBIDA,
    ERRO_PORTA_SO_ORIGEM_RESTRITA, ERRO_TOKEN_INVALIDO, ERRO_USAR_FLUXO_EMERGENCIA, ErroC11,
    EscopoFaixaReservada, FamiliaIp, TABELA_NFT_FAMILIA, TABELA_NFT_NOME, TokenConfirmacao,
    classificar_faixa_reservada, cobertura_atinge_metade_ou_mais, comentario_ufw_para_id,
    eh_comentario_ufw_do_nucleo, igual_tempo_constante, ip_em_faixa_reservada_sempre,
    normalizar_ip, prefixo_l4_ou_prova, sha256_hex, validar_hash_sha256_hex,
    validar_interface_rede, validar_nome_unidade_systemd,
};

// ── Constantes normativas (`C11-16..C11-20`) ────────────────────────────────────────────────

pub const PRAZO_REVERSAO_MIN_S: u16 = 30;
pub const PRAZO_REVERSAO_MAX_S: u16 = 180;
pub const PRAZO_REVERSAO_PADRAO_S: u16 = 90;

pub const PORTAS_MAX_FAIXA: u16 = 100;
pub const PORTAS_MAX_ORIGENS: usize = 16;
pub const COMENTARIO_PORTA_MAX_BYTES: usize = 80;
pub const DOCUMENTO_POLITICA_MAX_BYTES: usize = 262_144;

/// Máscara dos bits `0..15` de `ct mark` reservados à classificação de banda (`C11-29`).
pub const CT_MARK_MASCARA_BANDA: u32 = 0x0000_ffff;
/// Máscara dos bits `16..31` de `ct mark` reservados à prova de acesso (`C11-19.2`).
pub const CT_MARK_MASCARA_PROVA: u32 = 0xffff_0000;

/// Prioridades exatas dos ganchos `nft` (`C11-04.2`, `C11-19.2`, Seção 16).
pub const NFT_PRIO_ENTRADA: i32 = -10; // filter - 10
pub const NFT_PRIO_PRE_ROTEAMENTO: i32 = -155; // mangle (-150) - 5
pub const NFT_PRIO_PROVA: i32 = 10; // filter + 10

/// Máscara `/64` IPv6 aplicada pelo kernel em `prova_v6`, `escudo_meter_v6` e `bloqueio_auto_v6`.
pub const MASCARA_IPV6_64: &str = "ffff:ffff:ffff:ffff::";

/// Timeout fixo do escudo L4 no kernel (`10 min` = `600 s`, `C11-25.2`).
pub const ESCUDO_L4_TIMEOUT_S: u32 = 600;

/// Timeout padrão das entradas de taxa nos conjuntos `escudo_meter_v4`/`v6` (`120 s`),
/// garantindo expiração automática sem esgotar `size 65536`.
pub const ESCUDO_METER_TIMEOUT_S: u32 = 120;

pub const CONTADOR_ESCUDO_L4_OBSERVAR_V4: &str = "escudo_l4_observar_v4";
pub const CONTADOR_ESCUDO_L4_OBSERVAR_V6: &str = "escudo_l4_observar_v6";

/// Portas de recusa absoluta (`403 rede.porta_proibida`, sem exceção nem com Nível 3 — `C11-16.3`).
pub const PORTAS_RECUSA_ABSOLUTA: &[(u16, u16, &str)] = &[
    (2375, 2375, "API de contêiner sem TLS"),
    (4243, 4243, "API de contêiner sem TLS, porta alternativa"),
    (2379, 2380, "etcd"),
    (10250, 10250, "kubelet"),
    (10255, 10255, "kubelet somente leitura"),
];

/// Portas que só aceitam abertura com origem restrita (`409 rede.porta_so_origem_restrita`, `C11-16.4`).
pub const PORTAS_SO_ORIGEM_RESTRITA: &[(u16, u16, &str)] = &[
    (111, 111, "rpcbind"),
    (445, 445, "compartilhamento de arquivos SMB"),
    (873, 873, "rsync"),
    (1433, 1433, "SQL Server"),
    (1521, 1521, "Oracle Database"),
    (2049, 2049, "NFS"),
    (2181, 2181, "ZooKeeper"),
    (2376, 2376, "API de contêiner com TLS"),
    (3306, 3306, "MySQL e MariaDB"),
    (5432, 5432, "PostgreSQL"),
    (5601, 5601, "painel de busca e análise"),
    (5900, 5900, "tela remota VNC"),
    (5984, 5984, "CouchDB"),
    (6379, 6379, "Redis"),
    (6443, 6443, "API de orquestrador de contêineres"),
    (7000, 7001, "Cassandra entre nós"),
    (8086, 8086, "InfluxDB"),
    (8088, 8088, "YARN"),
    (8200, 8200, "cofre de segredos"),
    (8500, 8500, "Consul"),
    (8983, 8983, "Solr"),
    (9042, 9042, "Cassandra"),
    (9090, 9090, "Prometheus"),
    (9092, 9092, "Kafka"),
    (9200, 9200, "Elasticsearch e OpenSearch"),
    (9300, 9300, "Elasticsearch e OpenSearch entre nós"),
    (11211, 11211, "Memcached"),
    (15672, 15672, "painel de fila de mensagens"),
    (26257, 26257, "CockroachDB"),
    (27017, 27019, "MongoDB"),
];

// ── Gestor de firewall e modos permitidos (`C11-14`) ────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GestorFirewallDetectado {
    Ufw,
    Firewalld,
    IptablesLegado,
    Outro,
    Nenhum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoGestaoFirewall {
    SomenteLeitura,
    Ufw,
    NftProprio,
}

/// Devolve os modos permitidos para o gestor detectado na máquina (`C11-14.2`, `TC11-22`).
pub fn modos_gestao_permitidos(gestor: GestorFirewallDetectado) -> Vec<ModoGestaoFirewall> {
    match gestor {
        GestorFirewallDetectado::Ufw => {
            vec![ModoGestaoFirewall::SomenteLeitura, ModoGestaoFirewall::Ufw]
        }
        GestorFirewallDetectado::Nenhum => vec![
            ModoGestaoFirewall::SomenteLeitura,
            ModoGestaoFirewall::NftProprio,
        ],
        GestorFirewallDetectado::Firewalld
        | GestorFirewallDetectado::IptablesLegado
        | GestorFirewallDetectado::Outro => vec![ModoGestaoFirewall::SomenteLeitura],
    }
}

/// Valida combinação `gestor × modo × interface_wan` (`C11-14.2`, `C11-40`).
pub fn validar_modo_gestao_firewall(
    gestor: GestorFirewallDetectado,
    modo: ModoGestaoFirewall,
    interface_wan: &str,
) -> Result<(), ErroC11> {
    if !modos_gestao_permitidos(gestor).contains(&modo) {
        return Err(ErroC11::conflito(
            ERRO_GESTAO_SOMENTE_LEITURA,
            "Modo de gestão de firewall incompatível com o gestor detectado na máquina.",
        )
        .com_regra("C11-14.2"));
    }
    if modo != ModoGestaoFirewall::SomenteLeitura {
        validar_interface_rede(interface_wan)?;
    }
    Ok(())
}

// ── Hash determinístico da política e detecção de deriva (`C11-15.3`) ───────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoliticaPadraoUfw {
    Negar,
    Liberar,
    Rejeitar,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EstadoUfwBase {
    pub ativo: bool,
    pub entrada: PoliticaPadraoUfw,
    pub saida: PoliticaPadraoUfw,
    pub roteamento: PoliticaPadraoUfw,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DefinicaoConjuntoPolitica {
    pub nome: String,
    pub tipo_chave: String,
    pub flags: Vec<String>,
    pub tamanho: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegraUfwOrqEstado {
    pub id: String,
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    pub porta_fim: u16,
    pub origens: Vec<String>,
    pub comentario: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ElementoConjuntoComPrazo {
    pub cidr: String,
    /// Prazo absoluto (epoch Unix em segundos); `None` = permanente.
    pub expira_em: Option<i64>,
}

/// Retrato completo do estado observado no kernel ou projetado da política aplicada.
///
/// Os campos fora da política (`bloqueio_v4/v6`, `bloqueio_auto_v4/v6`, `escudo_meter_v4/v6`,
/// `prova_v4/v6`, `contadores`, prazos restantes) podem estar preenchidos e são **excluídos**
/// explicitamente do hash determinístico (`C11-15.3`, `TC11-23`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RetratoEstadoKernel {
    pub cadeias_tabela_propria: Vec<String>,
    pub definicoes_conjuntos: Vec<DefinicaoConjuntoPolitica>,
    pub emergencia_v4: Vec<String>,
    pub emergencia_v6: Vec<String>,
    pub protegidos_v4: Vec<String>,
    pub protegidos_v6: Vec<String>,
    pub bloqueio_amplo_v4: Vec<ElementoConjuntoComPrazo>,
    pub bloqueio_amplo_v6: Vec<ElementoConjuntoComPrazo>,
    pub regras_ufw_orq: Vec<RegraUfwOrqEstado>,
    /// Presente apenas quando a política aplicada inclui `ufw_base` (`C11-15.3`, `C11-20`).
    pub ufw_base: Option<EstadoUfwBase>,
    // Campos explicitamente fora do hash de deriva (`C11-15.3`):
    pub bloqueio_v4: Vec<ElementoConjuntoComPrazo>,
    pub bloqueio_v6: Vec<ElementoConjuntoComPrazo>,
    pub bloqueio_auto_v4: Vec<ElementoConjuntoComPrazo>,
    pub bloqueio_auto_v6: Vec<ElementoConjuntoComPrazo>,
    pub escudo_meter_v4: Vec<String>,
    pub escudo_meter_v6: Vec<String>,
    pub prova_v4: Vec<ElementoConjuntoComPrazo>,
    pub prova_v6: Vec<ElementoConjuntoComPrazo>,
    pub contadores_bytes: Vec<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
struct ProjecaoPoliticaCanonizada {
    cadeias_tabela_propria: Vec<String>,
    definicoes_conjuntos: Vec<DefinicaoConjuntoPolitica>,
    emergencia_v4: Vec<String>,
    emergencia_v6: Vec<String>,
    protegidos_v4: Vec<String>,
    protegidos_v6: Vec<String>,
    bloqueio_amplo_v4: Vec<String>,
    bloqueio_amplo_v6: Vec<String>,
    regras_ufw_orq: Vec<RegraUfwOrqEstado>,
    ufw_base: Option<EstadoUfwBase>,
}

fn canonizar_lista_cidrs(lista: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for item in lista {
        let canon = CidrCanonico::parse(item)
            .map(|c| c.texto_canonico())
            .unwrap_or_else(|_| item.clone());
        set.insert(canon);
    }
    set.into_iter().collect()
}

fn canonizar_amplos_vigentes(lista: &[ElementoConjuntoComPrazo], agora_s: i64) -> Vec<String> {
    let mut set = BTreeSet::new();
    for item in lista {
        let vigente = match item.expira_em {
            None => true,
            Some(exp) => exp > agora_s,
        };
        if !vigente {
            continue;
        }
        let canon = CidrCanonico::parse(&item.cidr)
            .map(|c| c.texto_canonico())
            .unwrap_or_else(|_| item.cidr.clone());
        set.insert(canon);
    }
    set.into_iter().collect()
}

fn projetar_politica(estado: &RetratoEstadoKernel, agora_s: i64) -> ProjecaoPoliticaCanonizada {
    let mut cadeias = estado.cadeias_tabela_propria.clone();
    cadeias.sort();
    cadeias.dedup();

    let mut definicoes: Vec<DefinicaoConjuntoPolitica> = estado
        .definicoes_conjuntos
        .iter()
        .cloned()
        .map(|mut d| {
            d.flags.sort();
            d.flags.dedup();
            d
        })
        .collect();
    definicoes.sort();
    definicoes.dedup();

    let mut regras_ufw: Vec<RegraUfwOrqEstado> = estado
        .regras_ufw_orq
        .iter()
        .filter(|r| eh_comentario_ufw_do_nucleo(&r.comentario))
        .cloned()
        .map(|mut r| {
            r.origens = canonizar_lista_cidrs(&r.origens);
            r
        })
        .collect();
    regras_ufw.sort();
    regras_ufw.dedup();

    ProjecaoPoliticaCanonizada {
        cadeias_tabela_propria: cadeias,
        definicoes_conjuntos: definicoes,
        emergencia_v4: canonizar_lista_cidrs(&estado.emergencia_v4),
        emergencia_v6: canonizar_lista_cidrs(&estado.emergencia_v6),
        protegidos_v4: canonizar_lista_cidrs(&estado.protegidos_v4),
        protegidos_v6: canonizar_lista_cidrs(&estado.protegidos_v6),
        bloqueio_amplo_v4: canonizar_amplos_vigentes(&estado.bloqueio_amplo_v4, agora_s),
        bloqueio_amplo_v6: canonizar_amplos_vigentes(&estado.bloqueio_amplo_v6, agora_s),
        regras_ufw_orq: regras_ufw,
        ufw_base: estado.ufw_base.clone(),
    }
}

/// Calcula o hash SHA-256 determinístico da política no kernel (`C11-15.3`).
pub fn calcular_hash_politica_kernel(
    estado: &RetratoEstadoKernel,
    agora_s: i64,
) -> Result<String, ErroC11> {
    let proj = projetar_politica(estado, agora_s);
    let bytes = serde_json::to_vec(&proj).map_err(|_| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Falha ao serializar projeção canônica da política.",
        )
        .com_regra("C11-15.3")
    })?;
    Ok(sha256_hex(&bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoDeriva {
    pub tem_deriva: bool,
    pub hash_esperado: String,
    pub hash_observado: String,
    pub diferencas: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chave_dedup_aviso: Option<String>,
}

/// Compara a política esperada (sem amplos vencidos) com o observado no kernel (`C11-15.3`, `TC11-23`).
pub fn avaliar_deriva_politica(
    esperado: &RetratoEstadoKernel,
    observado: &RetratoEstadoKernel,
    agora_s: i64,
) -> Result<ResultadoDeriva, ErroC11> {
    let proj_esp = projetar_politica(esperado, agora_s);
    let proj_obs = projetar_politica(observado, agora_s);

    let hash_esperado = calcular_hash_politica_kernel(esperado, agora_s)?;
    let hash_observado = calcular_hash_politica_kernel(observado, agora_s)?;

    let mut diferencas = Vec::new();
    if proj_esp.cadeias_tabela_propria != proj_obs.cadeias_tabela_propria {
        diferencas.push("cadeias_tabela_propria".to_owned());
    }
    if proj_esp.definicoes_conjuntos != proj_obs.definicoes_conjuntos {
        diferencas.push("definicoes_conjuntos".to_owned());
    }
    if proj_esp.emergencia_v4 != proj_obs.emergencia_v4 {
        diferencas.push("emergencia_v4".to_owned());
    }
    if proj_esp.emergencia_v6 != proj_obs.emergencia_v6 {
        diferencas.push("emergencia_v6".to_owned());
    }
    if proj_esp.protegidos_v4 != proj_obs.protegidos_v4 {
        diferencas.push("protegidos_v4".to_owned());
    }
    if proj_esp.protegidos_v6 != proj_obs.protegidos_v6 {
        diferencas.push("protegidos_v6".to_owned());
    }
    if proj_esp.bloqueio_amplo_v4 != proj_obs.bloqueio_amplo_v4 {
        diferencas.push("bloqueio_amplo_v4".to_owned());
    }
    if proj_esp.bloqueio_amplo_v6 != proj_obs.bloqueio_amplo_v6 {
        diferencas.push("bloqueio_amplo_v6".to_owned());
    }
    if proj_esp.regras_ufw_orq != proj_obs.regras_ufw_orq {
        diferencas.push("regras_ufw_orq".to_owned());
    }
    if proj_esp.ufw_base != proj_obs.ufw_base {
        diferencas.push("ufw_base".to_owned());
    }

    let tem_deriva = !igual_tempo_constante(hash_esperado.as_bytes(), hash_observado.as_bytes());
    let chave_dedup_aviso = if tem_deriva {
        Some(format!("rede.deriva:{hash_observado}"))
    } else {
        None
    };

    Ok(ResultadoDeriva {
        tem_deriva,
        hash_esperado,
        hash_observado,
        diferencas,
        chave_dedup_aviso,
    })
}

// ── Validação de `rede_portas` (`C11-16`, `C11-17`) ─────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocoloPorta {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoPorta {
    Abrir,
    Fechar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GanchoPorta {
    Entrada,
    AntesDoNat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotorRegraPorta {
    Ufw,
    NftProprio,
    TabelaPropria,
}

/// Origens normalizadas de uma regra de porta ou da porta de emergência (`C11-16.1`, `C11-18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrigensPorta {
    /// Exclusivamente `["qualquer"]` (nunca misturado com CIDRs; proibido em `fechar`).
    Qualquer,
    /// `0..=16` faixas CIDR normalizadas sem `/0` (para `abrir` e `emergencia`: `1..=16`).
    Cidrs(Vec<CidrCanonico>),
}

impl OrigensPorta {
    pub fn eh_qualquer(&self) -> bool {
        matches!(self, Self::Qualquer)
    }

    pub fn para_lista_strings(&self) -> Vec<String> {
        match self {
            Self::Qualquer => vec!["qualquer".to_owned()],
            Self::Cidrs(lista) => lista.iter().map(CidrCanonico::texto_canonico).collect(),
        }
    }
}

/// Entrada de criação de regra de porta (`C11-16`, `C11-17`, `C11-38`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EntradaRegraPorta {
    pub acao: AcaoPorta,
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    #[serde(default)]
    pub porta_fim: Option<u16>,
    pub origens: Vec<String>,
    #[serde(default)]
    pub gancho: Option<GanchoPorta>,
    #[serde(default)]
    pub comentario: Option<String>,
}

/// Regra de porta validada pronta para gravação e compilação em política.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegraPortaValidada {
    pub acao: AcaoPorta,
    pub gancho: GanchoPorta,
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    pub porta_fim: u16,
    pub origens: OrigensPorta,
    pub motor: MotorRegraPorta,
    pub comentario: String,
    pub escuta_so_no_laco: bool,
    pub exige_duas_fases: bool,
}

/// Verifica se a faixa `[porta_inicio, porta_fim]` encosta na lista de recusa absoluta (`C11-16.3`).
pub fn faixa_atinge_porta_proibida(porta_inicio: u16, porta_fim: u16) -> Option<&'static str> {
    PORTAS_RECUSA_ABSOLUTA
        .iter()
        .find(|&&(ini, fim, _)| porta_inicio <= fim && porta_fim >= ini)
        .map(|&(_, _, rotulo)| rotulo)
}

/// Verifica se `[porta_inicio, porta_fim]` encosta na lista de origem restrita (`C11-16.4`).
pub fn faixa_atinge_porta_restrita(porta_inicio: u16, porta_fim: u16) -> Option<&'static str> {
    PORTAS_SO_ORIGEM_RESTRITA
        .iter()
        .find(|&&(ini, fim, _)| porta_inicio <= fim && porta_fim >= ini)
        .map(|&(_, _, rotulo)| rotulo)
}

/// Valida e normaliza a lista `origens` de porta/emergência (`C11-16.1`, `C11-17.1`, `C11-18.3`).
pub fn validar_origens_porta(
    origens: &[String],
    permitir_qualquer: bool,
    permitir_vazia: bool,
) -> Result<OrigensPorta, ErroC11> {
    if origens.len() > PORTAS_MAX_ORIGENS {
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_INVALIDA,
            "No máximo 16 origens permitidas por regra.",
        )
        .com_regra("C11-16.1"));
    }
    if origens.is_empty() {
        if permitir_vazia {
            return Ok(OrigensPorta::Cidrs(Vec::new()));
        }
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_INVALIDA,
            "A lista de origens deve conter \"qualquer\" ou entre 1 e 16 faixas CIDR.",
        )
        .com_regra("C11-16.1"));
    }

    let tem_qualquer = origens.iter().any(|o| o == "qualquer");
    if tem_qualquer {
        if !permitir_qualquer || origens.len() != 1 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "\"qualquer\" só é aceito como único elemento em regras de abertura ou emergência.",
            )
            .com_regra("C11-16.1"));
        }
        return Ok(OrigensPorta::Qualquer);
    }

    let mut normalizadas = Vec::with_capacity(origens.len());
    let mut vistas = BTreeSet::new();
    for item in origens {
        let cidr = CidrCanonico::parse(item)?;
        // `0.0.0.0/0`, `::/0` (e `::ffff:0:0/96` -> `0.0.0.0/0`) sempre recusados (`C11-16.1`)
        if cidr.prefixo() == 0 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "Faixas /0 (0.0.0.0/0 ou ::/0) são recusadas; use [\"qualquer\"] quando permitido.",
            )
            .com_regra("C11-16.1"));
        }
        if vistas.insert(cidr.clone()) {
            normalizadas.push(cidr);
        }
    }
    normalizadas.sort();
    Ok(OrigensPorta::Cidrs(normalizadas))
}

/// Valida comentário de regra de porta (ASCII imprimível `0x20..=0x7e`, até `80` bytes, `C11-16.1`).
pub fn validar_comentario_porta(comentario: &str) -> Result<(), ErroC11> {
    if comentario.len() > COMENTARIO_PORTA_MAX_BYTES
        || !comentario.bytes().all(|b| matches!(b, b' '..=b'~'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Comentário da regra de porta deve ser ASCII imprimível com no máximo 80 caracteres.",
        )
        .com_regra("C11-16.1"));
    }
    Ok(())
}

/// Valida uma regra de `rede_portas` (`C11-16`, `C11-17`, `TC11-07`, `TC11-08`).
pub fn validar_regra_porta(
    entrada: &EntradaRegraPorta,
    gestao_firewall: ModoGestaoFirewall,
    porta_emergencia: u16,
    escuta_so_no_laco: bool,
) -> Result<RegraPortaValidada, ErroC11> {
    if gestao_firewall == ModoGestaoFirewall::SomenteLeitura {
        return Err(ErroC11::conflito(
            ERRO_GESTAO_SOMENTE_LEITURA,
            "Gestão do firewall está em somente_leitura.",
        )
        .com_regra("C11-14.3"));
    }

    let porta_inicio = entrada.porta_inicio;
    let porta_fim = entrada.porta_fim.unwrap_or(porta_inicio);
    if porta_inicio == 0
        || porta_fim < porta_inicio
        || porta_fim.saturating_sub(porta_inicio) >= PORTAS_MAX_FAIXA
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Faixa de portas inválida (permitido 1..=65535 com no máximo 100 portas).",
        )
        .com_regra("C11-16.1"));
    }

    let comentario = entrada.comentario.clone().unwrap_or_default();
    validar_comentario_porta(&comentario)?;

    let gancho = entrada.gancho.unwrap_or(GanchoPorta::Entrada);
    if entrada.acao == AcaoPorta::Abrir && gancho != GanchoPorta::Entrada {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Gancho antes_do_nat só é válido para ação fechar.",
        )
        .com_regra("C11-17.2"));
    }

    let origens = match entrada.acao {
        AcaoPorta::Abrir => validar_origens_porta(&entrada.origens, true, false)?,
        AcaoPorta::Fechar => validar_origens_porta(&entrada.origens, false, true)?,
    };

    match entrada.acao {
        AcaoPorta::Abrir => {
            if let Some(rotulo) = faixa_atinge_porta_proibida(porta_inicio, porta_fim) {
                return Err(ErroC11::proibido(
                    ERRO_PORTA_PROIBIDA,
                    format!("Porta proibida de abertura ({rotulo})."),
                )
                .com_regra("C11-16.3"));
            }
            if let Some(rotulo) = faixa_atinge_porta_restrita(porta_inicio, porta_fim) {
                let origem_invalida_restrita = match &origens {
                    OrigensPorta::Qualquer => true,
                    OrigensPorta::Cidrs(cidrs) => {
                        let prefixo_largo = cidrs.iter().any(|c| match c.familia() {
                            FamiliaIp::Ipv4 => c.prefixo() < 8,
                            FamiliaIp::Ipv6 => c.prefixo() < 32,
                        });
                        prefixo_largo || cobertura_atinge_metade_ou_mais(cidrs)
                    }
                };
                if origem_invalida_restrita {
                    return Err(ErroC11::conflito(
                        ERRO_PORTA_SO_ORIGEM_RESTRITA,
                        format!(
                            "Porta restrita ({rotulo}) exige origens CIDR restritas (>= /8 IPv4, >= /32 IPv6 e cobertura < 50%)."
                        ),
                    )
                    .com_regra("C11-16.4"));
                }
            }
        }
        AcaoPorta::Fechar => {
            // `fechar` com gancho `entrada` ou `antes_do_nat` nunca pode cobrir a porta de emergência (`C11-17.3`).
            if entrada.proto == ProtocoloPorta::Tcp
                && (porta_inicio..=porta_fim).contains(&porta_emergencia)
            {
                return Err(ErroC11::conflito(
                    ERRO_USAR_FLUXO_EMERGENCIA,
                    "A porta de emergência não pode ser fechada por rede_portas; use o fluxo de emergência.",
                )
                .com_regra("C11-17.3"));
            }
        }
    }

    let motor = match (entrada.acao, gestao_firewall) {
        (AcaoPorta::Abrir, ModoGestaoFirewall::Ufw) => MotorRegraPorta::Ufw,
        (AcaoPorta::Abrir, ModoGestaoFirewall::NftProprio) => MotorRegraPorta::NftProprio,
        (AcaoPorta::Fechar, _) => MotorRegraPorta::TabelaPropria,
        (AcaoPorta::Abrir, ModoGestaoFirewall::SomenteLeitura) => {
            return Err(ErroC11::conflito(
                ERRO_GESTAO_SOMENTE_LEITURA,
                "Gestão do firewall está em somente_leitura.",
            )
            .com_regra("C11-14.3"));
        }
    };

    Ok(RegraPortaValidada {
        acao: entrada.acao,
        gancho,
        proto: entrada.proto,
        porta_inicio,
        porta_fim,
        origens,
        motor,
        comentario,
        escuta_so_no_laco,
        exige_duas_fases: true,
    })
}

/// Decide se remover uma regra existente de `rede_portas` exige duas fases (`C11-17.4`).
pub fn remocao_regra_porta_exige_duas_fases(
    proto: ProtocoloPorta,
    porta_inicio: u16,
    porta_fim: u16,
    porta_emergencia: u16,
    portas_nos_pareados: &[u16],
) -> bool {
    if proto == ProtocoloPorta::Tcp && (porta_inicio..=porta_fim).contains(&porta_emergencia) {
        return true;
    }
    portas_nos_pareados
        .iter()
        .any(|p| (porta_inicio..=porta_fim).contains(p))
}

// ── Porta de emergência (`C11-18`) ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaixaFecharAtiva {
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    pub porta_fim: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanoMudancaEmergencia {
    pub porta_nova: u16,
    pub porta_anterior: Option<u16>,
    pub manter_porta_anterior_transitoria: bool,
    pub eh_ressincronizacao: bool,
    pub origens: OrigensPorta,
    pub isencao_emergencia_antes_bloqueios: bool,
    pub exige_duas_fases: bool,
    pub exige_prova_ssh: bool,
}

/// Confere se `porta_emergencia` pertence às portas TCP efetivamente escutadas pela unidade SSH
/// descoberta pelo `ajudante` (`C11-18.1`, `C11-37.6`).
pub fn validar_porta_emergencia_descoberta(
    porta_emergencia: u16,
    portas_emergencia_descobertas: &[u16],
) -> Result<(), ErroC11> {
    if porta_emergencia == 0 || !portas_emergencia_descobertas.contains(&porta_emergencia) {
        return Err(ErroC11::conflito(
            ERRO_EMERGENCIA_DIVERGENTE,
            "porta_emergencia não pertence às portas descobertas no serviço de acesso remoto.",
        )
        .com_regra("C11-18.1")
        .com_detalhes(json!({
            "porta_emergencia": porta_emergencia,
            "portas_emergencia_descobertas": portas_emergencia_descobertas,
        })));
    }
    Ok(())
}

/// Condição normativa `C11-18.5(b)`: `emergencia_*` só passa antes dos bloqueios/escudos quando
/// `emergencia_origens_json != ["qualquer"]`.
pub fn isencao_emergencia_ativa(origens: &OrigensPorta) -> bool {
    !origens.eh_qualquer()
}

/// Valida alteração de número e/ou origens da porta de emergência (`C11-18.1`..`C11-18.5`).
pub fn validar_mudanca_emergencia(
    porta_nova: u16,
    porta_anterior: Option<u16>,
    origens_brutas: &[String],
    portas_emergencia_descobertas: &[u16],
    regras_fechar_ativas: &[FaixaFecharAtiva],
    portas_tcp_em_rede_limites: &[u16],
) -> Result<PlanoMudancaEmergencia, ErroC11> {
    validar_porta_emergencia_descoberta(porta_nova, portas_emergencia_descobertas)?;

    // Nunca fechar a porta de emergência para todos (`C11-18.3`).
    let origens = validar_origens_porta(origens_brutas, true, false)?;

    // Recusa contra regra `fechar` ativa (`C11-18.2`).
    if regras_fechar_ativas.iter().any(|r| {
        r.proto == ProtocoloPorta::Tcp && (r.porta_inicio..=r.porta_fim).contains(&porta_nova)
    }) {
        return Err(ErroC11::conflito(
            ERRO_EMERGENCIA_COBERTA_POR_FECHAR,
            "A porta de emergência alvo está coberta por regra fechar ativa em rede_portas.",
        )
        .com_regra("C11-18.2"));
    }

    // Recusa contra porta presente em `rede_limites` (`C11-18.2`, `C11-30`).
    if portas_tcp_em_rede_limites.contains(&porta_nova) {
        return Err(ErroC11::conflito(
            ERRO_ITEM_INTERATIVO,
            "A porta de emergência alvo já está vinculada a um limite em rede_limites.",
        )
        .com_regra("C11-18.2"));
    }

    let mudou_numero = porta_anterior.is_some_and(|ant| ant != porta_nova);
    let manter_porta_anterior_transitoria = mudou_numero
        && porta_anterior.is_some_and(|ant| portas_emergencia_descobertas.contains(&ant));
    let eh_ressincronizacao = mudou_numero && !manter_porta_anterior_transitoria;

    Ok(PlanoMudancaEmergencia {
        porta_nova,
        porta_anterior,
        manter_porta_anterior_transitoria,
        eh_ressincronizacao,
        isencao_emergencia_antes_bloqueios: isencao_emergencia_ativa(&origens),
        origens,
        exige_duas_fases: true,
        exige_prova_ssh: true,
    })
}

// ── Duas fases, prova de acesso (`ct mark`) e reconciliação (`C11-19`, `C11-37.5`) ──────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAlteracaoRede {
    Gestao,
    Portas,
    Emergencia,
    BandaRaiz,
    BloqueioAmplo,
    ReceitaFirewall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoAlteracaoRede {
    AguardandoConfirmacao,
    Confirmada,
    RevertidaTimeout,
    Cancelada,
    Falhou,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotivoPolitica {
    Gestao,
    Portas,
    Emergencia,
    BandaRaiz,
    BandaItens,
    BloqueioAmplo,
    Exposicao,
    Unidades,
    ReceitaFirewall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CamadaBloqueioPolitica {
    L4,
    L7,
    Ambas,
}

/// Resumo semântico das diferenças de uma política usado pelo `ajudante` para decidir sozinho se
/// exige duas fases e/ou prova de acesso (`C11-19.1`, `C11-36.1`, `C11-37.5`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiferencaPolitica {
    pub muda_gestao_firewall: bool,
    pub muda_politica_padrao_entrada: bool,
    pub usa_ufw_base: bool,
    pub muda_porta_ou_origens_emergencia: bool,
    pub altera_portas_criticas: bool,
    pub muda_banda_raiz: bool,
    pub adiciona_bloqueio_amplo_l4: bool,
    pub adiciona_bloqueio_amplo_l7_apenas: bool,
    pub remove_bloqueio_amplo_apenas: bool,
    pub muda_banda_itens_apenas: bool,
    pub muda_unidades_contadas_apenas: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ExigenciaDuasFases {
    pub exige_duas_fases: bool,
    pub exige_prova_ssh: bool,
}

/// Decisão soberana do `ajudante` sobre duas fases e prova de acesso (`C11-19.1`, `C11-37.5`).
pub fn avaliar_exigencia_duas_fases(diff: &DiferencaPolitica) -> ExigenciaDuasFases {
    let exige_prova_ssh = diff.muda_porta_ou_origens_emergencia
        || diff.muda_gestao_firewall
        || diff.muda_politica_padrao_entrada
        || diff.usa_ufw_base
        || diff.adiciona_bloqueio_amplo_l4;

    let exige_duas_fases = exige_prova_ssh
        || diff.altera_portas_criticas
        || diff.muda_banda_raiz
        || diff.adiciona_bloqueio_amplo_l7_apenas;

    ExigenciaDuasFases {
        exige_duas_fases,
        exige_prova_ssh,
    }
}

/// Valida `prazo_reversao_s` contra a exigência de duas fases (`30..=180`, `C11-19.2`, `C11-36.1`).
pub fn validar_prazo_reversao(
    prazo_reversao_s: Option<u16>,
    exigencia: ExigenciaDuasFases,
) -> Result<Option<u16>, ErroC11> {
    match (prazo_reversao_s, exigencia.exige_duas_fases) {
        (None, true) => Err(ErroC11::conflito(
            ERRO_EXIGE_DUAS_FASES,
            "Esta alteração exige aplicação em duas fases com prazo_reversao_s (30..=180 s).",
        )
        .com_regra("C11-36.1")),
        (None, false) => Ok(None),
        (Some(p), _) => {
            if !(PRAZO_REVERSAO_MIN_S..=PRAZO_REVERSAO_MAX_S).contains(&p) {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "prazo_reversao_s deve estar entre 30 e 180 segundos.",
                )
                .com_regra("C11-19.2"));
            }
            Ok(Some(p))
        }
    }
}

/// Gera `token_ct = (id_16 as u32) << 16` com `id_16 != 0` e distinto do anterior (`C11-19.2`),
/// preservando os bits `0..15` de `ct mark` para banda (`C11-29`).
pub fn gerar_token_ct(anterior: Option<u32>, semente_id_16: u16) -> u32 {
    let ant_id = anterior.map(|m| ((m & CT_MARK_MASCARA_PROVA) >> 16) as u16);
    let mut id = if semente_id_16 == 0 { 1 } else { semente_id_16 };
    if Some(id) == ant_id {
        id = if id == u16::MAX { 1 } else { id + 1 };
    }
    u32::from(id) << 16
}

/// Grava `token_ct` nos bits `16..31` de `ct mark` preservando os bits `0..15` da banda (`C11-19.2`).
pub const fn gravar_token_ct_em_mark(mark_atual: u32, token_ct: u32) -> u32 {
    (mark_atual & CT_MARK_MASCARA_BANDA) | (token_ct & CT_MARK_MASCARA_PROVA)
}

/// Confere se `ct mark` carrega o `token_ct` exato desta alteração nos bits `16..31`.
pub const fn mark_corresponde_token_ct(mark: u32, token_ct: u32) -> bool {
    let esperado = token_ct & CT_MARK_MASCARA_PROVA;
    esperado != 0 && (mark & CT_MARK_MASCARA_PROVA) == esperado
}

/// Registro de alteração em duas fases (`rede_alteracoes`, `C11-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AlteracaoDuasFases {
    pub id: String,
    pub tipo: TipoAlteracaoRede,
    pub versao_anterior: u64,
    pub versao_nova: u64,
    pub estado: EstadoAlteracaoRede,
    pub token_confirmacao_hash: String,
    pub exige_prova_ssh: bool,
    pub prova_ok: bool,
    pub prova_origem: Option<String>,
    pub aplicacao_ok: bool,
    pub aplicada_em: i64,
    pub confirma_ate: i64,
    pub concluida_em: Option<i64>,
    pub porta_emergencia_anterior_transitoria: Option<u16>,
}

/// Abre nova alteração em duas fases conferindo exclusividade (máximo 1 aberta, `C11-19.1`).
#[allow(clippy::too_many_arguments)]
pub fn abrir_alteracao_duas_fases(
    ja_existe_aberta: bool,
    id: impl Into<String>,
    tipo: TipoAlteracaoRede,
    versao_anterior: u64,
    versao_nova: u64,
    token_confirmacao: &TokenConfirmacao,
    exige_prova_ssh: bool,
    aplicada_em: i64,
    prazo_reversao_s: u16,
    porta_emergencia_anterior_transitoria: Option<u16>,
) -> Result<AlteracaoDuasFases, ErroC11> {
    if ja_existe_aberta {
        return Err(ErroC11::conflito(
            ERRO_ALTERACAO_EM_ANDAMENTO,
            "Já existe uma alteração de rede aguardando confirmação.",
        )
        .com_regra("C11-19.1"));
    }
    let id = id.into();
    if id.len() < 16 || id.len() > 64 {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "ID de alteração deve ter entre 16 e 64 caracteres.",
        )
        .com_regra("C11-40"));
    }
    if versao_nova <= versao_anterior {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "versao_nova deve ser estritamente maior que versao_anterior.",
        )
        .com_regra("C11-40"));
    }
    if !(PRAZO_REVERSAO_MIN_S..=PRAZO_REVERSAO_MAX_S).contains(&prazo_reversao_s) {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "prazo_reversao_s deve estar entre 30 e 180 segundos.",
        )
        .com_regra("C11-19.2"));
    }
    let exige_obrigatoria = matches!(
        tipo,
        TipoAlteracaoRede::Emergencia
            | TipoAlteracaoRede::Gestao
            | TipoAlteracaoRede::ReceitaFirewall
    );
    if exige_obrigatoria && !exige_prova_ssh {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Tipos emergencia, gestao e receita_firewall exigem prova de acesso obrigatória.",
        )
        .com_regra("C11-19.1"));
    }
    let Some(confirma_ate) = aplicada_em.checked_add(i64::from(prazo_reversao_s)) else {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Timestamp aplicada_em fora de faixa aritmética.",
        )
        .com_regra("C11-19.2"));
    };

    Ok(AlteracaoDuasFases {
        id,
        tipo,
        versao_anterior,
        versao_nova,
        estado: EstadoAlteracaoRede::AguardandoConfirmacao,
        token_confirmacao_hash: token_confirmacao.hash_sha256_hex(),
        exige_prova_ssh,
        prova_ok: false,
        prova_origem: None,
        aplicacao_ok: false,
        aplicada_em,
        confirma_ate,
        concluida_em: None,
        porta_emergencia_anterior_transitoria,
    })
}

/// Origens vistas pela cadeia `prova` (`prova_v4` / `prova_v6`, `C11-19.2`/`C11-19.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConjuntosProvaKernel {
    pub prova_v4: BTreeSet<CidrCanonico>,
    pub prova_v6: BTreeSet<CidrCanonico>,
}

impl ConjuntosProvaKernel {
    /// Registra uma conexão estabelecida que passou pela cadeia `prova` na WAN com `token_ct`.
    pub fn registrar_prova_wan(&mut self, origem_wan: IpAddr) {
        let prefixo = prefixo_l4_ou_prova(origem_wan);
        match prefixo.familia() {
            FamiliaIp::Ipv4 => {
                self.prova_v4.insert(prefixo);
            }
            FamiliaIp::Ipv6 => {
                self.prova_v6.insert(prefixo);
            }
        }
    }

    /// Confere se `origem` (`/32` em IPv4, `/64` em IPv6) está presente em `prova_v4`/`prova_v6`.
    pub fn contem_origem(&self, origem: IpAddr) -> bool {
        let chave = prefixo_l4_ou_prova(origem);
        match chave.familia() {
            FamiliaIp::Ipv4 => self.prova_v4.contains(&chave),
            FamiliaIp::Ipv6 => self.prova_v6.contains(&chave),
        }
    }
}

/// Valida `origem` em `rede_confirmar` (`C11-19.3`, `C11-36.2`, `C11-37.5`, `TC11-03`, `TC11-06`).
pub fn validar_origem_prova_confirmacao(
    origem: IpAddr,
    ips_locais_maquina: &[IpAddr],
) -> Result<IpAddr, ErroC11> {
    let normalizada = normalizar_ip(origem);
    if ip_em_faixa_reservada_sempre(normalizada) {
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_PROVA_INVALIDA,
            "Origem em faixa reservada (escopo sempre / laço) não é aceita para prova de acesso.",
        )
        .com_regra("C11-19.3"));
    }
    if ips_locais_maquina
        .iter()
        .any(|&loc| normalizar_ip(loc) == normalizada)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ORIGEM_PROVA_INVALIDA,
            "Endereço atribuído a interface da própria máquina não é aceito para prova de acesso.",
        )
        .com_regra("C11-19.3"));
    }
    Ok(normalizada)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoConfirmacaoAlteracao {
    pub estado: EstadoAlteracaoRede,
    pub idempotente: bool,
    pub desarmar_vigia: bool,
    pub prova_origem: Option<String>,
    pub remover_regra_porta_emergencia_anterior: Option<u16>,
}

/// Valida Fase 2 (`POST /alteracoes/{id}/confirmar` + `rede_confirmar`, `C11-19.3`, `TC11-05`, `TC11-06`).
///
/// Relógio sempre **fail-closed**: se `agora_s < aplicada_em` (recuo de relógio) ou
/// `agora_s >= confirma_ate`, recusa e mantém o vigia armado.
pub fn validar_confirmacao_alteracao(
    alteracao: &AlteracaoDuasFases,
    token_recebido: &TokenConfirmacao,
    origem_confirmacao: Option<IpAddr>,
    ips_locais_maquina: &[IpAddr],
    provas_kernel: &ConjuntosProvaKernel,
    agora_s: i64,
) -> Result<ResultadoConfirmacaoAlteracao, ErroC11> {
    // 1. Token sempre conferido em tempo constante (`TC11-05`).
    if !token_recebido.conferir_hash(&alteracao.token_confirmacao_hash) {
        return Err(
            ErroC11::conflito(ERRO_TOKEN_INVALIDO, "Token de confirmação inválido.")
                .com_regra("C11-19.3"),
        );
    }

    // 2. Segunda confirmação com mesmo token é idempotente (`TC11-05`).
    if alteracao.estado == EstadoAlteracaoRede::Confirmada {
        return Ok(ResultadoConfirmacaoAlteracao {
            estado: EstadoAlteracaoRede::Confirmada,
            idempotente: true,
            desarmar_vigia: false,
            prova_origem: alteracao.prova_origem.clone(),
            remover_regra_porta_emergencia_anterior: None,
        });
    }

    // 3. Estados terminais não confirmáveis.
    if alteracao.estado == EstadoAlteracaoRede::RevertidaTimeout {
        return Err(ErroC11::expirado(
            ERRO_ALTERACAO_VENCIDA,
            "Alteração já foi revertida por expiração do prazo.",
        )
        .com_regra("C11-19.3"));
    }
    if alteracao.estado != EstadoAlteracaoRede::AguardandoConfirmacao {
        return Err(
            ErroC11::conflito(ERRO_CONFLITO, "Alteração já encerrada em estado terminal.")
                .com_regra("C11-19.3"),
        );
    }

    // 4. Antes da resposta de `rede_aplicar` (`aplicacao_ok = 1`), não se confirma (`C11-19.2`).
    if !alteracao.aplicacao_ok {
        return Err(ErroC11::conflito(
            ERRO_APLICACAO_PENDENTE,
            "A alteração ainda está sendo aplicada pelo ajudante e não pode ser confirmada.",
        )
        .com_regra("C11-19.2"));
    }

    // 5. Relógio fail-closed: recuo de relógio nunca estende prazo; vencimento devolve 410.
    if agora_s < alteracao.aplicada_em {
        return Err(ErroC11::conflito(
            ERRO_CONFLITO,
            "Recuo de relógio detectado em relação à abertura da alteração; vigia mantido armado.",
        )
        .com_regra("C11-19.3"));
    }
    if agora_s >= alteracao.confirma_ate {
        return Err(
            ErroC11::expirado(ERRO_ALTERACAO_VENCIDA, "Prazo de confirmação expirado.")
                .com_regra("C11-19.3"),
        );
    }

    // 6. Prova de acesso (`C11-19.3`, `C11-36.2`, `C11-37.5`).
    let mut prova_origem = None;
    if alteracao.exige_prova_ssh {
        let Some(origem) = origem_confirmacao else {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_PROVA_INVALIDA,
                "Origem do cliente obrigatória para confirmar alteração com prova de acesso.",
            )
            .com_regra("C11-19.3"));
        };
        let origem_valida = validar_origem_prova_confirmacao(origem, ips_locais_maquina)?;
        if !provas_kernel.contem_origem(origem_valida) {
            return Err(ErroC11::conflito(
                ERRO_EMERGENCIA_SEM_PROVA,
                "Nenhuma nova sessão na porta de emergência vinda desta origem foi vista pela WAN; vigia mantido armado.",
            )
            .com_regra("C11-19.3")
            .com_detalhes(json!({
                "confirma_ate": alteracao.confirma_ate,
                "vigia_armado": true,
            })));
        }
        prova_origem = Some(origem_valida.to_string());
    }

    Ok(ResultadoConfirmacaoAlteracao {
        estado: EstadoAlteracaoRede::Confirmada,
        idempotente: false,
        desarmar_vigia: true,
        prova_origem,
        remover_regra_porta_emergencia_anterior: alteracao.porta_emergencia_anterior_transitoria,
    })
}

/// Estado do vigia reportado por `rede_ler { escopo: "estado" }` (`C11-19.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct VigiaArmadoEstado {
    pub alteracao_id: String,
    pub confirma_ate: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoVigiaAjudante {
    pub vigia_armado: Option<VigiaArmadoEstado>,
    pub voltas_feitas: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoReconciliacaoAlteracao {
    Nenhuma,
    ManterNascendo,
    AguardandoConfirmacaoValida,
    EncerrarComoRevertidaTimeout {
        restaurar_versao: u64,
        encerrar_bloqueios_amplos: bool,
        emitir_aviso_critico: bool,
    },
}

/// Reconciliação pós-religada / leitura de estado (`C11-19.5`, `TC11-04`).
///
/// - Encerra `aguardando_confirmacao` quando `agora_s >= confirma_ate` ou sob recuo de relógio
///   (`agora_s < aplicada_em`, fail-closed);
/// - Encerra quando `aplicacao_ok == true` e o `ajudante` reporta a alteração em `voltas_feitas`
///   ou sem vigia armado para ela (ex.: religada de `40 s` dentro de janela de `90 s`);
/// - Preserva alteração com `aplicacao_ok == false` dentro do prazo (ainda nascendo).
pub fn reconciliar_alteracao_pos_religada(
    alteracao: &AlteracaoDuasFases,
    estado_ajudante: &EstadoVigiaAjudante,
    agora_s: i64,
) -> AcaoReconciliacaoAlteracao {
    if alteracao.estado != EstadoAlteracaoRede::AguardandoConfirmacao {
        return AcaoReconciliacaoAlteracao::Nenhuma;
    }
    if agora_s >= alteracao.confirma_ate || agora_s < alteracao.aplicada_em {
        return AcaoReconciliacaoAlteracao::EncerrarComoRevertidaTimeout {
            restaurar_versao: alteracao.versao_anterior,
            encerrar_bloqueios_amplos: true,
            emitir_aviso_critico: true,
        };
    }
    if alteracao.aplicacao_ok {
        let voltou = estado_ajudante
            .voltas_feitas
            .iter()
            .any(|id| id == &alteracao.id);
        let vigia_bate = estado_ajudante
            .vigia_armado
            .as_ref()
            .is_some_and(|v| v.alteracao_id == alteracao.id);
        if voltou || !vigia_bate {
            return AcaoReconciliacaoAlteracao::EncerrarComoRevertidaTimeout {
                restaurar_versao: alteracao.versao_anterior,
                encerrar_bloqueios_amplos: true,
                emitir_aviso_critico: true,
            };
        }
        AcaoReconciliacaoAlteracao::AguardandoConfirmacaoValida
    } else {
        AcaoReconciliacaoAlteracao::ManterNascendo
    }
}

// ── Receita `firewall_base` (`ufw_base`, `C11-20`, `EP11-04`) ───────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EscutaExternaResumo {
    pub proto: ProtocoloPorta,
    pub porta: u16,
    pub dono: String,
    pub endereco: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiagnosticoFirewallBase {
    pub elegivel: bool,
    pub porta_emergencia: u16,
    pub escutas_externas: Vec<EscutaExternaResumo>,
    pub ficariam_fechadas: Vec<EscutaExternaResumo>,
}

/// Etapa `verificar` da receita `firewall_base` (`C11-20`, `TC11-24`).
pub fn verificar_receita_firewall_base(
    gestor: GestorFirewallDetectado,
    escutas_externas: &[EscutaExternaResumo],
    porta_emergencia: u16,
) -> Result<DiagnosticoFirewallBase, ErroC11> {
    if gestor != GestorFirewallDetectado::Nenhum {
        return Err(ErroC11::conflito(
            ERRO_CONFLITO,
            "Receita firewall_base só se aplica a base sem gestor de firewall ativo.",
        )
        .com_regra("C11-20"));
    }
    let ficariam_fechadas = escutas_externas
        .iter()
        .filter(|e| !(e.proto == ProtocoloPorta::Tcp && e.porta == porta_emergencia))
        .cloned()
        .collect();
    Ok(DiagnosticoFirewallBase {
        elegivel: true,
        porta_emergencia,
        escutas_externas: escutas_externas.to_vec(),
        ficariam_fechadas,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PortaManterUfw {
    pub id: String,
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    #[serde(default)]
    pub porta_fim: Option<u16>,
    pub origens: Vec<String>,
    #[serde(default)]
    pub comentario: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct UfwBaseSpec {
    pub habilitar_ufw: bool,
    pub politica_entrada: PoliticaPadraoUfw,
    pub politica_saida: PoliticaPadraoUfw,
    pub politica_roteamento: PoliticaPadraoUfw,
    pub porta_emergencia: u16,
    pub emergencia_origens: Vec<String>,
    pub portas_manter: Vec<PortaManterUfw>,
}

/// Monta o documento de política para a receita `firewall_base` (`C11-20`):
/// entrada negada, saída liberada, roteamento negado, emergência liberada, duas fases + prova.
#[allow(clippy::too_many_arguments)]
pub fn montar_documento_firewall_base(
    versao: u64,
    interface_wan: &str,
    porta_emergencia: u16,
    emergencia_origens: Vec<String>,
    protegidos: Vec<String>,
    portas_manter: Vec<PortaManterUfw>,
    portas_emergencia_descobertas: &[u16],
    prazo_reversao_s: u16,
) -> Result<DocumentoPoliticaAjudante, ErroC11> {
    validar_interface_rede(interface_wan)?;
    validar_porta_emergencia_descoberta(porta_emergencia, portas_emergencia_descobertas)?;
    let _ = validar_origens_porta(&emergencia_origens, true, false)?;
    let _ = validar_prazo_reversao(
        Some(prazo_reversao_s),
        ExigenciaDuasFases {
            exige_duas_fases: true,
            exige_prova_ssh: true,
        },
    )?;

    let mut portas_doc = Vec::with_capacity(portas_manter.len());
    for p in &portas_manter {
        let _ = comentario_ufw_para_id(&p.id)?;
        let entrada = EntradaRegraPorta {
            acao: AcaoPorta::Abrir,
            proto: p.proto,
            porta_inicio: p.porta_inicio,
            porta_fim: p.porta_fim,
            origens: p.origens.clone(),
            gancho: Some(GanchoPorta::Entrada),
            comentario: p.comentario.clone(),
        };
        let validada =
            validar_regra_porta(&entrada, ModoGestaoFirewall::Ufw, porta_emergencia, false)?;
        portas_doc.push(RegraPortaDocumento {
            id: p.id.clone(),
            acao: validada.acao,
            gancho: validada.gancho,
            proto: validada.proto,
            porta_inicio: validada.porta_inicio,
            porta_fim: validada.porta_fim,
            origens: validada.origens.para_lista_strings(),
            comentario: validada.comentario,
        });
    }

    Ok(DocumentoPoliticaAjudante {
        versao,
        motivo: MotivoPolitica::ReceitaFirewall,
        interface_wan: interface_wan.to_owned(),
        gestao_firewall: ModoGestaoFirewall::Ufw,
        porta_emergencia,
        porta_emergencia_anterior: None,
        emergencia_origens: emergencia_origens.clone(),
        protegidos,
        portas: portas_doc,
        bloqueios_amplos: Vec::new(),
        escudo_l4_modo: ModoEscudoDocumento::Desligado,
        escudo_l4_novas_por_min: 30,
        portas_com_gestor_banimento: Vec::new(),
        banda_ligada: false,
        link_subida_kbit: None,
        link_descida_kbit: None,
        classes_banda: None,
        limites_banda: Vec::new(),
        ufw_base: Some(UfwBaseSpec {
            habilitar_ufw: true,
            politica_entrada: PoliticaPadraoUfw::Negar,
            politica_saida: PoliticaPadraoUfw::Liberar,
            politica_roteamento: PoliticaPadraoUfw::Negar,
            porta_emergencia,
            emergencia_origens,
            portas_manter,
        }),
        prazo_reversao_s: Some(prazo_reversao_s),
    })
}

// ── Documentos tipados de entrada do `ajudante` (`deny_unknown_fields`, `C11-06`, `C11-36`) ─

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModoEscudoDocumento {
    Desligado,
    Observar,
    Ligado,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct RegraPortaDocumento {
    pub id: String,
    pub acao: AcaoPorta,
    pub gancho: GanchoPorta,
    pub proto: ProtocoloPorta,
    pub porta_inicio: u16,
    pub porta_fim: u16,
    pub origens: Vec<String>,
    #[serde(default)]
    pub comentario: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct BloqueioAmploDocumento {
    pub cidr: String,
    pub camada: CamadaBloqueioPolitica,
    #[serde(default)]
    pub expira_em: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ClasseBandaDocumento {
    pub classe: String,
    pub garantia_pct: u8,
    pub teto_pct: u8,
    pub prioridade: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LimiteBandaDocumento {
    pub alvo_tipo: String,
    pub alvo_ref: String,
    pub classe: String,
    #[serde(default)]
    pub teto_saida_kbit: Option<u64>,
    #[serde(default)]
    pub teto_entrada_kbit: Option<u64>,
}

/// Documento de política entregue em `<staging>/rede/<versao>.json` ao `ajudante` (`C11-36.1`).
/// `deny_unknown_fields` barra qualquer campo não previsto (`TC11-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct DocumentoPoliticaAjudante {
    pub versao: u64,
    pub motivo: MotivoPolitica,
    pub interface_wan: String,
    pub gestao_firewall: ModoGestaoFirewall,
    pub porta_emergencia: u16,
    #[serde(default)]
    pub porta_emergencia_anterior: Option<u16>,
    pub emergencia_origens: Vec<String>,
    #[serde(default)]
    pub protegidos: Vec<String>,
    #[serde(default)]
    pub portas: Vec<RegraPortaDocumento>,
    #[serde(default)]
    pub bloqueios_amplos: Vec<BloqueioAmploDocumento>,
    pub escudo_l4_modo: ModoEscudoDocumento,
    pub escudo_l4_novas_por_min: u32,
    #[serde(default)]
    pub portas_com_gestor_banimento: Vec<u16>,
    pub banda_ligada: bool,
    #[serde(default)]
    pub link_subida_kbit: Option<u64>,
    #[serde(default)]
    pub link_descida_kbit: Option<u64>,
    #[serde(default)]
    pub classes_banda: Option<Vec<ClasseBandaDocumento>>,
    #[serde(default)]
    pub limites_banda: Vec<LimiteBandaDocumento>,
    #[serde(default)]
    pub ufw_base: Option<UfwBaseSpec>,
    #[serde(default)]
    pub prazo_reversao_s: Option<u16>,
}

/// Quadro `rede_aplicar { modo: "politica" }` (`C11-36.1`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PedidoRedeAplicarPolitica {
    pub versao: u64,
    pub documento_rel: String,
    pub hash_sha256: String,
    #[serde(default)]
    pub prazo_reversao_s: Option<u16>,
}

/// Quadro `rede_aplicar { modo: "unidades_contadas" }` (`C11-36.1`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PedidoUnidadesContadas {
    #[serde(default)]
    pub ligar: Vec<String>,
    #[serde(default)]
    pub desligar: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoConfirmarAjudante {
    Confirmar,
    Reverter,
}

/// Quadro `rede_confirmar` (`C11-36.2`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PedidoRedeConfirmar {
    pub alteracao_id: String,
    pub acao: AcaoConfirmarAjudante,
    #[serde(default)]
    pub origem: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscopoRedeLer {
    Contadores,
    Estado,
    Conexoes,
    Exposicao,
}

/// Quadro `rede_ler` (`C11-36.3`, `deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct PedidoRedeLer {
    pub escopo: EscopoRedeLer,
}

/// Valida `PedidoUnidadesContadas` (`C11-36.1`).
pub fn validar_pedido_unidades_contadas(pedido: &PedidoUnidadesContadas) -> Result<(), ErroC11> {
    if pedido.ligar.is_empty() && pedido.desligar.is_empty() {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Pedido unidades_contadas deve informar ao menos uma unidade em ligar ou desligar.",
        )
        .com_regra("C11-36.1"));
    }
    for u in pedido.ligar.iter().chain(pedido.desligar.iter()) {
        validar_nome_unidade_systemd(u)?;
    }
    Ok(())
}

/// Valida documento JSON bruto recebido no staging do `ajudante` (limite `256 KiB`, SHA-256 em
/// tempo constante, `deny_unknown_fields` — `C11-36.1`, `TC11-03`).
pub fn decodificar_e_conferir_documento_politica(
    bytes_json: &[u8],
    hash_sha256_esperado: &str,
) -> Result<DocumentoPoliticaAjudante, ErroC11> {
    if bytes_json.len() > DOCUMENTO_POLITICA_MAX_BYTES {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Documento de política excede o limite de 256 KiB.",
        )
        .com_regra("C11-36.1"));
    }
    validar_hash_sha256_hex(hash_sha256_esperado)?;
    let hash_real = sha256_hex(bytes_json);
    if !igual_tempo_constante(hash_real.as_bytes(), hash_sha256_esperado.as_bytes()) {
        return Err(ErroC11::entrada_invalida(
            ERRO_HASH_DIVERGENTE,
            "Hash SHA-256 do documento de política diverge do declarado.",
        )
        .com_regra("C11-36.1"));
    }
    serde_json::from_slice::<DocumentoPoliticaAjudante>(bytes_json).map_err(|e| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            format!("Documento de política inválido ou com campo desconhecido: {e}"),
        )
        .com_regra("C11-06")
    })
}

/// Abertura TCP que cobre a `porta_emergencia` não pode alargar a restrição de
/// `emergencia_origens` (DeepSeek 1214 #6): com origens CIDR, só vale com origens
/// contidas nelas; `qualquer` ou origem de fora é recusada. Com `emergencia_origens` igual a
/// `["qualquer"]` (ou vazia, fora da gestão) nada muda.
fn exigir_abertura_emergencia_contida(
    regra: &RegraPortaValidada,
    porta_emergencia: u16,
    origens_emergencia: &OrigensPorta,
) -> Result<(), ErroC11> {
    let OrigensPorta::Cidrs(permitidas) = origens_emergencia else {
        return Ok(());
    };
    if permitidas.is_empty()
        || regra.acao != AcaoPorta::Abrir
        || regra.proto != ProtocoloPorta::Tcp
        || !(regra.porta_inicio..=regra.porta_fim).contains(&porta_emergencia)
    {
        return Ok(());
    }
    let contida = match &regra.origens {
        OrigensPorta::Qualquer => false,
        OrigensPorta::Cidrs(origens) => origens
            .iter()
            .all(|o| permitidas.iter().any(|p| p.cobre(o))),
    };
    if contida {
        return Ok(());
    }
    Err(ErroC11::entrada_invalida(
        ERRO_ORIGEM_INVALIDA,
        "Abertura da porta de emergência só vale com origens contidas em emergencia_origens.",
    )
    .com_regra("C11-18.5")
    .com_detalhes(json!({ "porta_emergencia": porta_emergencia })))
}

/// Contexto soberano do `ajudante` para validar um `DocumentoPoliticaAjudante` sem confiar no
/// `servico` (`C11-37.1`..`C11-37.7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextoValidacaoAjudante {
    pub gestor_detectado: GestorFirewallDetectado,
    pub wan_rota_padrao: String,
    pub portas_emergencia_descobertas: Vec<u16>,
    pub protegidos_ajudante: Vec<CidrCanonico>,
    pub ips_locais_maquina: Vec<IpAddr>,
    pub unidades_interativas: Vec<String>,
    pub portas_interativas_extras: Vec<u16>,
    pub diferenca: DiferencaPolitica,
}

/// Valida integralmente um `DocumentoPoliticaAjudante` segundo todas as travas `C11-37`.
pub fn validar_documento_politica_ajudante(
    doc: &DocumentoPoliticaAjudante,
    ctx: &ContextoValidacaoAjudante,
    agora_s: i64,
) -> Result<ExigenciaDuasFases, ErroC11> {
    if doc.versao == 0 {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Versão de política deve ser >= 1.",
        )
        .com_regra("C11-40"));
    }

    // `C11-37.1`: `ufw_base` só dentro de `receita_firewall` com prazo, validando suas portas.
    if let Some(ufw) = &doc.ufw_base {
        if doc.motivo != MotivoPolitica::ReceitaFirewall || doc.prazo_reversao_s.is_none() {
            return Err(ErroC11::conflito(
                ERRO_EXIGE_DUAS_FASES,
                "Bloco ufw_base só é aceito em receita_firewall com prazo_reversao_s.",
            )
            .com_regra("C11-37.1"));
        }
        if ufw.porta_emergencia != doc.porta_emergencia {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "ufw_base.porta_emergencia deve coincidir com porta_emergencia do documento.",
            )
            .com_regra("C11-20"));
        }
        let origens_em_ufw = validar_origens_porta(&ufw.emergencia_origens, true, false)?;
        for pm in &ufw.portas_manter {
            let _ = comentario_ufw_para_id(&pm.id)?;
            let entrada = EntradaRegraPorta {
                acao: AcaoPorta::Abrir,
                proto: pm.proto,
                porta_inicio: pm.porta_inicio,
                porta_fim: pm.porta_fim,
                origens: pm.origens.clone(),
                gancho: Some(GanchoPorta::Entrada),
                comentario: pm.comentario.clone(),
            };
            let validada = validar_regra_porta(
                &entrada,
                ModoGestaoFirewall::Ufw,
                doc.porta_emergencia,
                false,
            )?;
            exigir_abertura_emergencia_contida(&validada, doc.porta_emergencia, &origens_em_ufw)?;
        }
    }

    // `C11-14.2` e `C11-37.1`: gestor e interface WAN == rota padrão.
    if doc.ufw_base.is_none() {
        validar_modo_gestao_firewall(
            ctx.gestor_detectado,
            doc.gestao_firewall,
            &doc.interface_wan,
        )?;
    } else {
        if ctx.gestor_detectado != GestorFirewallDetectado::Nenhum {
            return Err(ErroC11::conflito(
                ERRO_CONFLITO,
                "ufw_base só é permitido quando não há gestor de firewall ativo.",
            )
            .com_regra("C11-20"));
        }
        validar_interface_rede(&doc.interface_wan)?;
    }

    let toca_kernel = doc.gestao_firewall != ModoGestaoFirewall::SomenteLeitura
        || doc.banda_ligada
        || doc.ufw_base.is_some();
    if toca_kernel && doc.interface_wan != ctx.wan_rota_padrao {
        return Err(ErroC11::conflito(
            ERRO_CONFLITO,
            "interface_wan declarada não corresponde à interface da rota padrão.",
        )
        .com_regra("C11-37.1"));
    }

    // `C11-37.5`: exigência de duas fases e prova de acesso (`ufw_base` sempre força duas fases + prova).
    let mut diff_efetiva = ctx.diferenca.clone();
    diff_efetiva.usa_ufw_base |= doc.ufw_base.is_some();
    let exigencia = avaliar_exigencia_duas_fases(&diff_efetiva);
    let _ = validar_prazo_reversao(doc.prazo_reversao_s, exigencia)?;

    // `C11-37.6`: porta de emergência descoberta e origens nunca vazias.
    if doc.gestao_firewall != ModoGestaoFirewall::SomenteLeitura || doc.ufw_base.is_some() {
        validar_porta_emergencia_descoberta(
            doc.porta_emergencia,
            &ctx.portas_emergencia_descobertas,
        )?;
        let _ = validar_origens_porta(&doc.emergencia_origens, true, false)?;
    }

    // `C11-37.2`: validar portas do documento (incluindo ID canônico `orq:<id>`).
    // Já validadas acima quando a gestão não é `somente_leitura`; nesse modo `validar_regra_porta`
    // recusa qualquer porta, então a falta de restrição aqui não abre nada.
    let origens_em_doc = validar_origens_porta(&doc.emergencia_origens, true, true)
        .unwrap_or(OrigensPorta::Qualquer);
    let mut fechar_ativos = Vec::new();
    for regra in &doc.portas {
        let _ = comentario_ufw_para_id(&regra.id)?;
        let entrada = EntradaRegraPorta {
            acao: regra.acao,
            proto: regra.proto,
            porta_inicio: regra.porta_inicio,
            porta_fim: Some(regra.porta_fim),
            origens: regra.origens.clone(),
            gancho: Some(regra.gancho),
            comentario: Some(regra.comentario.clone()),
        };
        let validada =
            validar_regra_porta(&entrada, doc.gestao_firewall, doc.porta_emergencia, false)?;
        exigir_abertura_emergencia_contida(&validada, doc.porta_emergencia, &origens_em_doc)?;
        if regra.acao == AcaoPorta::Fechar {
            fechar_ativos.push(FaixaFecharAtiva {
                proto: regra.proto,
                porta_inicio: regra.porta_inicio,
                porta_fim: regra.porta_fim,
            });
        }
    }
    if fechar_ativos.iter().any(|f| {
        f.proto == ProtocoloPorta::Tcp
            && (f.porta_inicio..=f.porta_fim).contains(&doc.porta_emergencia)
    }) {
        return Err(ErroC11::conflito(
            ERRO_EMERGENCIA_COBERTA_POR_FECHAR,
            "porta_emergencia coberta por regra fechar ativa.",
        )
        .com_regra("C11-18.2"));
    }

    // Protegidos do documento (<= 1024, prefixos /8..=/32 e /16..=/128) + cópia própria do ajudante (`C11-37.4`).
    if doc.protegidos.len() > 1_024 {
        return Err(ErroC11::conflito(
            ERRO_CONFLITO,
            "Documento de política excede o teto de 1.024 origens protegidas.",
        )
        .com_regra("C11-21.3"));
    }
    let mut todos_protegidos = ctx.protegidos_ajudante.clone();
    for p in &doc.protegidos {
        let cidr = CidrCanonico::parse(p)?;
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
        todos_protegidos.push(cidr);
    }

    // `C11-37.2` e `C11-37.4`: validar bloqueios amplos — faz parse e impõe `eh_bloqueio_amplo`
    // em TODOS os itens ANTES de checar expiração (recusando específicos e inválidos expirados).
    for amplo in &doc.bloqueios_amplos {
        let cidr = CidrCanonico::parse(&amplo.cidr)?;
        let pref_ok = match cidr.familia() {
            FamiliaIp::Ipv4 => (8..=32).contains(&cidr.prefixo()),
            FamiliaIp::Ipv6 => (16..=128).contains(&cidr.prefixo()),
        };
        if !pref_ok || !eh_bloqueio_amplo(&cidr) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ORIGEM_INVALIDA,
                "bloqueios_amplos aceita apenas prefixos amplos (/8..=/23 IPv4 ou /16..=/47 IPv6).",
            )
            .com_regra("C11-21.2"));
        }
        if let Some(exp) = amplo.expira_em
            && exp <= agora_s
        {
            continue;
        }
        if let Some(def) = classificar_faixa_reservada(&cidr)
            && def.escopo == EscopoFaixaReservada::Sempre
        {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_FAIXA_RESERVADA,
                "Bloqueio amplo incide sobre faixa reservada permanente.",
            )
            .com_regra("C11-37.2"));
        }
        if ctx.ips_locais_maquina.iter().any(|&ip| cidr.contem_ip(ip)) {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_FAIXA_RESERVADA,
                "Bloqueio amplo cobre endereço da própria máquina.",
            )
            .com_regra("C11-37.2"));
        }
        if todos_protegidos.iter().any(|p| cidr.intercepta(p)) {
            return Err(ErroC11::conflito(
                ERRO_BLOQUEIO_COBRE_PROTEGIDO,
                "Bloqueio amplo intercepta origem protegida.",
            )
            .com_regra("C11-37.4"));
        }
    }

    // `C11-25`: limite do escudo L4.
    if !(5..=6_000).contains(&doc.escudo_l4_novas_por_min) {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "escudo_l4_novas_por_min deve estar entre 5 e 6000.",
        )
        .com_regra("C11-40"));
    }

    // `C11-27`, `C11-28`, `C11-30`, `C11-31`, `C11-37.2`, `C11-37.7`: travas de banda repetidas no ajudante.
    let mut interativo_garantia: Option<u8> = None;
    if let Some(classes) = &doc.classes_banda {
        let mut soma_garantias: u16 = 0;
        let mut vistas = BTreeSet::new();
        for c in classes {
            if !matches!(
                c.classe.as_str(),
                "interativo" | "servicos" | "agentes" | "pesado" | "outros"
            ) || !vistas.insert(c.classe.as_str())
            {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Lista de classes de banda inválida ou duplicada.",
                )
                .com_regra("C11-28"));
            }
            if !(1..=90).contains(&c.garantia_pct)
                || !(5..=100).contains(&c.teto_pct)
                || c.teto_pct < c.garantia_pct
                || c.prioridade > 7
            {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Parâmetros de classe de banda fora dos limites normativos.",
                )
                .com_regra("C11-28"));
            }
            if c.classe == "interativo" {
                if c.garantia_pct < 10 || c.teto_pct != 100 || c.prioridade != 0 {
                    return Err(ErroC11::conflito(
                        ERRO_INTERATIVO_ABAIXO_DO_PISO,
                        "Classe interativo exige garantia >= 10%, teto 100% e prioridade 0.",
                    )
                    .com_regra("C11-28"));
                }
                interativo_garantia = Some(c.garantia_pct);
            } else if c.prioridade == 0 {
                return Err(ErroC11::entrada_invalida(
                    ERRO_ENTRADA_INVALIDA,
                    "Somente a classe interativo pode usar prioridade 0.",
                )
                .com_regra("C11-28"));
            }
            soma_garantias = soma_garantias.saturating_add(u16::from(c.garantia_pct));
        }
        if vistas.len() != 5 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Todas as 5 classes fixas de banda devem constar quando classes_banda é enviado.",
            )
            .com_regra("C11-28"));
        }
        if soma_garantias > 100 {
            return Err(ErroC11::entrada_invalida(
                ERRO_GARANTIAS_ACIMA_DE_100,
                "A soma das garantias das classes não pode ultrapassar 100%.",
            )
            .com_regra("C11-28"));
        }
    }

    if doc.banda_ligada {
        validar_interface_rede(&doc.interface_wan)?;
        let Some(garantia_int) = interativo_garantia else {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Ligar a banda exige classes_banda explícito no documento de política.",
            )
            .com_regra("C11-27"));
        };
        let (Some(subida), Some(descida)) = (doc.link_subida_kbit, doc.link_descida_kbit) else {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Ligar a banda exige link_subida_kbit e link_descida_kbit.",
            )
            .com_regra("C11-27"));
        };
        if !(10_000..=100_000_000).contains(&subida) || !(10_000..=100_000_000).contains(&descida) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Velocidade do link deve estar entre 10.000 e 100.000.000 kbit/s.",
            )
            .com_regra("C11-27"));
        }
        let g = u128::from(garantia_int);
        if u128::from(subida).saturating_mul(g) < 200_000
            || u128::from(descida).saturating_mul(g) < 200_000
        {
            return Err(ErroC11::conflito(
                ERRO_INTERATIVO_ABAIXO_DO_PISO,
                "Garantia efetiva de interativo abaixo de 2 Mbit/s (link_kbit * garantia_pct < 200.000).",
            )
            .com_regra("C11-31"));
        }
    }

    if doc.limites_banda.len() > 64 {
        return Err(
            ErroC11::conflito(ERRO_LIMITES_MAXIMO, "No máximo 64 itens em rede_limites.")
                .com_regra("C11-30"),
        );
    }
    for lim in &doc.limites_banda {
        // Recusa estrita case-sensitive de `classe` (qualquer variação de `interativo` -> `rede.item_interativo`)
        if lim.classe.eq_ignore_ascii_case("interativo") {
            return Err(ErroC11::conflito(
                ERRO_ITEM_INTERATIVO,
                "Item de banda não pode pertencer à classe interativo.",
            )
            .com_regra("C11-37.7"));
        }
        if !matches!(
            lim.classe.as_str(),
            "servicos" | "agentes" | "pesado" | "outros"
        ) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Classe de banda inválida em limites_banda (esperado servicos, agentes, pesado ou outros).",
            )
            .com_regra("C11-30"));
        }
        // Lista fechada estrita (case-sensitive) de `alvo_tipo`
        if !matches!(
            lim.alvo_tipo.as_str(),
            "app" | "publicado" | "conteiner" | "unidade" | "pessoa" | "porta_local"
        ) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "alvo_tipo inválido em limites_banda.",
            )
            .com_regra("C11-30"));
        }
        // Charset fechado de `alvo_ref` (`[a-zA-Z0-9@._:-]`, 1..=128)
        if lim.alvo_ref.is_empty()
            || lim.alvo_ref.len() > 128
            || !lim
                .alvo_ref
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'-'))
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "alvo_ref inválido em limites_banda (esperado 1..=128 caracteres [a-zA-Z0-9@._:-]).",
            )
            .com_regra("C11-37.7"));
        }
        if let Some(t) = lim.teto_saida_kbit
            && !(256..=100_000_000).contains(&t)
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "teto_saida_kbit deve estar entre 256 e 100.000.000 kbit/s.",
            )
            .com_regra("C11-31"));
        }
        if let Some(t) = lim.teto_entrada_kbit
            && !(256..=100_000_000).contains(&t)
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "teto_entrada_kbit deve estar entre 256 e 100.000.000 kbit/s.",
            )
            .com_regra("C11-31"));
        }
        if lim.alvo_tipo == "porta_local" {
            let (proto, porta) = parse_porta_local_ref(&lim.alvo_ref)?;
            if proto == ProtocoloPorta::Tcp
                && (porta == doc.porta_emergencia || ctx.portas_interativas_extras.contains(&porta))
            {
                return Err(ErroC11::conflito(
                    ERRO_ITEM_INTERATIVO,
                    "Item de banda não pode mirar a porta de emergência nem portas de nós.",
                )
                .com_regra("C11-37.7"));
            }
        }
        if lim.alvo_tipo == "unidade" {
            validar_nome_unidade_systemd(&lim.alvo_ref)?;
            if ctx.unidades_interativas.iter().any(|u| u == &lim.alvo_ref) {
                return Err(ErroC11::conflito(
                    ERRO_ITEM_INTERATIVO,
                    "Item de banda não pode mirar unidade da classe interativo (túnel, servico ou nós).",
                )
                .com_regra("C11-37.7"));
            }
        }
    }

    Ok(exigencia)
}

// ── Compilador JSON tipado para `nft` (`C11-06`, `C11-37.3`, `C11-43`) ──────────────────────
//
// ZERO `format!` de texto de regra `nft`. ZERO comando `flush ruleset` (impossível por tipo).

/// Transação JSON tipada pronta para `nft -j -f -` (`libnftables-json(5)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransacaoNftJson {
    pub nftables: Vec<ComandoNft>,
}

/// Comandos fechados permitidos na transação `nft` — não possui variante `flush ruleset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComandoNft {
    Add(ObjetoAddNft),
    Flush(ObjetoFlushNft),
    Delete(ObjetoDeleteNft),
    Destroy(ObjetoDeleteNft),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjetoAddNft {
    Table(TabelaNft),
    Counter(ContadorNft),
    Set(ConjuntoNft),
    Chain(CadeiaNft),
    Rule(RegraNft),
    Element(ElementosConjuntoNft),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjetoFlushNft {
    Chain(AlvoCadeiaNft),
    Set(AlvoConjuntoNft),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjetoDeleteNft {
    Element(ElementosConjuntoNft),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TabelaNft {
    pub family: &'static str,
    pub name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContadorNft {
    pub family: &'static str,
    pub table: &'static str,
    pub name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlvoCadeiaNft {
    pub family: &'static str,
    pub table: &'static str,
    pub name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlvoConjuntoNft {
    pub family: &'static str,
    pub table: &'static str,
    pub name: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConjuntoNft {
    pub family: &'static str,
    pub table: &'static str,
    pub name: &'static str,
    #[serde(rename = "type")]
    pub tipo: &'static str,
    pub flags: Vec<&'static str>,
    pub size: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CadeiaNft {
    pub family: &'static str,
    pub table: &'static str,
    pub name: &'static str,
    #[serde(rename = "type")]
    pub tipo: &'static str,
    pub hook: &'static str,
    pub prio: i32,
    pub policy: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegraNft {
    pub family: &'static str,
    pub table: &'static str,
    pub chain: &'static str,
    pub expr: Vec<ExprNft>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElementosConjuntoNft {
    pub family: &'static str,
    pub table: &'static str,
    pub name: &'static str,
    pub elem: Vec<ElementoNft>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ElementoNft {
    Valor(ValorElementoNft),
    ComPrazo { elem: ElementoComPrazoNft },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElementoComPrazoNft {
    pub val: ValorElementoNft,
    pub timeout: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ValorElementoNft {
    Prefixo { prefix: PrefixoNft },
    Endereco(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrefixoNft {
    pub addr: String,
    pub len: u8,
}

/// Expressão estruturada `libnftables-json(5)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ExprNft {
    Match {
        #[serde(rename = "match")]
        match_expr: MatchNft,
    },
    Mangle {
        mangle: MangleNft,
    },
    SetStmt {
        set: SetStmtNft,
    },
    Meter {
        meter: MeterNft,
    },
    Counter {
        counter: &'static str,
    },
    Accept {
        accept: Option<()>,
    },
    Drop {
        drop: Option<()>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchNft {
    pub op: &'static str,
    pub left: TermoNft,
    pub right: ValorMatchNft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MangleNft {
    pub key: TermoNft,
    pub value: TermoNft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetStmtNft {
    pub op: &'static str,
    pub elem: TermoElementoDinamicoNft,
    pub set: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TermoElementoDinamicoNft {
    pub elem: CorpoElementoDinamicoNft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorpoElementoDinamicoNft {
    pub val: TermoNft,
    pub timeout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeterNft {
    pub name: &'static str,
    pub key: TermoElementoDinamicoNft,
    pub stmt: LimitMeterNft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimitMeterNft {
    pub limit: LimiteTaxaNft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimiteTaxaNft {
    pub rate: u32,
    pub per: &'static str,
    pub inv: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TermoNft {
    Meta {
        meta: ChaveSimplesNft,
    },
    Ct {
        ct: ChaveSimplesNft,
    },
    Payload {
        payload: PayloadNft,
    },
    BitAnd {
        #[serde(rename = "&")]
        args: (Box<TermoNft>, ValorBitNft),
    },
    BitOr {
        #[serde(rename = "|")]
        args: (Box<TermoNft>, u32),
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChaveSimplesNft {
    pub key: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PayloadNft {
    pub protocol: &'static str,
    pub field: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ValorBitNft {
    U32(u32),
    Str(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ValorMatchNft {
    Str(String),
    StrRef(&'static str),
    ListaStr(Vec<&'static str>),
    Porta(u16),
    FaixaPorta { range: (u16, u16) },
    U32(u32),
    ConjuntoInline { set: Vec<ValorElementoNft> },
}

/// Parâmetros da cadeia `prova` quando a política exige prova de acesso (`C11-19.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvaAcessoCompilacao {
    pub token_ct: u32,
    pub prazo_reversao_s: u16,
}

/// Parâmetros para compilar uma política validada em `TransacaoNftJson`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametrosCompilacaoPolitica<'a> {
    pub documento: &'a DocumentoPoliticaAjudante,
    pub protegidos_ajudante: &'a [CidrCanonico],
    pub manter_porta_emergencia_anterior: bool,
    pub prova_ativa: Option<ProvaAcessoCompilacao>,
    pub agora_s: i64,
}

fn proto_nft(proto: ProtocoloPorta) -> &'static str {
    match proto {
        ProtocoloPorta::Tcp => "tcp",
        ProtocoloPorta::Udp => "udp",
    }
}

fn match_porta(proto: ProtocoloPorta, inicio: u16, fim: u16) -> ExprNft {
    let right = if inicio == fim {
        ValorMatchNft::Porta(inicio)
    } else {
        ValorMatchNft::FaixaPorta {
            range: (inicio, fim),
        }
    };
    ExprNft::Match {
        match_expr: MatchNft {
            op: "==",
            left: TermoNft::Payload {
                payload: PayloadNft {
                    protocol: proto_nft(proto),
                    field: "dport",
                },
            },
            right,
        },
    }
}

fn match_iifname(iface: &str) -> ExprNft {
    ExprNft::Match {
        match_expr: MatchNft {
            op: "==",
            left: TermoNft::Meta {
                meta: ChaveSimplesNft { key: "iifname" },
            },
            right: ValorMatchNft::Str(iface.to_owned()),
        },
    }
}

fn match_ct_state_new() -> ExprNft {
    ExprNft::Match {
        match_expr: MatchNft {
            op: "==",
            left: TermoNft::Ct {
                ct: ChaveSimplesNft { key: "state" },
            },
            right: ValorMatchNft::StrRef("new"),
        },
    }
}

fn match_ip_saddr_conjunto(
    op: &'static str,
    familia: FamiliaIp,
    ref_conjunto: &'static str,
) -> ExprNft {
    let protocol = match familia {
        FamiliaIp::Ipv4 => "ip",
        FamiliaIp::Ipv6 => "ip6",
    };
    ExprNft::Match {
        match_expr: MatchNft {
            op,
            left: TermoNft::Payload {
                payload: PayloadNft {
                    protocol,
                    field: "saddr",
                },
            },
            right: ValorMatchNft::StrRef(ref_conjunto),
        },
    }
}

fn termo_ip6_saddr_64() -> TermoNft {
    TermoNft::BitAnd {
        args: (
            Box::new(TermoNft::Payload {
                payload: PayloadNft {
                    protocol: "ip6",
                    field: "saddr",
                },
            }),
            ValorBitNft::Str(MASCARA_IPV6_64),
        ),
    }
}

fn valor_elemento_cidr(cidr: &CidrCanonico) -> ValorElementoNft {
    let eh_host = match cidr.familia() {
        FamiliaIp::Ipv4 => cidr.prefixo() == 32,
        FamiliaIp::Ipv6 => cidr.prefixo() == 128,
    };
    if eh_host {
        ValorElementoNft::Endereco(cidr.ip_rede().to_string())
    } else {
        ValorElementoNft::Prefixo {
            prefix: PrefixoNft {
                addr: cidr.ip_rede().to_string(),
                len: cidr.prefixo(),
            },
        }
    }
}

fn match_iifname_nao_lo() -> ExprNft {
    ExprNft::Match {
        match_expr: MatchNft {
            op: "!=",
            left: TermoNft::Meta {
                meta: ChaveSimplesNft { key: "iifname" },
            },
            right: ValorMatchNft::StrRef("lo"),
        },
    }
}

fn match_nfproto(proto: &'static str) -> ExprNft {
    ExprNft::Match {
        match_expr: MatchNft {
            op: "==",
            left: TermoNft::Meta {
                meta: ChaveSimplesNft { key: "nfproto" },
            },
            right: ValorMatchNft::StrRef(proto),
        },
    }
}

fn cmd_add_contador(name: &'static str) -> ComandoNft {
    ComandoNft::Add(ObjetoAddNft::Counter(ContadorNft {
        family: TABELA_NFT_FAMILIA,
        table: TABELA_NFT_NOME,
        name,
    }))
}

fn cmd_add_conjunto(
    name: &'static str,
    tipo: &'static str,
    flags: Vec<&'static str>,
    size: u32,
    timeout: Option<u32>,
) -> ComandoNft {
    ComandoNft::Add(ObjetoAddNft::Set(ConjuntoNft {
        family: TABELA_NFT_FAMILIA,
        table: TABELA_NFT_NOME,
        name,
        tipo,
        flags,
        size,
        timeout,
    }))
}

fn cmd_flush_conjunto(name: &'static str) -> ComandoNft {
    ComandoNft::Flush(ObjetoFlushNft::Set(AlvoConjuntoNft {
        family: TABELA_NFT_FAMILIA,
        table: TABELA_NFT_NOME,
        name,
    }))
}

fn cmd_add_cadeia(
    name: &'static str,
    tipo: &'static str,
    hook: &'static str,
    prio: i32,
    policy: &'static str,
) -> ComandoNft {
    ComandoNft::Add(ObjetoAddNft::Chain(CadeiaNft {
        family: TABELA_NFT_FAMILIA,
        table: TABELA_NFT_NOME,
        name,
        tipo,
        hook,
        prio,
        policy,
    }))
}

fn cmd_flush_cadeia(name: &'static str) -> ComandoNft {
    ComandoNft::Flush(ObjetoFlushNft::Chain(AlvoCadeiaNft {
        family: TABELA_NFT_FAMILIA,
        table: TABELA_NFT_NOME,
        name,
    }))
}

fn cmd_add_regra(chain: &'static str, expr: Vec<ExprNft>, comment: Option<String>) -> ComandoNft {
    ComandoNft::Add(ObjetoAddNft::Rule(RegraNft {
        family: TABELA_NFT_FAMILIA,
        table: TABELA_NFT_NOME,
        chain,
        expr,
        comment,
    }))
}

/// Compila uma política validada em transação JSON tipada para `inet orq_rede` (`C11-06`,
/// `C11-18.5`, `C11-19.2`, `C11-22`, `C11-25`, `C11-37.3`, `C11-43`).
///
/// Garantias estruturais:
/// - **Nunca** emite `flush ruleset`;
/// - **Preserva** `bloqueio_v4/v6`, `bloqueio_auto_v4/v6`, `escudo_meter_v4/v6` (não faz `flush` neles);
/// - Separa conjuntos `flags interval, timeout` dos conjuntos `flags dynamic, timeout`;
/// - Aplica isenção `emergencia_*` antes dos bloqueios **somente** quando `emergencia_origens != ["qualquer"]`;
/// - Cadeia `prova` em `filter + 10` restrita a `iifname == interface_wan` e `ct mark` bits `16..31`.
pub fn compilar_politica_nft_json(
    params: &ParametrosCompilacaoPolitica<'_>,
) -> Result<TransacaoNftJson, ErroC11> {
    let doc = params.documento;
    // 1. Garantir tabela própria `inet orq_rede` (idempotente, sem flush ruleset) e
    // 2. Declarar conjuntos fixos preservados (`C11-03.2`: NÃO sofrem flush na recarga de política!).
    let mut cmds = vec![
        ComandoNft::Add(ObjetoAddNft::Table(TabelaNft {
            family: TABELA_NFT_FAMILIA,
            name: TABELA_NFT_NOME,
        })),
        cmd_add_conjunto(
            CONJUNTO_BLOQUEIO_V4,
            "ipv4_addr",
            vec!["interval", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            None,
        ),
        cmd_add_conjunto(
            CONJUNTO_BLOQUEIO_V6,
            "ipv6_addr",
            vec!["interval", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            None,
        ),
        // Conjuntos dinâmicos preservados (sem `interval`, NÃO sofrem flush!):
        cmd_add_conjunto(
            CONJUNTO_BLOQUEIO_AUTO_V4,
            "ipv4_addr",
            vec!["dynamic", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            None,
        ),
        cmd_add_conjunto(
            CONJUNTO_BLOQUEIO_AUTO_V6,
            "ipv6_addr",
            vec!["dynamic", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            None,
        ),
        cmd_add_conjunto(
            CONJUNTO_ESCUDO_METER_V4,
            "ipv4_addr",
            vec!["dynamic", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            Some(ESCUDO_METER_TIMEOUT_S),
        ),
        cmd_add_conjunto(
            CONJUNTO_ESCUDO_METER_V6,
            "ipv6_addr",
            vec!["dynamic", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            Some(ESCUDO_METER_TIMEOUT_S),
        ),
    ];

    // Declarar explicitamente os contadores nomeados antes de qualquer regra que os referencie (`C11-07.5`).
    if doc.escudo_l4_modo == ModoEscudoDocumento::Observar {
        cmds.push(cmd_add_contador(CONTADOR_ESCUDO_L4_OBSERVAR_V4));
        cmds.push(cmd_add_contador(CONTADOR_ESCUDO_L4_OBSERVAR_V6));
    }

    // Conjuntos pertencentes à política (sofrem flush + recarga atômica):
    for (nome, tipo) in [
        (CONJUNTO_BLOQUEIO_AMPLO_V4, "ipv4_addr"),
        (CONJUNTO_BLOQUEIO_AMPLO_V6, "ipv6_addr"),
        (CONJUNTO_PROTEGIDOS_V4, "ipv4_addr"),
        (CONJUNTO_PROTEGIDOS_V6, "ipv6_addr"),
        (CONJUNTO_EMERGENCIA_V4, "ipv4_addr"),
        (CONJUNTO_EMERGENCIA_V6, "ipv6_addr"),
    ] {
        cmds.push(cmd_add_conjunto(
            nome,
            tipo,
            vec!["interval", "timeout"],
            CONJUNTO_TAMANHO_PADRAO,
            None,
        ));
        cmds.push(cmd_flush_conjunto(nome));
    }

    // Conjuntos dinâmicos de prova (`size 4096`):
    for (nome, tipo) in [
        (CONJUNTO_PROVA_V4, "ipv4_addr"),
        (CONJUNTO_PROVA_V6, "ipv6_addr"),
    ] {
        cmds.push(cmd_add_conjunto(
            nome,
            tipo,
            vec!["dynamic", "timeout"],
            CONJUNTO_PROVA_TAMANHO,
            None,
        ));
        cmds.push(cmd_flush_conjunto(nome));
    }

    // 3. Popular conjuntos de política (`protegidos_*`, `emergencia_*`, `bloqueio_amplo_*`).
    let mut prot_v4 = BTreeSet::new();
    let mut prot_v6 = BTreeSet::new();
    for cidr in params.protegidos_ajudante {
        match cidr.familia() {
            FamiliaIp::Ipv4 => {
                prot_v4.insert(cidr.clone());
            }
            FamiliaIp::Ipv6 => {
                prot_v6.insert(cidr.clone());
            }
        }
    }
    for s in &doc.protegidos {
        let cidr = CidrCanonico::parse(s)?;
        match cidr.familia() {
            FamiliaIp::Ipv4 => {
                prot_v4.insert(cidr);
            }
            FamiliaIp::Ipv6 => {
                prot_v6.insert(cidr);
            }
        }
    }
    if !prot_v4.is_empty() {
        cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
            ElementosConjuntoNft {
                family: TABELA_NFT_FAMILIA,
                table: TABELA_NFT_NOME,
                name: CONJUNTO_PROTEGIDOS_V4,
                elem: prot_v4
                    .iter()
                    .map(|c| ElementoNft::Valor(valor_elemento_cidr(c)))
                    .collect(),
            },
        )));
    }
    if !prot_v6.is_empty() {
        cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
            ElementosConjuntoNft {
                family: TABELA_NFT_FAMILIA,
                table: TABELA_NFT_NOME,
                name: CONJUNTO_PROTEGIDOS_V6,
                elem: prot_v6
                    .iter()
                    .map(|c| ElementoNft::Valor(valor_elemento_cidr(c)))
                    .collect(),
            },
        )));
    }

    let origens_em = validar_origens_porta(&doc.emergencia_origens, true, false)?;
    let em_restrita = isencao_emergencia_ativa(&origens_em);
    if let OrigensPorta::Cidrs(cidrs_em) = &origens_em {
        let em_v4: Vec<ElementoNft> = cidrs_em
            .iter()
            .filter(|c| c.familia() == FamiliaIp::Ipv4)
            .map(|c| ElementoNft::Valor(valor_elemento_cidr(c)))
            .collect();
        let em_v6: Vec<ElementoNft> = cidrs_em
            .iter()
            .filter(|c| c.familia() == FamiliaIp::Ipv6)
            .map(|c| ElementoNft::Valor(valor_elemento_cidr(c)))
            .collect();
        if !em_v4.is_empty() {
            cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
                ElementosConjuntoNft {
                    family: TABELA_NFT_FAMILIA,
                    table: TABELA_NFT_NOME,
                    name: CONJUNTO_EMERGENCIA_V4,
                    elem: em_v4,
                },
            )));
        }
        if !em_v6.is_empty() {
            cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
                ElementosConjuntoNft {
                    family: TABELA_NFT_FAMILIA,
                    table: TABELA_NFT_NOME,
                    name: CONJUNTO_EMERGENCIA_V6,
                    elem: em_v6,
                },
            )));
        }
    }

    let mut amp_v4 = Vec::new();
    let mut amp_v6 = Vec::new();
    for b in &doc.bloqueios_amplos {
        if b.camada == CamadaBloqueioPolitica::L7 {
            continue;
        }
        let cidr = CidrCanonico::parse(&b.cidr)?;
        let elem = match b.expira_em {
            None => ElementoNft::Valor(valor_elemento_cidr(&cidr)),
            Some(exp) => {
                if exp <= params.agora_s {
                    continue;
                }
                let ttl = exp.abs_diff(params.agora_s);
                ElementoNft::ComPrazo {
                    elem: ElementoComPrazoNft {
                        val: valor_elemento_cidr(&cidr),
                        timeout: ttl,
                    },
                }
            }
        };
        match cidr.familia() {
            FamiliaIp::Ipv4 => amp_v4.push(elem),
            FamiliaIp::Ipv6 => amp_v6.push(elem),
        }
    }
    if !amp_v4.is_empty() {
        cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
            ElementosConjuntoNft {
                family: TABELA_NFT_FAMILIA,
                table: TABELA_NFT_NOME,
                name: CONJUNTO_BLOQUEIO_AMPLO_V4,
                elem: amp_v4,
            },
        )));
    }
    if !amp_v6.is_empty() {
        cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
            ElementosConjuntoNft {
                family: TABELA_NFT_FAMILIA,
                table: TABELA_NFT_NOME,
                name: CONJUNTO_BLOQUEIO_AMPLO_V6,
                elem: amp_v6,
            },
        )));
    }

    // 4. Cadeias `entrada` (`filter - 10`), `pre_roteamento` (`mangle - 5`) e `prova` (`filter + 10`).
    let politica_entrada = if doc.gestao_firewall == ModoGestaoFirewall::NftProprio {
        "drop"
    } else {
        "accept"
    };
    cmds.push(cmd_add_cadeia(
        "entrada",
        "filter",
        "input",
        NFT_PRIO_ENTRADA,
        politica_entrada,
    ));
    cmds.push(cmd_flush_cadeia("entrada"));

    cmds.push(cmd_add_cadeia(
        "pre_roteamento",
        "filter",
        "prerouting",
        NFT_PRIO_PRE_ROTEAMENTO,
        "accept",
    ));
    cmds.push(cmd_flush_cadeia("pre_roteamento"));

    cmds.push(cmd_add_cadeia(
        "prova",
        "filter",
        "input",
        NFT_PRIO_PROVA,
        "accept",
    ));
    cmds.push(cmd_flush_cadeia("prova"));

    // 5. Regras da cadeia `entrada`.
    // Laço (`lo`) SEMPRE aceito em todos os modos (inclusive `ufw`) para nunca derrubar tráfego local.
    cmds.push(cmd_add_regra(
        "entrada",
        vec![match_iifname("lo"), ExprNft::Accept { accept: None }],
        Some("orq:laco".to_owned()),
    ));

    // Base essencial no modo `nft_proprio` (`C11-16.2`): estabelecidas e ICMP essencial.
    if doc.gestao_firewall == ModoGestaoFirewall::NftProprio {
        cmds.push(cmd_add_regra(
            "entrada",
            vec![
                ExprNft::Match {
                    match_expr: MatchNft {
                        op: "==",
                        left: TermoNft::Ct {
                            ct: ChaveSimplesNft { key: "state" },
                        },
                        right: ValorMatchNft::ListaStr(vec!["established", "related"]),
                    },
                },
                ExprNft::Accept { accept: None },
            ],
            Some("orq:estabelecidas".to_owned()),
        ));
        cmds.push(cmd_add_regra(
            "entrada",
            vec![
                ExprNft::Match {
                    match_expr: MatchNft {
                        op: "==",
                        left: TermoNft::Meta {
                            meta: ChaveSimplesNft { key: "l4proto" },
                        },
                        right: ValorMatchNft::ListaStr(vec!["icmp", "ipv6-icmp"]),
                    },
                },
                ExprNft::Accept { accept: None },
            ],
            Some("orq:icmp_essencial".to_owned()),
        ));
    }

    // Porta de emergência (`C11-18.5`):
    // (a) SEMPRE: `protegidos_v4`/`protegidos_v6` passam antes de bloqueios e escudos;
    // (b) SOMENTE quando `emergencia_origens != ["qualquer"]`: `emergencia_v4`/`emergencia_v6`
    //     passam antes e o resto (fora de `lo`) é barrado por `drop`.
    let mut portas_em_regras = vec![doc.porta_emergencia];
    if params.manter_porta_emergencia_anterior
        && let Some(ant) = doc.porta_emergencia_anterior
        && ant != doc.porta_emergencia
    {
        portas_em_regras.push(ant);
    }
    for &porta_em in &portas_em_regras {
        cmds.push(cmd_add_regra(
            "entrada",
            vec![
                match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                match_ct_state_new(),
                match_ip_saddr_conjunto("==", FamiliaIp::Ipv4, "@protegidos_v4"),
                ExprNft::Accept { accept: None },
            ],
            Some("orq:emergencia_protegidos_v4".to_owned()),
        ));
        cmds.push(cmd_add_regra(
            "entrada",
            vec![
                match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                match_ct_state_new(),
                match_ip_saddr_conjunto("==", FamiliaIp::Ipv6, "@protegidos_v6"),
                ExprNft::Accept { accept: None },
            ],
            Some("orq:emergencia_protegidos_v6".to_owned()),
        ));

        // (b) SOMENTE quando `emergencia_origens != ["qualquer"]` (`C11-18.5`):
        if em_restrita {
            cmds.push(cmd_add_regra(
                "entrada",
                vec![
                    match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                    match_ct_state_new(),
                    match_ip_saddr_conjunto("==", FamiliaIp::Ipv4, "@emergencia_v4"),
                    ExprNft::Accept { accept: None },
                ],
                Some("orq:emergencia_origens_v4".to_owned()),
            ));
            cmds.push(cmd_add_regra(
                "entrada",
                vec![
                    match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                    match_ct_state_new(),
                    match_ip_saddr_conjunto("==", FamiliaIp::Ipv6, "@emergencia_v6"),
                    ExprNft::Accept { accept: None },
                ],
                Some("orq:emergencia_origens_v6".to_owned()),
            ));
            cmds.push(cmd_add_regra(
                "entrada",
                vec![
                    match_iifname_nao_lo(),
                    match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                    match_ct_state_new(),
                    match_ip_saddr_conjunto("!=", FamiliaIp::Ipv4, "@emergencia_v4"),
                    ExprNft::Drop { drop: None },
                ],
                Some("orq:emergencia_restringir_v4".to_owned()),
            ));
            cmds.push(cmd_add_regra(
                "entrada",
                vec![
                    match_iifname_nao_lo(),
                    match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                    match_ct_state_new(),
                    match_ip_saddr_conjunto("!=", FamiliaIp::Ipv6, "@emergencia_v6"),
                    ExprNft::Drop { drop: None },
                ],
                Some("orq:emergencia_restringir_v6".to_owned()),
            ));
        }
    }

    // Conjuntos de bloqueio L4 (`ct state new`, `C11-22.1`):
    // - Sempre restritos a tráfego não-`lo` (`entrada`) / WAN (`pre_roteamento`);
    // - Isentam `@protegidos_v4`/`@protegidos_v6` por negação (`!= @protegidos_*`) em TODAS as
    //   portas, SEM emitir `accept` amplo (assim `@protegidos_*` nunca fura regras `fechar` nem
    //   fechamento de contêiner `antes_do_nat`, `C11-33`).
    for (chain_name, ref_wan) in [("entrada", false), ("pre_roteamento", true)] {
        let guarda_iface = || {
            if ref_wan && !doc.interface_wan.is_empty() {
                match_iifname(&doc.interface_wan)
            } else {
                match_iifname_nao_lo()
            }
        };

        for (fam, prot_ref, set_ref, comentario) in [
            (
                FamiliaIp::Ipv4,
                "@protegidos_v4",
                "@bloqueio_v4",
                "orq:drop_bloqueio_v4",
            ),
            (
                FamiliaIp::Ipv6,
                "@protegidos_v6",
                "@bloqueio_v6",
                "orq:drop_bloqueio_v6",
            ),
            (
                FamiliaIp::Ipv4,
                "@protegidos_v4",
                "@bloqueio_amplo_v4",
                "orq:drop_bloqueio_amplo_v4",
            ),
            (
                FamiliaIp::Ipv6,
                "@protegidos_v6",
                "@bloqueio_amplo_v6",
                "orq:drop_bloqueio_amplo_v6",
            ),
            (
                FamiliaIp::Ipv4,
                "@protegidos_v4",
                "@bloqueio_auto_v4",
                "orq:drop_bloqueio_auto_v4",
            ),
        ] {
            let expr = vec![
                guarda_iface(),
                match_ct_state_new(),
                match_ip_saddr_conjunto("!=", fam, prot_ref),
                match_ip_saddr_conjunto("==", fam, set_ref),
                ExprNft::Drop { drop: None },
            ];
            cmds.push(cmd_add_regra(chain_name, expr, Some(comentario.to_owned())));
        }

        // `bloqueio_auto_v6` consultado por prefixo `/64` (`C11-22.1`), isentando `@protegidos_v6`
        let expr_auto_v6 = vec![
            guarda_iface(),
            match_ct_state_new(),
            match_ip_saddr_conjunto("!=", FamiliaIp::Ipv6, "@protegidos_v6"),
            ExprNft::Match {
                match_expr: MatchNft {
                    op: "==",
                    left: termo_ip6_saddr_64(),
                    right: ValorMatchNft::StrRef("@bloqueio_auto_v6"),
                },
            },
            ExprNft::Drop { drop: None },
        ];
        cmds.push(cmd_add_regra(
            chain_name,
            expr_auto_v6,
            Some("orq:drop_bloqueio_auto_v6".to_owned()),
        ));
    }

    // Escudo L4 (`C11-25.2`, `C11-18.6`): quando `observar` ou `ligado`, nas portas abertas sem
    // gestor de banimento, isentando `@protegidos_v4`/`@protegidos_v6` em todas as portas e
    // gravando `timeout` na chave do `meter` para nunca esgotar `size 65536`.
    if doc.escudo_l4_modo != ModoEscudoDocumento::Desligado && !doc.interface_wan.is_empty() {
        let mut portas_alvo_l4: Vec<(ProtocoloPorta, u16, u16)> = Vec::new();
        if !doc
            .portas_com_gestor_banimento
            .contains(&doc.porta_emergencia)
        {
            portas_alvo_l4.push((
                ProtocoloPorta::Tcp,
                doc.porta_emergencia,
                doc.porta_emergencia,
            ));
        }
        for r in &doc.portas {
            if r.acao == AcaoPorta::Abrir
                && !(r.porta_inicio == r.porta_fim
                    && doc.portas_com_gestor_banimento.contains(&r.porta_inicio))
            {
                portas_alvo_l4.push((r.proto, r.porta_inicio, r.porta_fim));
            }
        }
        for (proto, ini, fim) in portas_alvo_l4 {
            let mut expr_v4 = vec![
                match_iifname(&doc.interface_wan),
                match_porta(proto, ini, fim),
                match_ct_state_new(),
                match_ip_saddr_conjunto("!=", FamiliaIp::Ipv4, "@protegidos_v4"),
                ExprNft::Meter {
                    meter: MeterNft {
                        name: CONJUNTO_ESCUDO_METER_V4,
                        key: TermoElementoDinamicoNft {
                            elem: CorpoElementoDinamicoNft {
                                val: TermoNft::Payload {
                                    payload: PayloadNft {
                                        protocol: "ip",
                                        field: "saddr",
                                    },
                                },
                                timeout: ESCUDO_METER_TIMEOUT_S,
                            },
                        },
                        stmt: LimitMeterNft {
                            limit: LimiteTaxaNft {
                                rate: doc.escudo_l4_novas_por_min,
                                per: "minute",
                                inv: true,
                            },
                        },
                    },
                },
            ];
            if doc.escudo_l4_modo == ModoEscudoDocumento::Ligado {
                expr_v4.push(ExprNft::SetStmt {
                    set: SetStmtNft {
                        op: "add",
                        elem: TermoElementoDinamicoNft {
                            elem: CorpoElementoDinamicoNft {
                                val: TermoNft::Payload {
                                    payload: PayloadNft {
                                        protocol: "ip",
                                        field: "saddr",
                                    },
                                },
                                timeout: ESCUDO_L4_TIMEOUT_S,
                            },
                        },
                        set: "@bloqueio_auto_v4",
                    },
                });
                expr_v4.push(ExprNft::Drop { drop: None });
            } else {
                expr_v4.push(ExprNft::Counter {
                    counter: CONTADOR_ESCUDO_L4_OBSERVAR_V4,
                });
            }
            cmds.push(cmd_add_regra(
                "entrada",
                expr_v4,
                Some("orq:escudo_l4_v4".to_owned()),
            ));

            let mut expr_v6 = vec![
                match_iifname(&doc.interface_wan),
                match_porta(proto, ini, fim),
                match_ct_state_new(),
                match_ip_saddr_conjunto("!=", FamiliaIp::Ipv6, "@protegidos_v6"),
                ExprNft::Meter {
                    meter: MeterNft {
                        name: CONJUNTO_ESCUDO_METER_V6,
                        key: TermoElementoDinamicoNft {
                            elem: CorpoElementoDinamicoNft {
                                val: termo_ip6_saddr_64(),
                                timeout: ESCUDO_METER_TIMEOUT_S,
                            },
                        },
                        stmt: LimitMeterNft {
                            limit: LimiteTaxaNft {
                                rate: doc.escudo_l4_novas_por_min,
                                per: "minute",
                                inv: true,
                            },
                        },
                    },
                },
            ];
            if doc.escudo_l4_modo == ModoEscudoDocumento::Ligado {
                expr_v6.push(ExprNft::SetStmt {
                    set: SetStmtNft {
                        op: "add",
                        elem: TermoElementoDinamicoNft {
                            elem: CorpoElementoDinamicoNft {
                                val: termo_ip6_saddr_64(),
                                timeout: ESCUDO_L4_TIMEOUT_S,
                            },
                        },
                        set: "@bloqueio_auto_v6",
                    },
                });
                expr_v6.push(ExprNft::Drop { drop: None });
            } else {
                expr_v6.push(ExprNft::Counter {
                    counter: CONTADOR_ESCUDO_L4_OBSERVAR_V6,
                });
            }
            cmds.push(cmd_add_regra(
                "entrada",
                expr_v6,
                Some("orq:escudo_l4_v6".to_owned()),
            ));
        }
    }

    // No modo `nft_proprio`, quando `emergencia_origens == ["qualquer"]`, aceitar emergência após bloqueios e escudos.
    if doc.gestao_firewall == ModoGestaoFirewall::NftProprio && !em_restrita {
        for &porta_em in &portas_em_regras {
            cmds.push(cmd_add_regra(
                "entrada",
                vec![
                    match_porta(ProtocoloPorta::Tcp, porta_em, porta_em),
                    match_ct_state_new(),
                    ExprNft::Accept { accept: None },
                ],
                Some("orq:emergencia_qualquer".to_owned()),
            ));
        }
    }

    // Regras de `rede_portas`: primeiro `fechar` (usando negação `!= { origens } drop`, sem nunca
    // emitir `accept` que abriria portas em `nft_proprio` ou pularia regras posteriores), depois `abrir`.
    for regra in doc.portas.iter().filter(|r| r.acao == AcaoPorta::Fechar) {
        let orig = validar_origens_porta(&regra.origens, false, true)?;
        let comment = Some(comentario_ufw_para_id(&regra.id)?);
        let (chain, guarda_iface) = match regra.gancho {
            GanchoPorta::Entrada => ("entrada", match_iifname_nao_lo()),
            GanchoPorta::AntesDoNat => {
                let g = if !doc.interface_wan.is_empty() {
                    match_iifname(&doc.interface_wan)
                } else {
                    match_iifname_nao_lo()
                };
                ("pre_roteamento", g)
            }
        };

        if let OrigensPorta::Cidrs(permitidas) = orig {
            if permitidas.is_empty() {
                cmds.push(cmd_add_regra(
                    chain,
                    vec![
                        guarda_iface,
                        match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                        match_ct_state_new(),
                        ExprNft::Drop { drop: None },
                    ],
                    comment,
                ));
            } else {
                let v4: Vec<ValorElementoNft> = permitidas
                    .iter()
                    .filter(|c| c.familia() == FamiliaIp::Ipv4)
                    .map(valor_elemento_cidr)
                    .collect();
                let v6: Vec<ValorElementoNft> = permitidas
                    .iter()
                    .filter(|c| c.familia() == FamiliaIp::Ipv6)
                    .map(valor_elemento_cidr)
                    .collect();

                if !v4.is_empty() {
                    cmds.push(cmd_add_regra(
                        chain,
                        vec![
                            guarda_iface.clone(),
                            match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                            match_ct_state_new(),
                            ExprNft::Match {
                                match_expr: MatchNft {
                                    op: "!=",
                                    left: TermoNft::Payload {
                                        payload: PayloadNft {
                                            protocol: "ip",
                                            field: "saddr",
                                        },
                                    },
                                    right: ValorMatchNft::ConjuntoInline { set: v4 },
                                },
                            },
                            ExprNft::Drop { drop: None },
                        ],
                        comment.clone(),
                    ));
                } else {
                    cmds.push(cmd_add_regra(
                        chain,
                        vec![
                            guarda_iface.clone(),
                            match_nfproto("ipv4"),
                            match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                            match_ct_state_new(),
                            ExprNft::Drop { drop: None },
                        ],
                        comment.clone(),
                    ));
                }

                if !v6.is_empty() {
                    cmds.push(cmd_add_regra(
                        chain,
                        vec![
                            guarda_iface,
                            match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                            match_ct_state_new(),
                            ExprNft::Match {
                                match_expr: MatchNft {
                                    op: "!=",
                                    left: TermoNft::Payload {
                                        payload: PayloadNft {
                                            protocol: "ip6",
                                            field: "saddr",
                                        },
                                    },
                                    right: ValorMatchNft::ConjuntoInline { set: v6 },
                                },
                            },
                            ExprNft::Drop { drop: None },
                        ],
                        comment,
                    ));
                } else {
                    cmds.push(cmd_add_regra(
                        chain,
                        vec![
                            guarda_iface,
                            match_nfproto("ipv6"),
                            match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                            match_ct_state_new(),
                            ExprNft::Drop { drop: None },
                        ],
                        comment,
                    ));
                }
            }
        }
    }

    if doc.gestao_firewall == ModoGestaoFirewall::NftProprio {
        for regra in doc
            .portas
            .iter()
            .filter(|r| r.acao == AcaoPorta::Abrir && r.gancho == GanchoPorta::Entrada)
        {
            let orig = validar_origens_porta(&regra.origens, true, false)?;
            let comment = Some(comentario_ufw_para_id(&regra.id)?);
            match orig {
                OrigensPorta::Qualquer => {
                    cmds.push(cmd_add_regra(
                        "entrada",
                        vec![
                            match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                            match_ct_state_new(),
                            ExprNft::Accept { accept: None },
                        ],
                        comment,
                    ));
                }
                OrigensPorta::Cidrs(cidrs) => {
                    let v4: Vec<ValorElementoNft> = cidrs
                        .iter()
                        .filter(|c| c.familia() == FamiliaIp::Ipv4)
                        .map(valor_elemento_cidr)
                        .collect();
                    let v6: Vec<ValorElementoNft> = cidrs
                        .iter()
                        .filter(|c| c.familia() == FamiliaIp::Ipv6)
                        .map(valor_elemento_cidr)
                        .collect();
                    if !v4.is_empty() {
                        cmds.push(cmd_add_regra(
                            "entrada",
                            vec![
                                match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                                match_ct_state_new(),
                                ExprNft::Match {
                                    match_expr: MatchNft {
                                        op: "==",
                                        left: TermoNft::Payload {
                                            payload: PayloadNft {
                                                protocol: "ip",
                                                field: "saddr",
                                            },
                                        },
                                        right: ValorMatchNft::ConjuntoInline { set: v4 },
                                    },
                                },
                                ExprNft::Accept { accept: None },
                            ],
                            comment.clone(),
                        ));
                    }
                    if !v6.is_empty() {
                        cmds.push(cmd_add_regra(
                            "entrada",
                            vec![
                                match_porta(regra.proto, regra.porta_inicio, regra.porta_fim),
                                match_ct_state_new(),
                                ExprNft::Match {
                                    match_expr: MatchNft {
                                        op: "==",
                                        left: TermoNft::Payload {
                                            payload: PayloadNft {
                                                protocol: "ip6",
                                                field: "saddr",
                                            },
                                        },
                                        right: ValorMatchNft::ConjuntoInline { set: v6 },
                                    },
                                },
                                ExprNft::Accept { accept: None },
                            ],
                            comment,
                        ));
                    }
                }
            }
        }
    }

    // 6. Cadeia `prova` (`filter + 10`, estritamente `iifname == interface_wan` e `ct mark` bits `16..31`, `C11-19.2`).
    if let Some(prova) = params.prova_ativa {
        if doc.interface_wan.is_empty() {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "interface_wan é obrigatória para armar a cadeia de prova de acesso.",
            )
            .com_regra("C11-19.2"));
        }
        let token_ct = prova.token_ct & CT_MARK_MASCARA_PROVA;
        if token_ct == 0 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "token_ct deve ter identificador não-zero nos bits 16..31.",
            )
            .com_regra("C11-19.2"));
        }
        let timeout_s = u32::from(prova.prazo_reversao_s);

        // (a) `ct state new` na WAN mirando a porta de emergência alvo -> marca bits 16..31 preservando 0..15.
        cmds.push(cmd_add_regra(
            "prova",
            vec![
                match_iifname(&doc.interface_wan),
                match_porta(
                    ProtocoloPorta::Tcp,
                    doc.porta_emergencia,
                    doc.porta_emergencia,
                ),
                match_ct_state_new(),
                ExprNft::Mangle {
                    mangle: MangleNft {
                        key: TermoNft::Ct {
                            ct: ChaveSimplesNft { key: "mark" },
                        },
                        value: TermoNft::BitOr {
                            args: (
                                Box::new(TermoNft::BitAnd {
                                    args: (
                                        Box::new(TermoNft::Ct {
                                            ct: ChaveSimplesNft { key: "mark" },
                                        }),
                                        ValorBitNft::U32(CT_MARK_MASCARA_BANDA),
                                    ),
                                }),
                                token_ct,
                            ),
                        },
                    },
                },
            ],
            Some("orq:prova_marcar_nova".to_owned()),
        ));

        // (b) `ct state established` + `(ct mark & 0xffff0000) == token_ct` -> grava em `prova_v4` e `prova_v6` (`/64`).
        let match_mark = ExprNft::Match {
            match_expr: MatchNft {
                op: "==",
                left: TermoNft::BitAnd {
                    args: (
                        Box::new(TermoNft::Ct {
                            ct: ChaveSimplesNft { key: "mark" },
                        }),
                        ValorBitNft::U32(CT_MARK_MASCARA_PROVA),
                    ),
                },
                right: ValorMatchNft::U32(token_ct),
            },
        };
        let match_established = ExprNft::Match {
            match_expr: MatchNft {
                op: "==",
                left: TermoNft::Ct {
                    ct: ChaveSimplesNft { key: "state" },
                },
                right: ValorMatchNft::StrRef("established"),
            },
        };

        cmds.push(cmd_add_regra(
            "prova",
            vec![
                match_iifname(&doc.interface_wan),
                match_porta(
                    ProtocoloPorta::Tcp,
                    doc.porta_emergencia,
                    doc.porta_emergencia,
                ),
                match_established.clone(),
                match_mark.clone(),
                ExprNft::SetStmt {
                    set: SetStmtNft {
                        op: "add",
                        elem: TermoElementoDinamicoNft {
                            elem: CorpoElementoDinamicoNft {
                                val: TermoNft::Payload {
                                    payload: PayloadNft {
                                        protocol: "ip",
                                        field: "saddr",
                                    },
                                },
                                timeout: timeout_s,
                            },
                        },
                        set: "@prova_v4",
                    },
                },
            ],
            Some("orq:prova_registrar_v4".to_owned()),
        ));

        cmds.push(cmd_add_regra(
            "prova",
            vec![
                match_iifname(&doc.interface_wan),
                match_porta(
                    ProtocoloPorta::Tcp,
                    doc.porta_emergencia,
                    doc.porta_emergencia,
                ),
                match_established,
                match_mark,
                ExprNft::SetStmt {
                    set: SetStmtNft {
                        op: "add",
                        elem: TermoElementoDinamicoNft {
                            elem: CorpoElementoDinamicoNft {
                                val: termo_ip6_saddr_64(),
                                timeout: timeout_s,
                            },
                        },
                        set: "@prova_v6",
                    },
                },
            ],
            Some("orq:prova_registrar_v6".to_owned()),
        ));
    }

    Ok(TransacaoNftJson { nftables: cmds })
}

/// Compila delta de bloqueios específicos/automáticos em `TransacaoNftJson` sem recarregar a tabela (`C11-22.2`).
pub fn compilar_bloqueio_delta_nft_json(
    adicionar: &[(CidrCanonico, Option<u64>)],
    remover: &[CidrCanonico],
) -> TransacaoNftJson {
    let mut cmds = Vec::new();
    let mut add_v4 = Vec::new();
    let mut add_v6 = Vec::new();
    for (cidr, prazo_s) in adicionar {
        let elem = match prazo_s {
            None => ElementoNft::Valor(valor_elemento_cidr(cidr)),
            Some(s) => ElementoNft::ComPrazo {
                elem: ElementoComPrazoNft {
                    val: valor_elemento_cidr(cidr),
                    timeout: *s,
                },
            },
        };
        match cidr.familia() {
            FamiliaIp::Ipv4 => add_v4.push(elem),
            FamiliaIp::Ipv6 => add_v6.push(elem),
        }
    }
    if !add_v4.is_empty() {
        cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
            ElementosConjuntoNft {
                family: TABELA_NFT_FAMILIA,
                table: TABELA_NFT_NOME,
                name: CONJUNTO_BLOQUEIO_V4,
                elem: add_v4,
            },
        )));
    }
    if !add_v6.is_empty() {
        cmds.push(ComandoNft::Add(ObjetoAddNft::Element(
            ElementosConjuntoNft {
                family: TABELA_NFT_FAMILIA,
                table: TABELA_NFT_NOME,
                name: CONJUNTO_BLOQUEIO_V6,
                elem: add_v6,
            },
        )));
    }

    let mut rem_v4 = Vec::new();
    let mut rem_v6 = Vec::new();
    let mut rem_auto_v4 = Vec::new();
    let mut rem_auto_v6 = Vec::new();
    for cidr in remover {
        match cidr.familia() {
            FamiliaIp::Ipv4 => {
                rem_v4.push(ElementoNft::Valor(valor_elemento_cidr(cidr)));
                if cidr.prefixo() == 32 {
                    rem_auto_v4.push(ElementoNft::Valor(ValorElementoNft::Endereco(
                        cidr.ip_rede().to_string(),
                    )));
                }
            }
            FamiliaIp::Ipv6 => {
                rem_v6.push(ElementoNft::Valor(valor_elemento_cidr(cidr)));
                if cidr.prefixo() == 64 {
                    rem_auto_v6.push(ElementoNft::Valor(ValorElementoNft::Endereco(
                        cidr.ip_rede().to_string(),
                    )));
                }
            }
        }
    }
    // Usa `destroy` (idempotente no nft 1.0.9) para não falhar com ENOENT quando o elemento já
    // venceu ou existe apenas em um dos conjuntos (`bloqueio_*` vs `bloqueio_auto_*`).
    for (name, elem) in [
        (CONJUNTO_BLOQUEIO_V4, rem_v4),
        (CONJUNTO_BLOQUEIO_V6, rem_v6),
        (CONJUNTO_BLOQUEIO_AUTO_V4, rem_auto_v4),
        (CONJUNTO_BLOQUEIO_AUTO_V6, rem_auto_v6),
    ] {
        if !elem.is_empty() {
            cmds.push(ComandoNft::Destroy(ObjetoDeleteNft::Element(
                ElementosConjuntoNft {
                    family: TABELA_NFT_FAMILIA,
                    table: TABELA_NFT_NOME,
                    name,
                    elem,
                },
            )));
        }
    }
    TransacaoNftJson { nftables: cmds }
}
