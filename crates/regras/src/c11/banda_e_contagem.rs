//! Contagem de tráfego por interface/unidade/contêiner/app/publicado/pessoa/classe,
//! cota mensal do provedor, detector de picos, controle de banda (`rede_classes`, `rede_limites`),
//! classificação preservando bits `16..31` de `ct mark` e auditoria de exposição
//! (`C11-07..C11-13`, `C11-27..C11-35`, `C11-37`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c11::firewall_e_emergencia::{
    AcaoPorta, CT_MARK_MASCARA_BANDA, CT_MARK_MASCARA_PROVA, EntradaRegraPorta, GanchoPorta,
    ModoGestaoFirewall, ProtocoloPorta, RegraPortaValidada, validar_regra_porta,
};
use crate::c11::{
    AtorRede, DISPOSITIVO_IFB_ENTRADA, ERRO_ENTRADA_INVALIDA, ERRO_GARANTIAS_ACIMA_DE_100,
    ERRO_INTERATIVO_ABAIXO_DO_PISO, ERRO_ITEM_INTERATIVO, ERRO_JANELA_INVALIDA,
    ERRO_LIMITES_MAXIMO, ERRO_RATE_LIMIT, ERRO_REQUER_PESSOA, ERRO_SOMENTE_APPS, ErroC11,
    EscopoAcessoRede, PapelContaRede, TipoAtorRede, contem_controle, mascarar_ip_conexao,
    normalizar_ip, validar_interface_rede,
};

// ── Constantes normativas (`C11-07..C11-13`, `C11-27..C11-35`) ──────────────────────────────

pub const COLETA_INTERVALO_MIN_S: u16 = 5;
pub const COLETA_INTERVALO_MAX_S: u16 = 60;
pub const COLETA_INTERVALO_PADRAO_S: u16 = 10;

pub const SALTO_SEM_LINK_MAX_KBIT: u64 = 25_000_000; // 25 Gbit/s

pub const JANELA_USO_MINUTO_MAX_S: i64 = 48 * 3_600; // 48 h
pub const JANELA_USO_HORA_MAX_S: i64 = 90 * 86_400; // 90 d
pub const JANELA_USO_DIA_MAX_S: i64 = 400 * 86_400; // 400 d

pub const CARDINALIDADE_MINUTO_MAX: usize = 64;
pub const CARDINALIDADE_HORA_DIA_MAX: usize = 512;
pub const CONSULTA_USO_LIMITE_MAX: usize = 100;
pub const LIMPEZA_LOTE_MAX_LINHAS: usize = 5_000;

pub const AO_VIVO_INTERVALO_S: u64 = 2;
pub const AO_VIVO_PARAR_APOS_S: i64 = 60;
pub const AO_VIVO_TOP_ENTIDADES: usize = 10;

pub const NO_ESTADO_MAX_INTERFACES: usize = 16;
pub const CONEXOES_MAX_LINHAS: usize = 2_000;

pub const COTA_MENSAL_MIN_BYTES: u64 = 1_073_741_824; // 1 GiB
pub const COTA_LIMITAR_MIN_KBIT: u64 = 1_000;
pub const COTA_LIMITAR_MAX_KBIT: u64 = 100_000_000;
pub const PICO_PISO_MIN_KBIT: u64 = 1_000;
pub const PICO_PISO_MAX_KBIT: u64 = 100_000_000;
pub const PICO_THROTTLE_S: i64 = 3_600; // 1 aviso/h
pub const PICO_TOP_ENTIDADES: usize = 5;

pub const LINK_MIN_KBIT: u64 = 10_000; // 10 Mbit/s
pub const LINK_MAX_KBIT: u64 = 100_000_000; // 100 Gbit/s
pub const INTERATIVO_GARANTIA_MIN_PCT: u8 = 10;
pub const INTERATIVO_PISO_PRODUTO_KBIT_PCT: u128 = 200_000; // >= 2 Mbit/s efetivos
pub const LIMITE_ITEM_MIN_KBIT: u64 = 256;
pub const LIMITE_ITEM_MAX_KBIT: u64 = 100_000_000;
pub const LIMITE_ITEM_COTA_MIN_BYTES: u64 = 104_857_600; // 100 MiB
pub const LIMITES_MAXIMO_ITENS: usize = 64;

pub const EXPOSICAO_VERIFICAR_INTERVALO_S: i64 = 60; // 1/min

// ── Contagem de tráfego (`C11-07..C11-11`, `C11-35`) ────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoEntidadeRede {
    Interface,
    Unidade,
    App,
    Publicado,
    Conteiner,
    Pessoa,
    Classe,
    Outros,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoInterfaceRede {
    Fisica,
    Laco,
    VethConteiner,
    Ponte,
    Ifb,
}

/// Decide se a interface entra no total da máquina (`C11-07.1`): exclui laço, pares virtuais
/// de contêiner, pontes e `orq-ifb0`.
pub fn interface_entra_no_total_maquina(nome: &str, tipo: TipoInterfaceRede) -> bool {
    if nome == "lo" || nome == DISPOSITIVO_IFB_ENTRADA {
        return false;
    }
    matches!(tipo, TipoInterfaceRede::Fisica)
}

/// Delta monotônico de 64 bits (`C11-08.2`): `atual < anterior => atual`.
pub const fn calcular_delta_monotonico(anterior: Option<u64>, atual: u64) -> u64 {
    match anterior {
        None => 0,
        Some(prev) => {
            if atual >= prev {
                atual - prev
            } else {
                atual
            }
        }
    }
}

/// Marco persistido da interface WAN com `boot_id` do kernel (`C11-08.3`, `TC11-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MarcoInterfaceWan {
    pub interface: String,
    pub boot_id: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub gravado_em: i64,
}

/// Valida `boot_id` (`/proc/sys/kernel/random/boot_id`, 36 caracteres ASCII UUID).
pub fn validar_boot_id(boot_id: &str) -> Result<(), ErroC11> {
    if boot_id.len() != 36 || !boot_id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "boot_id deve ter exatamente 36 caracteres hexadecimais/hífens (UUID).",
        )
        .com_regra("C11-08.3"));
    }
    Ok(())
}

/// Calcula delta da WAN após reinício do `servico` ou da máquina (`C11-08.3`, `TC11-16`):
/// mesmo `boot_id` continua do marco; `boot_id` novo (ou sem marco) começa do zero (`delta = atual`).
pub fn calcular_delta_wan_com_marco(
    marco: Option<&MarcoInterfaceWan>,
    boot_id_atual: &str,
    rx_atual: u64,
    tx_atual: u64,
) -> (u64, u64) {
    match marco {
        Some(m) if m.boot_id == boot_id_atual => (
            calcular_delta_monotonico(Some(m.rx_bytes), rx_atual),
            calcular_delta_monotonico(Some(m.tx_bytes), tx_atual),
        ),
        _ => (rx_atual, tx_atual),
    }
}

/// Contagem de contêiner com troca obrigatória de sentido RX↔TX no par veth do host (`C11-07.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContagemConteiner {
    pub rede_host: bool,
    pub bytes_entrada: Option<u64>,
    pub bytes_saida: Option<u64>,
}

/// Converte contadores do lado do host do par virtual para o ponto de vista do contêiner (`C11-07.3`):
/// o que o host recebe (`rx_no_par_host`) saiu do contêiner; o que o host envia (`tx_no_par_host`)
/// entrou no contêiner. Em `rede_host = true`, não há contagem própria.
pub const fn contagem_conteiner_do_par_host(
    rx_no_par_host: u64,
    tx_no_par_host: u64,
    rede_host: bool,
) -> ContagemConteiner {
    if rede_host {
        ContagemConteiner {
            rede_host: true,
            bytes_entrada: None,
            bytes_saida: None,
        }
    } else {
        ContagemConteiner {
            rede_host: false,
            bytes_entrada: Some(tx_no_par_host),
            bytes_saida: Some(rx_no_par_host),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultadoFiltroSalto {
    Aceito(u64),
    DescartadoSalto {
        delta_bytes: u64,
        limite_bytes: u128,
    },
}

/// Filtro de salto implausível (`C11-08.4`): descarta delta acima de `1,5 ×` velocidade declarada
/// do link no intervalo (ou `> 25 Gbit/s` sem velocidade declarada).
pub fn filtrar_salto_delta(
    delta_bytes: u64,
    intervalo_s: u64,
    link_kbit: Option<u64>,
) -> ResultadoFiltroSalto {
    let dt = u128::from(intervalo_s.max(1));
    let limite_bytes: u128 = match link_kbit {
        Some(kbit) => u128::from(kbit).saturating_mul(3_000).saturating_mul(dt) / 16,
        None => {
            u128::from(SALTO_SEM_LINK_MAX_KBIT)
                .saturating_mul(1_000)
                .saturating_mul(dt)
                / 8
        }
    };
    if u128::from(delta_bytes) > limite_bytes {
        ResultadoFiltroSalto::DescartadoSalto {
            delta_bytes,
            limite_bytes,
        }
    } else {
        ResultadoFiltroSalto::Aceito(delta_bytes)
    }
}

/// Atribuição de unidade de sistema (`C11-09.1`):
/// - `orq-app@<slug>.service` -> `App(<slug>)`
/// - `orq-motor@<usuario_so>.service` / `orq-executor@<usuario_so>.service` -> `Pessoa(<pessoa>)`
/// - Demais -> `Unidade(<nome>)` (somente administrador).
pub fn atribuir_unidade_sistema(
    unidade: &str,
    usuario_so_para_pessoa: &HashMap<String, String>,
) -> (TipoEntidadeRede, String, bool) {
    let sem_sufixo = unidade.strip_suffix(".service").unwrap_or(unidade);
    if let Some(slug) = sem_sufixo.strip_prefix("orq-app@")
        && !slug.is_empty()
    {
        return (TipoEntidadeRede::App, slug.to_owned(), true);
    }
    for prefixo in ["orq-motor@", "orq-executor@", "motor@", "executor@"] {
        if let Some(usuario_so) = sem_sufixo.strip_prefix(prefixo)
            && let Some(pessoa) = usuario_so_para_pessoa.get(usuario_so)
        {
            return (TipoEntidadeRede::Pessoa, pessoa.clone(), true);
        }
    }
    (TipoEntidadeRede::Unidade, unidade.to_owned(), true)
}

/// Atribuição de contêiner (`C11-09.1`): casa com `publicados.container_nome` -> `Publicado`,
/// senão `Conteiner` (somente administrador).
pub fn atribuir_conteiner(
    container_nome: &str,
    publicados_por_conteiner: &HashMap<String, String>,
) -> (TipoEntidadeRede, String) {
    if let Some(pub_ref) = publicados_por_conteiner.get(container_nome) {
        (TipoEntidadeRede::Publicado, pub_ref.clone())
    } else {
        (TipoEntidadeRede::Conteiner, container_nome.to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SerieUsoRede {
    pub entidade_tipo: TipoEntidadeRede,
    pub entidade_ref: String,
    pub inclui_laco: bool,
    pub pontos: Vec<(i64, u64, u64)>,
}

/// Mapa de propriedade usado para impor o isolamento estrito de membro (`C11-09.2`, `C11-09.3`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapaDonosEntidades {
    pub apps_por_dono: HashMap<String, String>,
    pub publicados_por_dono: HashMap<String, String>,
    pub unidades_por_dono: HashMap<String, String>,
}

impl MapaDonosEntidades {
    pub fn pertence_a(&self, tipo: TipoEntidadeRede, entidade_ref: &str, pessoa: &str) -> bool {
        match tipo {
            TipoEntidadeRede::Pessoa => entidade_ref.eq_ignore_ascii_case(pessoa),
            TipoEntidadeRede::App => self
                .apps_por_dono
                .get(entidade_ref)
                .is_some_and(|d| d.eq_ignore_ascii_case(pessoa)),
            TipoEntidadeRede::Publicado => self
                .publicados_por_dono
                .get(entidade_ref)
                .is_some_and(|d| d.eq_ignore_ascii_case(pessoa)),
            TipoEntidadeRede::Unidade => self
                .unidades_por_dono
                .get(entidade_ref)
                .is_some_and(|d| d.eq_ignore_ascii_case(pessoa)),
            // `Interface`, `Conteiner`, `Classe` e `Outros` nunca pertencem a membro (`C11-09.3`).
            TipoEntidadeRede::Interface
            | TipoEntidadeRede::Conteiner
            | TipoEntidadeRede::Classe
            | TipoEntidadeRede::Outros => false,
        }
    }
}

/// Filtra séries de uso respeitando `C11-05.2`, `C11-09.3` e `TC11-17`:
/// - `so_apps` -> `403 acesso.somente_apps`;
/// - `servico` -> `403`;
/// - `administrador` -> todas as séries;
/// - `usuario` (membro) -> somente entidades atribuídas a ele (nunca terceiro nem `outros`).
pub fn filtrar_uso_para_ator(
    ator: &AtorRede,
    series: Vec<SerieUsoRede>,
    donos: &MapaDonosEntidades,
) -> Result<Vec<SerieUsoRede>, ErroC11> {
    if ator.escopo_acesso == EscopoAcessoRede::SoApps {
        return Err(ErroC11::proibido(
            ERRO_SOMENTE_APPS,
            "Contas com escopo so_apps não têm acesso à leitura de uso de rede.",
        )
        .com_regra("C11-05.2"));
    }
    if ator.tipo_ator == TipoAtorRede::Servico {
        return Err(ErroC11::proibido(
            ERRO_REQUER_PESSOA,
            "Ator do tipo servico não pode consultar a rota HTTP de uso.",
        )
        .com_regra("C11-41"));
    }
    if ator.papel == PapelContaRede::Administrador {
        return Ok(series);
    }
    let filtradas = series
        .into_iter()
        .filter(|s| donos.pertence_a(s.entidade_tipo, &s.entidade_ref, &ator.pessoa))
        .collect();
    Ok(filtradas)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraoUsoRede {
    Minuto,
    Hora,
    Dia,
}

impl GraoUsoRede {
    pub const fn passo_s(self) -> i64 {
        match self {
            Self::Minuto => 60,
            Self::Hora => 3_600,
            Self::Dia => 86_400,
        }
    }

    pub const fn janela_max_s(self) -> i64 {
        match self {
            Self::Minuto => JANELA_USO_MINUTO_MAX_S,
            Self::Hora => JANELA_USO_HORA_MAX_S,
            Self::Dia => JANELA_USO_DIA_MAX_S,
        }
    }

    pub const fn max_entidades_por_balde(self) -> usize {
        match self {
            Self::Minuto => CARDINALIDADE_MINUTO_MAX,
            Self::Hora | Self::Dia => CARDINALIDADE_HORA_DIA_MAX,
        }
    }
}

/// Alinha timestamp Unix em segundos ao início do balde em UTC (`C11-10.1`).
pub fn alinhar_balde_utc(ts_s: i64, grao: GraoUsoRede) -> Result<i64, ErroC11> {
    if ts_s < 0 {
        return Err(ErroC11::entrada_invalida(
            ERRO_JANELA_INVALIDA,
            "Timestamp negativo não é aceito em baldes de tráfego.",
        )
        .com_regra("C11-10.1"));
    }
    let passo = grao.passo_s();
    Ok(ts_s - ts_s.rem_euclid(passo))
}

/// Valida parâmetros de `GET /api/v1/rede/uso` (`C11-38`: `48 h` min, `90 d` h, `400 d` d; `limite <= 100`).
pub fn validar_janela_consulta_uso(
    de: i64,
    ate: i64,
    grao: GraoUsoRede,
    limite: usize,
) -> Result<(), ErroC11> {
    if de < 0 || ate < de {
        return Err(ErroC11::entrada_invalida(
            ERRO_JANELA_INVALIDA,
            "Janela de consulta inválida (de < 0 ou ate < de).",
        )
        .com_regra("C11-38"));
    }
    let span = ate.saturating_sub(de);
    if span > grao.janela_max_s() {
        return Err(ErroC11::entrada_invalida(
            ERRO_JANELA_INVALIDA,
            "Janela solicitada excede o limite máximo para o grão informado.",
        )
        .com_regra("C11-38"));
    }
    if limite == 0 || limite > CONSULTA_USO_LIMITE_MAX {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "limite deve estar entre 1 e 100.",
        )
        .com_regra("C11-38"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AmostraBalde {
    pub entidade_tipo: TipoEntidadeRede,
    pub entidade_ref: String,
    pub bytes_entrada: u64,
    pub bytes_saida: u64,
    pub inclui_laco: bool,
}

/// Aplica teto de cardinalidade por balde (`C11-10.2`, `TC11-18`):
/// preserva a interface WAN, mantém no máximo `64` (minuto) ou `512` (hora/dia) entidades de maior
/// tráfego e agrega o excedente numa única linha `outros`.
pub fn aplicar_cardinalidade_balde(
    grao: GraoUsoRede,
    interface_wan: Option<&str>,
    amostras: Vec<AmostraBalde>,
) -> Vec<AmostraBalde> {
    let mut wan_row: Option<AmostraBalde> = None;
    let mut outras_entidades: Vec<AmostraBalde> = Vec::new();
    let mut outros_ent: u64 = 0;
    let mut outros_sai: u64 = 0;
    let mut outros_laco = false;
    let mut tem_outros = false;

    for a in amostras {
        if a.entidade_tipo == TipoEntidadeRede::Outros {
            outros_ent = outros_ent.saturating_add(a.bytes_entrada);
            outros_sai = outros_sai.saturating_add(a.bytes_saida);
            outros_laco |= a.inclui_laco;
            tem_outros = true;
            continue;
        }
        if a.entidade_tipo == TipoEntidadeRede::Interface
            && interface_wan.is_some_and(|w| w == a.entidade_ref)
        {
            match &mut wan_row {
                Some(w) => {
                    w.bytes_entrada = w.bytes_entrada.saturating_add(a.bytes_entrada);
                    w.bytes_saida = w.bytes_saida.saturating_add(a.bytes_saida);
                }
                None => wan_row = Some(a),
            }
            continue;
        }
        outras_entidades.push(a);
    }

    outras_entidades.sort_by(|a, b| {
        let tot_a = u128::from(a.bytes_entrada) + u128::from(a.bytes_saida);
        let tot_b = u128::from(b.bytes_entrada) + u128::from(b.bytes_saida);
        tot_b
            .cmp(&tot_a)
            .then_with(|| a.entidade_tipo.cmp(&b.entidade_tipo))
            .then_with(|| a.entidade_ref.cmp(&b.entidade_ref))
    });

    let limite = grao.max_entidades_por_balde();
    let mut saida = Vec::with_capacity(limite.saturating_add(2));
    if let Some(w) = wan_row {
        saida.push(w);
    }

    for (idx, item) in outras_entidades.into_iter().enumerate() {
        if idx < limite {
            saida.push(item);
        } else {
            outros_ent = outros_ent.saturating_add(item.bytes_entrada);
            outros_sai = outros_sai.saturating_add(item.bytes_saida);
            outros_laco |= item.inclui_laco;
            tem_outros = true;
        }
    }

    if tem_outros {
        saida.push(AmostraBalde {
            entidade_tipo: TipoEntidadeRede::Outros,
            entidade_ref: "outros".to_owned(),
            bytes_entrada: outros_ent,
            bytes_saida: outros_sai,
            inclui_laco: outros_laco,
        });
    }

    saida
}

/// Decide se a leitura rápida de `2 s` do SSE `/ao-vivo` continua ligada (`C11-11`, fail-closed).
pub fn deve_manter_leitura_rapida_ao_vivo(
    ouvintes_ativos: usize,
    ultimo_ouvinte_saiu_em: Option<i64>,
    agora_s: i64,
) -> bool {
    if ouvintes_ativos > 0 {
        return true;
    }
    match ultimo_ouvinte_saiu_em {
        None => false,
        Some(saiu_em) => {
            // Sob recuo de relógio (`agora_s < saiu_em`), para a leitura rápida (fail-closed contra loop infinito).
            agora_s >= saiu_em && agora_s.saturating_sub(saiu_em) < AO_VIVO_PARAR_APOS_S
        }
    }
}

/// Interface reportada em `no.estado.rede` (`C11-35.1`, `EP11-06`, até `16` interfaces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct InterfaceEstadoNo {
    pub nome: String,
    pub bytes_recebidos: u64,
    pub bytes_enviados: u64,
    pub rota_padrao: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EstadoRedeNo {
    pub interfaces: Vec<InterfaceEstadoNo>,
    pub lido_em: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EntidadeInterfaceNo {
    pub entidade_tipo: TipoEntidadeRede,
    pub entidade_ref: String,
    pub bytes_recebidos: u64,
    pub bytes_enviados: u64,
    pub rota_padrao: bool,
}

/// Valida nome de interface reportado por nó externo (`no.estado.rede`, Linux/Windows/macOS,
/// `C11-35.1`), aceitando nomes como `"Ethernet 2"`, `"Wi-Fi"` ou `"en0"` sem caracteres de
/// controle e garantindo `length("no:<no_id>:<nome>") <= 160`.
fn validar_interface_no(nome: &str, no_id: &str) -> Result<String, ErroC11> {
    if nome.is_empty() || contem_controle(nome) || nome != nome.trim() {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Nome de interface de nó inválido (vazio, com caracteres de controle ou espaços nas pontas).",
        )
        .com_regra("C11-35.1"));
    }
    let entidade_ref = format!("no:{no_id}:{nome}");
    if entidade_ref.len() > 160 {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Referência de interface de nó (no:<no_id>:<interface>) excede 160 bytes.",
        )
        .com_regra("C11-35.1"));
    }
    Ok(entidade_ref)
}

/// Valida `no.estado.rede` (`<= 16` interfaces) e gera referências `no:<no_id>:<interface>` (`C11-35.1`).
pub fn validar_estado_rede_no(
    no_id: &str,
    estado: &EstadoRedeNo,
) -> Result<Vec<EntidadeInterfaceNo>, ErroC11> {
    if no_id.is_empty()
        || no_id.len() > 64
        || !no_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Identificador no_id inválido.",
        )
        .com_regra("C11-35.1"));
    }
    if estado.interfaces.len() > NO_ESTADO_MAX_INTERFACES {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "no.estado.rede aceita no máximo 16 interfaces.",
        )
        .com_regra("C11-35.1"));
    }
    let mut out = Vec::with_capacity(estado.interfaces.len());
    for iface in &estado.interfaces {
        let entidade_ref = validar_interface_no(&iface.nome, no_id)?;
        out.push(EntidadeInterfaceNo {
            entidade_tipo: TipoEntidadeRede::Interface,
            entidade_ref,
            bytes_recebidos: iface.bytes_recebidos,
            bytes_enviados: iface.bytes_enviados,
            rota_padrao: iface.rota_padrao,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConexaoBruta {
    pub proto: ProtocoloPorta,
    pub porta_local: u16,
    pub endereco_remoto: IpAddr,
    pub estado: String,
    pub dono: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConexaoPublica {
    pub proto: ProtocoloPorta,
    pub porta_local: u16,
    pub endereco_remoto: String,
    pub estado: String,
    pub dono: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaConexoes {
    pub conexoes: Vec<ConexaoPublica>,
    pub truncado: bool,
    pub registrar_auditoria_completo: bool,
}

/// Formata resposta de `GET /api/v1/rede/conexoes` (`C11-36.3`, `C11-38`):
/// mascara `/24` ou `/48` por padrão (`completo = false`), limita a `2.000` linhas e sinaliza
/// auditoria no `registro` quando `completo = true`.
pub fn formatar_conexoes_publicas(brutas: &[ConexaoBruta], completo: bool) -> RespostaConexoes {
    let truncado = brutas.len() > CONEXOES_MAX_LINHAS;
    let conexoes = brutas
        .iter()
        .take(CONEXOES_MAX_LINHAS)
        .map(|c| {
            let ip_norm = normalizar_ip(c.endereco_remoto);
            let endereco_remoto = if completo {
                ip_norm.to_string()
            } else {
                mascarar_ip_conexao(ip_norm)
            };
            ConexaoPublica {
                proto: c.proto,
                porta_local: c.porta_local,
                endereco_remoto,
                estado: c.estado.clone(),
                dono: c.dono.clone(),
            }
        })
        .collect();
    RespostaConexoes {
        conexoes,
        truncado,
        registrar_auditoria_completo: completo,
    }
}

// ── Cota mensal do provedor (`C11-12`) e Detector de Picos (`C11-13`) ────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirecaoCota {
    Saida,
    Entrada,
    Soma,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoCota {
    Avisar,
    LimitarPesado,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeveridadeAvisoRede {
    Informativo,
    Medio,
    Alto,
    Critico,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ConfigCotaMensal {
    pub cota_mensal_bytes: Option<u64>,
    pub cota_direcao: DirecaoCota,
    pub cota_dia_inicio: u8,
    pub cota_fuso: String,
    pub cota_acao: AcaoCota,
    pub cota_limitar_kbit: u64,
    pub banda_ligada: bool,
}

impl ConfigCotaMensal {
    pub fn validar(&self) -> Result<(), ErroC11> {
        if let Some(bytes) = self.cota_mensal_bytes
            && bytes < COTA_MENSAL_MIN_BYTES
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "cota_mensal_bytes deve ser >= 1 GiB (1.073.741.824 bytes).",
            )
            .com_regra("C11-12.1"));
        }
        if !(1..=28).contains(&self.cota_dia_inicio) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "cota_dia_inicio deve estar entre 1 e 28.",
            )
            .com_regra("C11-12.1"));
        }
        if self.cota_fuso.is_empty()
            || self.cota_fuso.len() > 64
            || contem_controle(&self.cota_fuso)
        {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "cota_fuso IANA inválido.",
            )
            .com_regra("C11-12.1"));
        }
        if !(COTA_LIMITAR_MIN_KBIT..=COTA_LIMITAR_MAX_KBIT).contains(&self.cota_limitar_kbit) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "cota_limitar_kbit deve estar entre 1.000 e 100.000.000 kbit/s.",
            )
            .com_regra("C11-40"));
        }
        if self.cota_acao == AcaoCota::LimitarPesado && !self.banda_ligada {
            return Err(ErroC11::conflito(
                ERRO_ENTRADA_INVALIDA,
                "cota_acao = limitar_pesado exige banda_ligada = true.",
            )
            .com_regra("C11-12.4"));
        }
        Ok(())
    }
}

/// Seleciona os bytes contabilizados na cota conforme `cota_direcao` (`C11-12.1`).
pub const fn bytes_na_direcao_cota(
    direcao: DirecaoCota,
    bytes_entrada: u64,
    bytes_saida: u64,
) -> u64 {
    match direcao {
        DirecaoCota::Saida => bytes_saida,
        DirecaoCota::Entrada => bytes_entrada,
        DirecaoCota::Soma => bytes_entrada.saturating_add(bytes_saida),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CicloCotaMensal {
    /// Identificador canônico do ciclo (ex.: `"2026-12-15"`).
    pub id_ciclo: String,
    pub inicio_em: i64,
    pub fim_em: i64,
    /// Dia corrente dentro do ciclo (`1..=31`).
    pub dia_no_ciclo: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AvisoCotaEmitido {
    pub chave_dedup: String,
    pub limiar: String,
    pub severidade: SeveridadeAvisoRede,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoAplicadaCota {
    Nenhuma,
    /// Reduz apenas o teto da classe `pesado` até o fim do ciclo; nunca toca `interativo`.
    LimitarClassePesado {
        teto_kbit: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoAvaliacaoCota {
    pub ciclo_inicio: i64,
    pub ciclo_fim: i64,
    pub usado_bytes: u64,
    pub limite_bytes: u64,
    pub pct: f64,
    pub projecao_ciclo_bytes: u64,
    pub projecao_7d_bytes: u64,
    pub novos_avisos: Vec<AvisoCotaEmitido>,
    pub acao_aplicada: AcaoAplicadaCota,
}

/// Avalia cota mensal (`C11-12`, `TC11-19`):
/// - projeção pelo ritmo médio do ciclo e pelos últimos `7 dias`;
/// - deduplicação `rede.cota:<ciclo>:<limiar>` em `70`, `85`, `95`, `100` e `projecao_7d` (< dia 20);
/// - ação `limitar_pesado` reduz apenas a classe `pesado` e nunca toca `interativo`.
#[allow(clippy::too_many_arguments)]
pub fn avaliar_cota_mensal(
    cfg: &ConfigCotaMensal,
    ciclo: &CicloCotaMensal,
    agora_s: i64,
    consumo_ciclo_bytes: u64,
    consumo_ultimos_7d_bytes: u64,
    janela_7d_efetiva_s: i64,
    avisos_ja_emitidos: &BTreeSet<String>,
) -> Result<Option<ResultadoAvaliacaoCota>, ErroC11> {
    cfg.validar()?;
    let Some(limite_bytes) = cfg.cota_mensal_bytes else {
        return Ok(None);
    };
    if ciclo.fim_em <= ciclo.inicio_em {
        return Err(ErroC11::entrada_invalida(
            ERRO_JANELA_INVALIDA,
            "Ciclo de cota inválido (fim_em <= inicio_em).",
        )
        .com_regra("C11-12.2"));
    }

    let duracao_ciclo_s = u128::from(ciclo.fim_em.abs_diff(ciclo.inicio_em));
    // Fail-closed sob recuo de relógio (`agora_s < inicio_em`) -> decorrido = 0
    let decorrido_s = if agora_s <= ciclo.inicio_em {
        0u128
    } else if agora_s >= ciclo.fim_em {
        duracao_ciclo_s
    } else {
        u128::from(agora_s.abs_diff(ciclo.inicio_em))
    };
    let restante_s = duracao_ciclo_s.saturating_sub(decorrido_s);

    let projecao_ciclo_bytes: u64 = u128::from(consumo_ciclo_bytes)
        .saturating_mul(duracao_ciclo_s)
        .checked_div(decorrido_s)
        .map_or(consumo_ciclo_bytes, |proj| {
            u64::try_from(proj).unwrap_or(u64::MAX)
        });

    let janela_7d_s = u128::try_from(janela_7d_efetiva_s.max(0)).unwrap_or(0);
    let projecao_7d_bytes: u64 = u128::from(consumo_ultimos_7d_bytes)
        .saturating_mul(restante_s)
        .checked_div(janela_7d_s)
        .map_or(consumo_ciclo_bytes, |adicional| {
            let total = u128::from(consumo_ciclo_bytes).saturating_add(adicional);
            u64::try_from(total).unwrap_or(u64::MAX)
        });

    let pct = (consumo_ciclo_bytes as f64 / limite_bytes as f64) * 100.0;

    let mut novos_avisos = Vec::new();
    for (limiar_pct, rotulo, sev) in [
        (70u128, "70", SeveridadeAvisoRede::Informativo),
        (85u128, "85", SeveridadeAvisoRede::Alto),
        (95u128, "95", SeveridadeAvisoRede::Alto),
        (100u128, "100", SeveridadeAvisoRede::Alto),
    ] {
        // Exato sem perda de ponto flutuante: consumo * 100 >= limite * limiar_pct
        if u128::from(consumo_ciclo_bytes).saturating_mul(100)
            >= u128::from(limite_bytes).saturating_mul(limiar_pct)
        {
            let chave = format!("rede.cota:{}:{rotulo}", ciclo.id_ciclo);
            if !avisos_ja_emitidos.contains(&chave) {
                novos_avisos.push(AvisoCotaEmitido {
                    chave_dedup: chave,
                    limiar: rotulo.to_owned(),
                    severidade: sev,
                });
            }
        }
    }

    if projecao_7d_bytes > limite_bytes && ciclo.dia_no_ciclo < 20 {
        let chave = format!("rede.cota:{}:projecao_7d", ciclo.id_ciclo);
        if !avisos_ja_emitidos.contains(&chave) {
            novos_avisos.push(AvisoCotaEmitido {
                chave_dedup: chave,
                limiar: "projecao_7d".to_owned(),
                severidade: SeveridadeAvisoRede::Alto,
            });
        }
    }

    let acao_aplicada =
        if consumo_ciclo_bytes >= limite_bytes && cfg.cota_acao == AcaoCota::LimitarPesado {
            AcaoAplicadaCota::LimitarClassePesado {
                teto_kbit: cfg.cota_limitar_kbit,
            }
        } else {
            AcaoAplicadaCota::Nenhuma
        };

    Ok(Some(ResultadoAvaliacaoCota {
        ciclo_inicio: ciclo.inicio_em,
        ciclo_fim: ciclo.fim_em,
        usado_bytes: consumo_ciclo_bytes,
        limite_bytes,
        pct,
        projecao_ciclo_bytes,
        projecao_7d_bytes,
        novos_avisos,
        acao_aplicada,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CrescimentoEntidade {
    pub entidade_tipo: TipoEntidadeRede,
    pub entidade_ref: String,
    pub crescimento_kbit: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AvisoPicoWan {
    pub media_5min_kbit: u64,
    pub mediana_7d_kbit: u64,
    pub limiar_kbit: u64,
    pub top_entidades: Vec<CrescimentoEntidade>,
    pub severidade: SeveridadeAvisoRede,
}

/// Calcula mediana inteira de uma fatia de amostras.
pub fn mediana_u64(valores: &[u64]) -> u64 {
    if valores.is_empty() {
        return 0;
    }
    let mut ord = valores.to_vec();
    ord.sort_unstable();
    let meio = ord.len() / 2;
    if !ord.len().is_multiple_of(2) {
        ord[meio]
    } else {
        ord[meio - 1].midpoint(ord[meio])
    }
}

/// Detector de picos na WAN (`C11-13`, `TC11-20`):
/// `media_5min_kbit > max(3 × mediana_7d, pico_piso_kbit)` com top `5` entidades e throttle `1/h`
/// (fail-closed sob recuo de relógio).
pub fn avaliar_pico_wan(
    media_5min_kbit: u64,
    historico_mesmo_horario_7d_kbit: &[u64],
    pico_piso_kbit: u64,
    crescimentos: &[CrescimentoEntidade],
    ultimo_aviso_em: Option<i64>,
    agora_s: i64,
) -> Option<AvisoPicoWan> {
    if let Some(prev) = ultimo_aviso_em
        && (agora_s < prev || agora_s.saturating_sub(prev) < PICO_THROTTLE_S)
    {
        return None;
    }
    let mediana_7d_kbit = mediana_u64(historico_mesmo_horario_7d_kbit);
    let limiar_kbit = mediana_7d_kbit.saturating_mul(3).max(pico_piso_kbit);
    if media_5min_kbit <= limiar_kbit {
        return None;
    }

    let mut top = crescimentos.to_vec();
    top.sort_by(|a, b| {
        b.crescimento_kbit
            .cmp(&a.crescimento_kbit)
            .then_with(|| a.entidade_tipo.cmp(&b.entidade_tipo))
            .then_with(|| a.entidade_ref.cmp(&b.entidade_ref))
    });
    top.truncate(PICO_TOP_ENTIDADES);

    Some(AvisoPicoWan {
        media_5min_kbit,
        mediana_7d_kbit,
        limiar_kbit,
        top_entidades: top,
        severidade: SeveridadeAvisoRede::Medio,
    })
}

// ── Banda, Classes Fixas, Limites por Item e `ct mark` (`C11-27..C11-31`) ───────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClasseBanda {
    Interativo,
    Servicos,
    Agentes,
    Outros,
    Pesado,
}

impl ClasseBanda {
    /// Identificador estável gravado nos bits `0..15` de `ct mark` (`C11-29`).
    pub const fn codigo_ct_mark(self) -> u16 {
        match self {
            Self::Interativo => 0x0010,
            Self::Servicos => 0x0020,
            Self::Agentes => 0x0030,
            Self::Outros => 0x0040,
            Self::Pesado => 0x0050,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ConfigClasseBanda {
    pub classe: ClasseBanda,
    pub garantia_pct: u8,
    pub teto_pct: u8,
    pub prioridade: u8,
}

/// Semente normativa das 5 classes fixas (`C11-28`, `C11-40`: `interativo = 20%`, `outros = 15%`,
/// soma = `100%`, garantindo `>= 2 Mbit/s` já no menor link de `10 Mbit/s`).
pub const fn classes_banda_semente() -> [ConfigClasseBanda; 5] {
    [
        ConfigClasseBanda {
            classe: ClasseBanda::Interativo,
            garantia_pct: 20,
            teto_pct: 100,
            prioridade: 0,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Servicos,
            garantia_pct: 30,
            teto_pct: 100,
            prioridade: 2,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Agentes,
            garantia_pct: 25,
            teto_pct: 100,
            prioridade: 3,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Outros,
            garantia_pct: 15,
            teto_pct: 100,
            prioridade: 4,
        },
        ConfigClasseBanda {
            classe: ClasseBanda::Pesado,
            garantia_pct: 10,
            teto_pct: 60,
            prioridade: 6,
        },
    ]
}

/// Valida configuração de banda e classes (`C11-27`, `C11-28`, `C11-31`, `TC11-25`).
pub fn validar_config_banda_e_classes(
    banda_ligada: bool,
    interface_wan: &str,
    link_subida_kbit: Option<u64>,
    link_descida_kbit: Option<u64>,
    classes: &[ConfigClasseBanda],
) -> Result<(), ErroC11> {
    if classes.len() != 5 {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Devem existir exatamente as 5 classes fixas de banda.",
        )
        .com_regra("C11-28"));
    }

    let mut vistas = BTreeSet::new();
    let mut soma_garantias: u16 = 0;
    let mut garantia_interativo: Option<u8> = None;

    for c in classes {
        if !vistas.insert(c.classe) {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Classe de banda duplicada.",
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
                "garantia_pct (1..=90), teto_pct (5..=100, >= garantia) ou prioridade (0..=7) inválidos.",
            )
            .com_regra("C11-28"));
        }
        if c.classe == ClasseBanda::Interativo {
            if c.garantia_pct < INTERATIVO_GARANTIA_MIN_PCT
                || c.teto_pct != 100
                || c.prioridade != 0
            {
                return Err(ErroC11::conflito(
                    ERRO_INTERATIVO_ABAIXO_DO_PISO,
                    "Classe interativo exige garantia >= 10%, teto = 100% e prioridade = 0.",
                )
                .com_regra("C11-28"));
            }
            garantia_interativo = Some(c.garantia_pct);
        } else if c.prioridade == 0 {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Prioridade 0 é exclusiva da classe interativo.",
            )
            .com_regra("C11-28"));
        }
        soma_garantias = soma_garantias.saturating_add(u16::from(c.garantia_pct));
    }

    if soma_garantias > 100 {
        return Err(ErroC11::entrada_invalida(
            ERRO_GARANTIAS_ACIMA_DE_100,
            "Soma das garantias percentuais das classes excede 100%.",
        )
        .com_regra("C11-28"));
    }

    if let Some(sub) = link_subida_kbit
        && !(LINK_MIN_KBIT..=LINK_MAX_KBIT).contains(&sub)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "link_subida_kbit deve estar entre 10.000 e 100.000.000 kbit/s.",
        )
        .com_regra("C11-27"));
    }
    if let Some(desc) = link_descida_kbit
        && !(LINK_MIN_KBIT..=LINK_MAX_KBIT).contains(&desc)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "link_descida_kbit deve estar entre 10.000 e 100.000.000 kbit/s.",
        )
        .com_regra("C11-27"));
    }

    if banda_ligada {
        validar_interface_rede(interface_wan)?;
        let (Some(subida), Some(descida)) = (link_subida_kbit, link_descida_kbit) else {
            return Err(ErroC11::entrada_invalida(
                ERRO_ENTRADA_INVALIDA,
                "Banda ligada exige link_subida_kbit e link_descida_kbit.",
            )
            .com_regra("C11-27"));
        };
        let g = u128::from(garantia_interativo.unwrap_or(0));
        if u128::from(subida).saturating_mul(g) < INTERATIVO_PISO_PRODUTO_KBIT_PCT
            || u128::from(descida).saturating_mul(g) < INTERATIVO_PISO_PRODUTO_KBIT_PCT
        {
            return Err(ErroC11::conflito(
                ERRO_INTERATIVO_ABAIXO_DO_PISO,
                "Garantia efetiva de interativo abaixo de 2 Mbit/s (link_*_kbit * garantia_pct < 200.000).",
            )
            .com_regra("C11-31"));
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlvoLimiteTipo {
    App,
    Publicado,
    Conteiner,
    Unidade,
    Pessoa,
    PortaLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcaoCotaItem {
    Avisar,
    Limitar,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EntradaLimiteItem {
    pub alvo_tipo: AlvoLimiteTipo,
    pub alvo_ref: String,
    pub classe: ClasseBanda,
    #[serde(default)]
    pub teto_saida_kbit: Option<u64>,
    #[serde(default)]
    pub teto_entrada_kbit: Option<u64>,
    #[serde(default)]
    pub cota_mensal_bytes: Option<u64>,
    #[serde(default = "acao_cota_item_padrao")]
    pub cota_acao: AcaoCotaItem,
    #[serde(default)]
    pub cota_limitar_kbit: Option<u64>,
}

const fn acao_cota_item_padrao() -> AcaoCotaItem {
    AcaoCotaItem::Avisar
}

/// Referências que pertencem à classe `interativo` e não podem ser alvos de `rede_limites` (`C11-30`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextoAlvosInterativos {
    pub porta_emergencia: u16,
    pub unidade_tunel_borda: Option<String>,
    pub unidade_servico: String,
    pub unidades_nos: Vec<String>,
    pub portas_nos: Vec<u16>,
}

/// Valida formato `tcp:<1..=65535>` ou `udp:<1..=65535>` para `alvo_tipo == porta_local`.
pub fn parse_porta_local_ref(alvo_ref: &str) -> Result<(ProtocoloPorta, u16), ErroC11> {
    let (proto, resto) = if let Some(r) = alvo_ref.strip_prefix("tcp:") {
        (ProtocoloPorta::Tcp, r)
    } else if let Some(r) = alvo_ref.strip_prefix("udp:") {
        (ProtocoloPorta::Udp, r)
    } else {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "porta_local deve seguir o formato tcp:<porta> ou udp:<porta>.",
        )
        .com_regra("C11-40"));
    };
    if resto.is_empty() || resto.starts_with('0') || !resto.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Número de porta inválido em porta_local.",
        )
        .com_regra("C11-40"));
    }
    let porta: u16 = resto.parse().map_err(|_| {
        ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Número de porta fora de 1..=65535 em porta_local.",
        )
        .com_regra("C11-40")
    })?;
    if porta == 0 {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "Número de porta deve ser >= 1.",
        )
        .com_regra("C11-40"));
    }
    Ok((proto, porta))
}

/// Valida criação ou alteração de item em `rede_limites` (`C11-30`, `C11-31`, `C11-37.7`, `TC11-28`).
pub fn validar_limite_item(
    entrada: &EntradaLimiteItem,
    total_existente: usize,
    eh_insercao: bool,
    ctx_interativo: &ContextoAlvosInterativos,
) -> Result<(), ErroC11> {
    if eh_insercao && total_existente >= LIMITES_MAXIMO_ITENS {
        return Err(ErroC11::conflito(
            ERRO_LIMITES_MAXIMO,
            "Teto de 64 itens em rede_limites atingido.",
        )
        .com_regra("C11-30"));
    }
    if entrada.classe == ClasseBanda::Interativo {
        return Err(ErroC11::conflito(
            ERRO_ITEM_INTERATIVO,
            "A classe interativo não aceita itens de limite.",
        )
        .com_regra("C11-30"));
    }
    if entrada.alvo_ref.is_empty()
        || entrada.alvo_ref.len() > 128
        || !entrada
            .alvo_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'-'))
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "alvo_ref inválido (1..=128 caracteres [a-zA-Z0-9@._:-]).",
        )
        .com_regra("C11-40"));
    }

    match entrada.alvo_tipo {
        AlvoLimiteTipo::PortaLocal => {
            let (proto, porta) = parse_porta_local_ref(&entrada.alvo_ref)?;
            if proto == ProtocoloPorta::Tcp
                && (porta == ctx_interativo.porta_emergencia
                    || ctx_interativo.portas_nos.contains(&porta))
            {
                return Err(ErroC11::conflito(
                    ERRO_ITEM_INTERATIVO,
                    "Não é permitido limitar a porta de emergência nem portas de nós.",
                )
                .com_regra("C11-30"));
            }
        }
        AlvoLimiteTipo::Unidade => {
            let eh_interativa = entrada.alvo_ref == ctx_interativo.unidade_servico
                || ctx_interativo
                    .unidade_tunel_borda
                    .as_deref()
                    .is_some_and(|t| t == entrada.alvo_ref)
                || ctx_interativo
                    .unidades_nos
                    .iter()
                    .any(|n| n == &entrada.alvo_ref);
            if eh_interativa {
                return Err(ErroC11::conflito(
                    ERRO_ITEM_INTERATIVO,
                    "Não é permitido limitar unidade da classe interativo (túnel, servico ou nós).",
                )
                .com_regra("C11-30"));
            }
        }
        _ => {}
    }

    if let Some(k) = entrada.teto_saida_kbit
        && !(LIMITE_ITEM_MIN_KBIT..=LIMITE_ITEM_MAX_KBIT).contains(&k)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "teto_saida_kbit deve estar entre 256 e 100.000.000 kbit/s.",
        )
        .com_regra("C11-31"));
    }
    if let Some(k) = entrada.teto_entrada_kbit
        && !(LIMITE_ITEM_MIN_KBIT..=LIMITE_ITEM_MAX_KBIT).contains(&k)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "teto_entrada_kbit deve estar entre 256 e 100.000.000 kbit/s.",
        )
        .com_regra("C11-31"));
    }
    if let Some(b) = entrada.cota_mensal_bytes
        && b < LIMITE_ITEM_COTA_MIN_BYTES
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "cota_mensal_bytes do item deve ser >= 100 MiB.",
        )
        .com_regra("C11-40"));
    }
    if let Some(k) = entrada.cota_limitar_kbit
        && !(LIMITE_ITEM_MIN_KBIT..=LIMITE_ITEM_MAX_KBIT).contains(&k)
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "cota_limitar_kbit deve estar entre 256 e 100.000.000 kbit/s.",
        )
        .com_regra("C11-40"));
    }
    if entrada.cota_acao == AcaoCotaItem::Limitar
        && (entrada.cota_mensal_bytes.is_none() || entrada.cota_limitar_kbit.is_none())
    {
        return Err(ErroC11::entrada_invalida(
            ERRO_ENTRADA_INVALIDA,
            "cota_acao = limitar exige cota_mensal_bytes e cota_limitar_kbit.",
        )
        .com_regra("C11-40"));
    }

    Ok(())
}

/// Origem de decisão de classificação de banda (`C11-29`: `item > unidade > tipo > outros`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemClassificacaoBanda {
    Item,
    Unidade,
    PadraoTipo,
    Outros,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxoSaidaCandidato {
    pub alvo_item: Option<(AlvoLimiteTipo, String)>,
    pub unidade: Option<String>,
    pub tipo_entidade: Option<TipoEntidadeRede>,
    pub eh_interativo_nativo: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultadoClassificacaoBanda {
    pub classe: ClasseBanda,
    pub origem: OrigemClassificacaoBanda,
    pub codigo_ct_mark: u16,
}

/// Classifica tráfego de saída pela ordem estrita `item > unidade > tipo > outros` (`C11-29`).
pub fn classificar_trafego_saida(
    candidato: &FluxoSaidaCandidato,
    limites_por_item: &BTreeMap<(AlvoLimiteTipo, String), ClasseBanda>,
    classes_por_unidade: &BTreeMap<String, ClasseBanda>,
    padrao_por_tipo: &BTreeMap<TipoEntidadeRede, ClasseBanda>,
) -> ResultadoClassificacaoBanda {
    if candidato.eh_interativo_nativo {
        let classe = ClasseBanda::Interativo;
        return ResultadoClassificacaoBanda {
            classe,
            origem: OrigemClassificacaoBanda::PadraoTipo,
            codigo_ct_mark: classe.codigo_ct_mark(),
        };
    }
    if let Some(chave) = &candidato.alvo_item
        && let Some(&classe) = limites_por_item.get(chave)
    {
        return ResultadoClassificacaoBanda {
            classe,
            origem: OrigemClassificacaoBanda::Item,
            codigo_ct_mark: classe.codigo_ct_mark(),
        };
    }
    if let Some(unidade) = &candidato.unidade
        && let Some(&classe) = classes_por_unidade.get(unidade)
    {
        return ResultadoClassificacaoBanda {
            classe,
            origem: OrigemClassificacaoBanda::Unidade,
            codigo_ct_mark: classe.codigo_ct_mark(),
        };
    }
    if let Some(tipo) = candidato.tipo_entidade
        && let Some(&classe) = padrao_por_tipo.get(&tipo)
    {
        return ResultadoClassificacaoBanda {
            classe,
            origem: OrigemClassificacaoBanda::PadraoTipo,
            codigo_ct_mark: classe.codigo_ct_mark(),
        };
    }
    let classe = ClasseBanda::Outros;
    ResultadoClassificacaoBanda {
        classe,
        origem: OrigemClassificacaoBanda::Outros,
        codigo_ct_mark: classe.codigo_ct_mark(),
    }
}

/// Grava o código de classe nos bits `0..15` de `ct mark` preservando os bits `16..31`
/// reservados à prova de acesso (`C11-19.2`, `C11-29`).
pub const fn gravar_banda_em_ct_mark(mark_atual: u32, codigo_classe: u16) -> u32 {
    (mark_atual & CT_MARK_MASCARA_PROVA) | (codigo_classe as u32 & CT_MARK_MASCARA_BANDA)
}

/// Lê o código de classe gravado nos bits `0..15` de `ct mark` (`C11-29`).
pub const fn ler_banda_de_ct_mark(mark: u32) -> u16 {
    (mark & CT_MARK_MASCARA_BANDA) as u16
}

// ── Auditoria de Exposição (`C11-32..C11-34`) ───────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SituacaoExposicao {
    Exposto,
    ExpostoPorConteiner,
    Filtrado,
    SoLaco,
}

impl SituacaoExposicao {
    pub const fn eh_critica(self) -> bool {
        matches!(self, Self::Exposto | Self::ExpostoPorConteiner)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SoqueteExposicaoObservado {
    pub proto: ProtocoloPorta,
    pub endereco_escuta: IpAddr,
    pub porta: u16,
    pub dono: String,
    pub publicado_por_conteiner: bool,
    pub udp_cliente_sem_porta_fixa: bool,
}

/// Classifica um soquete escutando (`C11-32.1`, `C11-32.2`, `TC11-29`):
/// - laço (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`) -> `SoLaco`;
/// - porta publicada por contêiner fora do laço -> `ExpostoPorConteiner` MESMO com firewall de host
///   negando entrada (DNAT desvia do gancho `input`); só vira `Filtrado` quando fechada `antes_do_nat`;
/// - soquete UDP de cliente sem porta fixa ou barrado pelo firewall -> `Filtrado`;
/// - demais -> `Exposto`.
pub fn classificar_soquete_exposicao(
    soquete: &SoqueteExposicaoObservado,
    firewall_host_bloqueia_entrada: bool,
    fechado_antes_do_nat: bool,
) -> SituacaoExposicao {
    let ip = normalizar_ip(soquete.endereco_escuta);
    if ip.is_loopback() {
        return SituacaoExposicao::SoLaco;
    }
    if soquete.publicado_por_conteiner {
        return if fechado_antes_do_nat {
            SituacaoExposicao::Filtrado
        } else {
            SituacaoExposicao::ExpostoPorConteiner
        };
    }
    if soquete.udp_cliente_sem_porta_fixa || firewall_host_bloqueia_entrada {
        SituacaoExposicao::Filtrado
    } else {
        SituacaoExposicao::Exposto
    }
}

/// Valida fechamento de exposição de contêiner via `gancho = antes_do_nat` (`C11-33`, `TC11-30`).
pub fn validar_fechamento_exposicao_conteiner(
    proto: ProtocoloPorta,
    porta_inicio: u16,
    porta_fim: Option<u16>,
    origens_permitidas: Vec<String>,
    gestao_firewall: ModoGestaoFirewall,
    porta_emergencia: u16,
    comentario: Option<String>,
) -> Result<RegraPortaValidada, ErroC11> {
    let entrada = EntradaRegraPorta {
        acao: AcaoPorta::Fechar,
        proto,
        porta_inicio,
        porta_fim,
        origens: origens_permitidas,
        gancho: Some(GanchoPorta::AntesDoNat),
        comentario,
    };
    validar_regra_porta(&entrada, gestao_firewall, porta_emergencia, false)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ItemExposicao {
    pub item_chave: String,
    pub situacao: SituacaoExposicao,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DiffExposicao {
    pub itens_novos_expostos: Vec<ItemExposicao>,
    pub chaves_dedup_avisos: Vec<String>,
}

/// Calcula exposições novas (`exposto` ou `exposto_por_conteiner` que não estavam assim na
/// auditoria anterior — `C11-34`, `C11-39.2`).
pub fn calcular_diff_exposicao(
    anterior: &[ItemExposicao],
    atual: &[ItemExposicao],
) -> DiffExposicao {
    let ja_expostos: BTreeSet<&str> = anterior
        .iter()
        .filter(|i| i.situacao.eh_critica())
        .map(|i| i.item_chave.as_str())
        .collect();

    let mut itens_novos = Vec::new();
    let mut chaves = Vec::new();
    let mut vistos = BTreeSet::new();
    for item in atual {
        if item.situacao.eh_critica()
            && !ja_expostos.contains(item.item_chave.as_str())
            && vistos.insert(item.item_chave.as_str())
        {
            chaves.push(format!("rede.exposicao:{}", item.item_chave));
            itens_novos.push(item.clone());
        }
    }

    DiffExposicao {
        itens_novos_expostos: itens_novos,
        chaves_dedup_avisos: chaves,
    }
}

/// Limitador `1/min` para `POST /api/v1/rede/exposicao/verificar` (`C11-32`, `C11-38`).
/// Relógio fail-closed: sob recuo de relógio (`agora_s < ultima_execucao_em`), recusa com `429`
/// e `retry_after_s` estritamente limitado ao teto `60 s`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ControladorTaxaExposicao {
    pub ultima_execucao_em: Option<i64>,
}

impl ControladorTaxaExposicao {
    pub fn tentar_verificar(&mut self, agora_s: i64) -> Result<(), ErroC11> {
        if let Some(ultima) = self.ultima_execucao_em {
            if agora_s < ultima {
                return Err(ErroC11::muitas_requisicoes(
                    ERRO_RATE_LIMIT,
                    "Verificação manual de exposição limitada a 1 por minuto.",
                )
                .com_regra("C11-32")
                .com_detalhes(json!({ "retry_after_s": EXPOSICAO_VERIFICAR_INTERVALO_S })));
            }
            let decorrido = agora_s.saturating_sub(ultima);
            if decorrido < EXPOSICAO_VERIFICAR_INTERVALO_S {
                let falta = (EXPOSICAO_VERIFICAR_INTERVALO_S - decorrido)
                    .clamp(1, EXPOSICAO_VERIFICAR_INTERVALO_S);
                return Err(ErroC11::muitas_requisicoes(
                    ERRO_RATE_LIMIT,
                    "Verificação manual de exposição limitada a 1 por minuto.",
                )
                .com_regra("C11-32")
                .com_detalhes(json!({ "retry_after_s": falta })));
            }
        }
        self.ultima_execucao_em = Some(agora_s);
        Ok(())
    }
}
