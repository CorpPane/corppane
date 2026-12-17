//! Resolução canônica `ip_do_cliente()` (`C3-04`), limitador de força bruta em camadas
//! (`CM-7`/`ADR-004`), cadeia fechada de autorização de 9 passos (`C3-05`), guarda `so_apps`
//! default-deny (`C3-18.1/.2` + extensão controlada `C4-12.4`) e separação estrita entre
//! `admin_nivel3` e `titular_reauth` (`C3-12`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::c3::{
    ErroC3, EscopoAcesso, EscopoAparelho, EstadoConta, PapelContaS4, TipoAtor,
    TipoDesafioConfirmacao, eh_hex_64,
};

/// Janela deslizante padrão de autenticação (15 minutos = 900 s, `C3-04.3`).
pub const JANELA_AUTH_S: i64 = 900;
/// Teto de falhas na janela de 900 s por `(pessoa, IP_chave)` (`C3-04.3`).
pub const MAX_FALHAS_PAR_PESSOA_IP: usize = 5;
/// Teto de falhas na janela de 900 s por `IP_chave` (`C3-04.3`).
pub const MAX_FALHAS_IP: usize = 30;
/// Máximo de verificações simultâneas em voo por `(pessoa, IP_chave)` (`CM-7.1`).
pub const MAX_EM_VOO_PAR: usize = 1;
/// Validade máxima (TTL) de uma reserva em voo antes de expirar automaticamente (`60 s`).
pub const TTL_RESERVA_EM_VOO_S: i64 = 60;
/// Tamanho máximo aceito para o identificador de pessoa nas tentativas de autenticação (`254 B`).
pub const MAX_PESSOA_AUTH_BYTES: usize = 254;
/// Janela de 24 horas para `primeira-entrada` por conta (`C3-04.3`).
pub const JANELA_PRIMEIRA_ENTRADA_CONTA_S: i64 = 86_400;
/// Teto de falhas em 24 h por conta em `primeira-entrada` (`C3-04.3`).
pub const MAX_FALHAS_PRIMEIRA_ENTRADA_CONTA: usize = 10;
/// Capacidade padrão do LRU segregado de pares `(pessoa, IP_chave)` (`C3-04.3`).
pub const CAPACIDADE_LRU_FALHAS_PAR_PADRAO: usize = 16_384;
/// Capacidade padrão do LRU de `IP_chave` contra flood de prefixos `/64` (`C3-04.3`).
pub const CAPACIDADE_LRU_FALHAS_IP_PADRAO: usize = 16_384;
/// Capacidade padrão do LRU separado de nomes inexistentes em `primeira-entrada`.
pub const CAPACIDADE_LRU_INEXISTENTES_PADRAO: usize = 4_096;
/// TTL máximo permitido para desafios `admin_nivel3` e `titular_reauth` (120 s, `C3-12`).
pub const TTL_MAX_DESAFIO_CONFIRMACAO_S: i64 = 120;

/// Exatamente as `20` chaves proibidas em query string (`C3-05.1.1` / `CM-18`, case-insensitive).
pub const PARAMETROS_PROIBIDOS: [&str; 20] = [
    "token",
    "access_token",
    "auth",
    "key",
    "secret",
    "senha",
    "password",
    "ticket",
    "bilhete",
    "refresh_token",
    "id_token",
    "jwt",
    "api_key",
    "apikey",
    "codigo_pareamento",
    "device_token",
    "orq_at",
    "orq_rt",
    "motor_web",
    "motor_sessao",
];

/// Cabeçalhos de resposta obrigatórios em `/api/v1/*` (`C3-05.3`).
pub const CABECALHOS_SEGURANCA_API: [(&str, &str); 2] = [
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
];

// =========================================================================
// C3-04.1 / C3-04.2 — Resolução canônica `ip_do_cliente()` e normalização IP
// =========================================================================

/// Origem física da conexão recebida pelo `servico` (`C3-04.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrigemConexao {
    /// Conexão TCP direta (inclusive loopback): ignora 100% de cabeçalhos encaminhados.
    Tcp(IpAddr),
    /// Conexão sobre soquete Unix dedicado do proxy com credencial do kernel (`SO_PEERCRED`).
    UdsProxy {
        uid_peer: u32,
        cabecalho_ip_encaminhado: Option<String>,
    },
}

/// Configuração do proxy confiável UDS e normalização IPv6 (`C3-04.1`, `C3-04.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigProxyConfiavel {
    pub uids_proxy_confiavel: Vec<u32>,
    pub uid_servico: u32,
    pub uid_ajudante: u32,
    pub uids_membros: Vec<u32>,
    /// Prefixo de agrupamento IPv6: exclusivamente `64` ou `56`.
    pub prefixo_ipv6_bits: u8,
}

impl ConfigProxyConfiavel {
    /// Valida disjunção estrita de `uids_proxy_confiavel` contra `uid_servico`, `uid_ajudante`
    /// e `uids_membros`, além do prefixo IPv6 permitido (`64` ou `56`).
    pub fn validar(&self) -> Result<(), ErroC3> {
        if self.prefixo_ipv6_bits != 64 && self.prefixo_ipv6_bits != 56 {
            return Err(ErroC3::invalido(
                "config.prefixo_ipv6_invalido",
                "Prefixo de agrupamento IPv6 deve ser 64 ou 56.",
            )
            .com_regra("C3-04.2"));
        }
        for &uid in &self.uids_proxy_confiavel {
            if uid == self.uid_servico
                || uid == self.uid_ajudante
                || self.uids_membros.contains(&uid)
            {
                return Err(ErroC3::invalido(
                    "proxy.uid_conflito_disjuncao",
                    "uids_proxy_confiavel deve ser estritamente disjunto de uid_servico, uid_ajudante e uids_membros.",
                )
                .com_regra("C3-04.1"));
            }
        }
        Ok(())
    }
}

/// Normaliza IPv4 mapeado em IPv6 (`::ffff:a.b.c.d`) para `IpAddr::V4`.
pub fn normalizar_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Função canônica única `ip_do_cliente()` (`C3-04.1`).
///
/// - Em `OrigemConexao::Tcp(ip)`: ignora 100% qualquer cabeçalho encaminhado e retorna o par TCP.
/// - Em `OrigemConexao::UdsProxy`: exige `uid_peer ∈ uids_proxy_confiavel` (após validar disjunção)
///   e parseia o endereço único encaminhado.
pub fn ip_do_cliente(
    origem: &OrigemConexao,
    config: &ConfigProxyConfiavel,
) -> Result<IpAddr, ErroC3> {
    config.validar()?;
    match origem {
        OrigemConexao::Tcp(ip_par) => Ok(normalizar_ip(*ip_par)),
        OrigemConexao::UdsProxy {
            uid_peer,
            cabecalho_ip_encaminhado,
        } => {
            if !config.uids_proxy_confiavel.contains(uid_peer) {
                return Err(ErroC3::proibido(
                    "proxy.uid_nao_autorizado",
                    "Conexão no soquete do proxy recusada: UID fora de uids_proxy_confiavel.",
                )
                .com_regra("C3-04.1"));
            }
            let Some(cru) = cabecalho_ip_encaminhado.as_deref().map(str::trim) else {
                return Err(ErroC3::invalido(
                    "proxy.ip_encaminhado_ausente",
                    "Cabeçalho de IP encaminhado ausente em conexão de proxy confiável.",
                )
                .com_regra("C3-04.1"));
            };
            if cru.is_empty() {
                return Err(ErroC3::invalido(
                    "proxy.ip_encaminhado_ausente",
                    "Cabeçalho de IP encaminhado vazio em conexão de proxy confiável.",
                )
                .com_regra("C3-04.1"));
            }
            let ip: IpAddr = cru.parse().map_err(|_| {
                ErroC3::invalido(
                    "proxy.ip_encaminhado_invalido",
                    "Endereço IP encaminhado pelo proxy confiável é inválido.",
                )
                .com_regra("C3-04.1")
            })?;
            Ok(normalizar_ip(ip))
        }
    }
}

/// Variante explícita com cabeçalhos HTTP recebidos na requisição (`C3-04.1` / `M-09`).
///
/// Em `Tcp`, **ignora 100%** `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded` e
/// `Cf-Access-Jwt-Assertion`, devolvendo sempre o `IpAddr` real do par TCP.
pub fn ip_do_cliente_com_cabecalhos(
    origem: &OrigemConexao,
    cabecalhos_http: &[(String, String)],
    config: &ConfigProxyConfiavel,
) -> Result<IpAddr, ErroC3> {
    match origem {
        OrigemConexao::Tcp(_) => {
            let _ignorado = cabecalhos_http;
            ip_do_cliente(origem, config)
        }
        OrigemConexao::UdsProxy {
            uid_peer,
            cabecalho_ip_encaminhado,
        } => {
            let mut valores_cf = cabecalhos_http
                .iter()
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("cf-connecting-ip"))
                .map(|(_, v)| v.clone());
            let primeiro = valores_cf.next();
            if valores_cf.next().is_some() {
                return Err(ErroC3::invalido(
                    "proxy.ip_encaminhado_duplicado",
                    "Cabeçalho CF-Connecting-IP duplicado é recusado.",
                )
                .com_regra("C3-04.1"));
            }
            if cabecalho_ip_encaminhado.is_some() {
                return ip_do_cliente(origem, config);
            }
            let resolvido = OrigemConexao::UdsProxy {
                uid_peer: *uid_peer,
                cabecalho_ip_encaminhado: primeiro,
            };
            ip_do_cliente(&resolvido, config)
        }
    }
}

/// Normaliza e agrupa um IP em sua chave canônica de contagem (`C3-04.2`):
/// - `::ffff:a.b.c.d` → IPv4 puro `/32`
/// - IPv4 → `<a.b.c.d>/32`
/// - IPv6 → prefixo `/64` ou `/56`
pub fn chave_ip_normalizada(ip: IpAddr, prefixo_ipv6_bits: u8) -> Result<String, ErroC3> {
    if prefixo_ipv6_bits != 64 && prefixo_ipv6_bits != 56 {
        return Err(ErroC3::invalido(
            "config.prefixo_ipv6_invalido",
            "Prefixo IPv6 deve ser 64 ou 56.",
        )
        .com_regra("C3-04.2"));
    }
    match normalizar_ip(ip) {
        IpAddr::V4(v4) => Ok(format!("{v4}/32")),
        IpAddr::V6(v6) => {
            let deslocamento = 128u32.saturating_sub(u32::from(prefixo_ipv6_bits));
            let mascara = (!0u128).checked_shl(deslocamento).unwrap_or(0);
            let rede = Ipv6Addr::from(u128::from(v6) & mascara);
            Ok(format!("{rede}/{prefixo_ipv6_bits}"))
        }
    }
}

/// Particionamento de chave de rate limit em rotas autenticadas sob CGNAT (`ADR-004 (c)`).
pub fn chave_limite_cgnat(ip_chave: &str, aparelho_id: Option<&str>) -> String {
    match aparelho_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => format!("aparelho:{ip_chave}:{id}"),
        None => format!("anon:{ip_chave}"),
    }
}

// =========================================================================
// C3-04.3 — Limitador de força bruta `LimitadorForcaBrutaAuth` (`CM-7`/`ADR-004`)
// =========================================================================

/// Fluxos que compartilham o orçamento de força bruta de 15 min (`C3-04.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FluxoAuth {
    WebEntrar,
    WebDoisPassos,
    AparelhoPrimeiraEntrada,
    AparelhoDoisPassos,
}

/// Ticket de uso único devolvido por [`LimitadorForcaBrutaAuth::reservar`] antes da verificação
/// criptográfica (não `Clone`, `#[must_use]`, com TTL de `60 s` em `em_voo`).
#[must_use = "chame registrar_sucesso, registrar_falha ou cancelar_reserva para liberar a vaga em voo"]
#[derive(Debug, PartialEq, Eq)]
pub struct ReservaAuth {
    pessoa_norm: String,
    ip_chave: String,
    fluxo: FluxoAuth,
    conta_existe: bool,
    id_reserva: u64,
    reservado_em: i64,
}

impl ReservaAuth {
    pub fn pessoa(&self) -> &str {
        &self.pessoa_norm
    }

    pub fn ip_chave(&self) -> &str {
        &self.ip_chave
    }

    pub fn fluxo(&self) -> FluxoAuth {
        self.fluxo
    }

    pub fn reservado_em(&self) -> i64 {
        self.reservado_em
    }
}

/// Entrada da reserva de tentativa de autenticação (`C3-04.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PedidoTentativaAuth<'a> {
    pub pessoa: &'a str,
    pub ip_chave: &'a str,
    pub fluxo: FluxoAuth,
    pub conta_existe: bool,
    pub tem_campo_credencial: bool,
    pub agora_s: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntradaEmVoo {
    fluxo: FluxoAuth,
    reservado_em: i64,
    id_reserva: u64,
}

/// Intervalo mínimo entre podas completas de varredura no LRU (`30 s`) para manter custo `O(1)` amortizado.
const INTERVALO_PODA_COMPLETA_LRU_S: i64 = 30;

/// Mapa de janela deslizante com remoção de chaves vazias e despejo LRU real em `O(1)` amortizado.
#[derive(Debug, Clone)]
struct MapaJanelaLru<K: Eq + Hash + Clone> {
    dados: HashMap<K, (Vec<i64>, u64)>,
    ordem: VecDeque<(K, u64)>,
    seq: u64,
    ultima_poda_s: Option<i64>,
    capacidade: usize,
}

impl<K: Eq + Hash + Clone> MapaJanelaLru<K> {
    fn novo(capacidade: usize) -> Self {
        Self {
            dados: HashMap::new(),
            ordem: VecDeque::new(),
            seq: 0,
            ultima_poda_s: None,
            capacidade: capacidade.max(1),
        }
    }

    fn proximo_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    fn len(&self) -> usize {
        self.dados.len()
    }

    /// Poda a janela de `chave`, remove a chave se ficar vazia e devolve `(qtd, retry_after_s)`.
    fn consultar_podando(&mut self, chave: &K, agora_s: i64, janela_s: i64) -> (usize, u64) {
        let mut ficou_vazia = false;
        let mut tocou = false;
        let resultado = match self.dados.get_mut(chave) {
            Some((v, _)) => {
                podar_janela(v, agora_s, janela_s);
                if v.is_empty() {
                    ficou_vazia = true;
                    (0, 1)
                } else {
                    tocou = true;
                    (v.len(), calcular_retry_after(v, agora_s, janela_s))
                }
            }
            None => (0, 1),
        };
        if ficou_vazia {
            self.dados.remove(chave);
            self.compactar_ordem_se_necessario();
        } else if tocou {
            let novo_seq = self.proximo_seq();
            if let Some((_, s)) = self.dados.get_mut(chave) {
                *s = novo_seq;
                self.ordem.push_back((chave.clone(), novo_seq));
                self.compactar_ordem_se_necessario();
            }
        }
        resultado
    }

    /// Registra uma falha sob `chave`, mantendo ordem LRU real e custo `O(1)` amortizado.
    fn registrar(&mut self, chave: K, agora_s: i64, janela_s: i64) {
        if self.dados.contains_key(&chave) {
            let novo_seq = self.proximo_seq();
            if let Some((vec, s)) = self.dados.get_mut(&chave) {
                podar_janela(vec, agora_s, janela_s);
                vec.push(agora_s);
                *s = novo_seq;
            }
            self.ordem.push_back((chave, novo_seq));
            self.compactar_ordem_se_necessario();
            return;
        }
        if self.dados.len() >= self.capacidade {
            let pode_podar = match self.ultima_poda_s {
                None => true,
                Some(ult) => {
                    agora_s >= ult && agora_s.saturating_sub(ult) >= INTERVALO_PODA_COMPLETA_LRU_S
                }
            };
            if pode_podar {
                self.podar_todas(agora_s, janela_s);
            }
        }
        self.despejar_ate_caber();
        let novo_seq = self.proximo_seq();
        self.ordem.push_back((chave.clone(), novo_seq));
        self.dados.insert(chave, (vec![agora_s], novo_seq));
        self.compactar_ordem_se_necessario();
    }

    fn remover(&mut self, chave: &K) {
        if self.dados.remove(chave).is_some() {
            self.compactar_ordem_se_necessario();
        }
    }

    fn injetar(&mut self, chave: K, timestamps: Vec<i64>) {
        if timestamps.is_empty() {
            self.remover(&chave);
            return;
        }
        if !self.dados.contains_key(&chave) {
            self.despejar_ate_caber();
        }
        let novo_seq = self.proximo_seq();
        self.ordem.push_back((chave.clone(), novo_seq));
        self.dados.insert(chave, (timestamps, novo_seq));
        self.compactar_ordem_se_necessario();
    }

    /// Despeja apenas a entrada menos recentemente usada cujo `seq` ainda corresponde ao atual.
    fn despejar_ate_caber(&mut self) {
        while self.dados.len() >= self.capacidade {
            let Some((candidata, s)) = self.ordem.pop_front() else {
                break;
            };
            if self
                .dados
                .get(&candidata)
                .is_some_and(|(_, atual)| *atual == s)
            {
                self.dados.remove(&candidata);
            }
        }
    }

    fn podar_todas(&mut self, agora_s: i64, janela_s: i64) {
        self.ultima_poda_s = Some(agora_s);
        self.dados.retain(|_, (v, _)| {
            podar_janela(v, agora_s, janela_s);
            !v.is_empty()
        });
        let dados = &self.dados;
        self.ordem
            .retain(|(k, s)| dados.get(k).is_some_and(|(_, atual)| *atual == *s));
    }

    fn compactar_ordem_se_necessario(&mut self) {
        let limite_fila = self.capacidade.saturating_mul(4).max(32);
        if self.ordem.len() <= limite_fila {
            return;
        }
        let dados = &self.dados;
        self.ordem
            .retain(|(k, s)| dados.get(k).is_some_and(|(_, atual)| *atual == *s));
    }
}

/// Limitador puro de força bruta em memória (`CM-7`, `ADR-004`, `C3-04.3`).
#[derive(Debug, Clone)]
pub struct LimitadorForcaBrutaAuth {
    proximo_id_reserva: u64,
    em_voo: HashMap<(String, String), EntradaEmVoo>,
    /// Pares `(pessoa, IP_chave)` de contas reais: LRU segregado com poda de chaves vazias.
    falhas_par_reais: MapaJanelaLru<(String, String)>,
    /// Pares `(pessoa, IP_chave)` de contas inexistentes: LRU segregado para não despejar reais.
    falhas_par_inexistentes: MapaJanelaLru<(String, String)>,
    /// Falhas por `IP_chave`: teto LRU com poda contra flood de prefixos `/64` IPv6.
    falhas_ip: MapaJanelaLru<String>,
    /// Contas reais em `primeira-entrada`: fora de LRU (imune a despejo por nomes inventados).
    falhas_primeira_entrada_reais: HashMap<String, Vec<i64>>,
    /// Nomes inexistentes em `primeira-entrada`: LRU separado com teto de memória.
    falhas_primeira_entrada_inexistentes: MapaJanelaLru<String>,
}

impl Default for LimitadorForcaBrutaAuth {
    fn default() -> Self {
        Self::novo()
    }
}

impl LimitadorForcaBrutaAuth {
    pub fn novo() -> Self {
        Self::com_capacidades(
            CAPACIDADE_LRU_FALHAS_PAR_PADRAO,
            CAPACIDADE_LRU_FALHAS_IP_PADRAO,
            CAPACIDADE_LRU_INEXISTENTES_PADRAO,
        )
    }

    pub fn com_capacidade_lru_inexistentes(capacidade: usize) -> Self {
        Self::com_capacidades(
            CAPACIDADE_LRU_FALHAS_PAR_PADRAO,
            CAPACIDADE_LRU_FALHAS_IP_PADRAO,
            capacidade,
        )
    }

    pub fn com_capacidades(
        capacidade_par: usize,
        capacidade_ip: usize,
        capacidade_inexistentes: usize,
    ) -> Self {
        Self {
            proximo_id_reserva: 1,
            em_voo: HashMap::new(),
            falhas_par_reais: MapaJanelaLru::novo(capacidade_par),
            falhas_par_inexistentes: MapaJanelaLru::novo(capacidade_par),
            falhas_ip: MapaJanelaLru::novo(capacidade_ip),
            falhas_primeira_entrada_reais: HashMap::new(),
            falhas_primeira_entrada_inexistentes: MapaJanelaLru::novo(capacidade_inexistentes),
        }
    }

    /// Expira automaticamente reservas em voo órfãs cujo TTL de `60 s` tenha vencido.
    /// Se o relógio voltar (`agora_s < reservado_em`), falha fechado mantendo a reserva ativa.
    fn expirar_reservas_orfas(&mut self, agora_s: i64) {
        self.em_voo.retain(|_, entrada| {
            entrada.reservado_em > agora_s
                || agora_s.saturating_sub(entrada.reservado_em) < TTL_RESERVA_EM_VOO_S
        });
    }

    /// Reserva vaga antes de executar verificação criptográfica (Argon2id/TOTP/recuperação).
    ///
    /// - Pedido sem campo de credencial retorna `400` imediato **sem** incrementar contadores.
    /// - Identificador de pessoa acima de `254` bytes retorna `400` imediato.
    /// - Máx. `1` em voo por `(pessoa, IP_chave)` com TTL `60 s` → `429`.
    /// - Janela deslizante `900 s`: `5` falhas por `(pessoa, IP_chave)` e `30` por `IP_chave`.
    /// - Em `AparelhoPrimeiraEntrada`: `10` falhas em `86_400 s` por conta (sem bloquear Web).
    /// - Relógio voltado falha fechado (timestamps futuros continuam ativos, `retry_after_s` clamped).
    pub fn reservar(&mut self, pedido: &PedidoTentativaAuth<'_>) -> Result<ReservaAuth, ErroC3> {
        if !pedido.tem_campo_credencial {
            return Err(ErroC3::invalido(
                "auth.credencial_ausente",
                "Campo de credencial obrigatório ausente na tentativa de autenticação.",
            )
            .com_regra("ADR-004"));
        }

        let pessoa_norm = normalizar_identificador_pessoa(pedido.pessoa);
        let ip_chave = pedido.ip_chave.trim().to_owned();
        if pessoa_norm.is_empty() || ip_chave.is_empty() {
            return Err(ErroC3::invalido(
                "auth.credencial_ausente",
                "Identificador da conta ou chave IP ausente.",
            )
            .com_regra("ADR-004"));
        }
        if pessoa_norm.len() > MAX_PESSOA_AUTH_BYTES {
            return Err(ErroC3::invalido(
                "auth.identificador_grande_demais",
                "Identificador de conta excede o limite de 254 bytes.",
            )
            .com_regra("C3-04.3"));
        }

        self.expirar_reservas_orfas(pedido.agora_s);

        let chave_par = (pessoa_norm.clone(), ip_chave.clone());

        // 1. Concorrência máxima de 1 verificação em voo por (pessoa, IP_chave)
        if self.em_voo.contains_key(&chave_par) {
            return Err(ErroC3::muitas_requisicoes(
                "auth.verificacao_em_andamento",
                "Já existe uma verificação de credencial em andamento para esta conta e origem.",
                1,
            )
            .com_regra("CM-7.1"));
        }

        // 2. Janela deslizante 900 s por (pessoa, IP_chave) (segregada reais vs inexistentes)
        let falhas_par_atual = if pedido.conta_existe {
            self.falhas_par_reais
                .consultar_podando(&chave_par, pedido.agora_s, JANELA_AUTH_S)
        } else {
            self.falhas_par_inexistentes.consultar_podando(
                &chave_par,
                pedido.agora_s,
                JANELA_AUTH_S,
            )
        };
        if falhas_par_atual.0 >= MAX_FALHAS_PAR_PESSOA_IP {
            return Err(ErroC3::muitas_requisicoes(
                "auth.muitas_tentativas",
                "Limite de tentativas excedido para esta conta nesta origem.",
                falhas_par_atual.1,
            )
            .com_regra("C3-04.3"));
        }

        // 3. Janela deslizante 900 s por IP_chave (somando verificações em voo do mesmo IP)
        let em_voo_ip = self.em_voo.keys().filter(|(_, ip)| ip == &ip_chave).count();
        let falhas_ip_atual =
            self.falhas_ip
                .consultar_podando(&ip_chave, pedido.agora_s, JANELA_AUTH_S);
        if falhas_ip_atual.0.saturating_add(em_voo_ip) >= MAX_FALHAS_IP {
            return Err(ErroC3::muitas_requisicoes(
                "auth.muitas_tentativas",
                "Limite de tentativas excedido para esta origem.",
                falhas_ip_atual.1,
            )
            .com_regra("C3-04.3"));
        }

        // 4. Teto 10 falhas / 24 h por conta exclusivamente em primeira-entrada
        if pedido.fluxo == FluxoAuth::AparelhoPrimeiraEntrada {
            let em_voo_conta_pe = self
                .em_voo
                .iter()
                .filter(|((p, _), e)| {
                    p == &pessoa_norm && e.fluxo == FluxoAuth::AparelhoPrimeiraEntrada
                })
                .count();
            let falhas_conta = if pedido.conta_existe {
                consultar_podando_mapa_simples(
                    &mut self.falhas_primeira_entrada_reais,
                    &pessoa_norm,
                    pedido.agora_s,
                    JANELA_PRIMEIRA_ENTRADA_CONTA_S,
                )
            } else {
                self.falhas_primeira_entrada_inexistentes.consultar_podando(
                    &pessoa_norm,
                    pedido.agora_s,
                    JANELA_PRIMEIRA_ENTRADA_CONTA_S,
                )
            };
            if falhas_conta.0.saturating_add(em_voo_conta_pe) >= MAX_FALHAS_PRIMEIRA_ENTRADA_CONTA {
                return Err(ErroC3::muitas_requisicoes(
                    "auth.muitas_tentativas",
                    "Limite diário de primeira entrada excedido para esta conta.",
                    falhas_conta.1,
                )
                .com_regra("C3-04.3"));
            }
        }

        let id_reserva = self.proximo_id_reserva;
        self.proximo_id_reserva = self.proximo_id_reserva.wrapping_add(1).max(1);
        self.em_voo.insert(
            chave_par,
            EntradaEmVoo {
                fluxo: pedido.fluxo,
                reservado_em: pedido.agora_s,
                id_reserva,
            },
        );
        Ok(ReservaAuth {
            pessoa_norm,
            ip_chave,
            fluxo: pedido.fluxo,
            conta_existe: pedido.conta_existe,
            id_reserva,
            reservado_em: pedido.agora_s,
        })
    }

    /// Registra falha de verificação: libera vaga em voo e contabiliza nos baldes aplicáveis.
    pub fn registrar_falha(&mut self, reserva: ReservaAuth, agora_s: i64) {
        let chave_par = (reserva.pessoa_norm.clone(), reserva.ip_chave.clone());
        self.liberar_vaga_se_correspondente(&chave_par, reserva.id_reserva);

        if reserva.conta_existe {
            self.falhas_par_reais
                .registrar(chave_par, agora_s, JANELA_AUTH_S);
        } else {
            self.falhas_par_inexistentes
                .registrar(chave_par, agora_s, JANELA_AUTH_S);
        }

        self.falhas_ip
            .registrar(reserva.ip_chave, agora_s, JANELA_AUTH_S);

        if reserva.fluxo == FluxoAuth::AparelhoPrimeiraEntrada {
            if reserva.conta_existe {
                let conta_vec = self
                    .falhas_primeira_entrada_reais
                    .entry(reserva.pessoa_norm)
                    .or_default();
                podar_janela(conta_vec, agora_s, JANELA_PRIMEIRA_ENTRADA_CONTA_S);
                conta_vec.push(agora_s);
            } else {
                self.falhas_primeira_entrada_inexistentes.registrar(
                    reserva.pessoa_norm,
                    agora_s,
                    JANELA_PRIMEIRA_ENTRADA_CONTA_S,
                );
            }
        }
    }

    /// Registra sucesso de verificação: libera vaga em voo e zera falhas de `(pessoa, IP_chave)`.
    pub fn registrar_sucesso(&mut self, reserva: ReservaAuth) {
        let chave_par = (reserva.pessoa_norm, reserva.ip_chave);
        self.liberar_vaga_se_correspondente(&chave_par, reserva.id_reserva);
        if reserva.conta_existe {
            self.falhas_par_reais.remover(&chave_par);
        } else {
            self.falhas_par_inexistentes.remover(&chave_par);
        }
    }

    /// Cancela uma reserva em caso de erro técnico interno sem incrementar lockout.
    pub fn cancelar_reserva(&mut self, reserva: ReservaAuth) {
        let chave_par = (reserva.pessoa_norm, reserva.ip_chave);
        self.liberar_vaga_se_correspondente(&chave_par, reserva.id_reserva);
    }

    fn liberar_vaga_se_correspondente(&mut self, chave_par: &(String, String), id_reserva: u64) {
        if self
            .em_voo
            .get(chave_par)
            .is_some_and(|e| e.id_reserva == id_reserva)
        {
            self.em_voo.remove(chave_par);
        }
    }

    /// Quantidade atual de falhas ativas no par `(pessoa, IP_chave)` no instante `agora_s`.
    pub fn falhas_ativas_par(&mut self, pessoa: &str, ip_chave: &str, agora_s: i64) -> usize {
        let chave = (
            normalizar_identificador_pessoa(pessoa),
            ip_chave.trim().to_owned(),
        );
        let reais = self
            .falhas_par_reais
            .consultar_podando(&chave, agora_s, JANELA_AUTH_S)
            .0;
        let inex = self
            .falhas_par_inexistentes
            .consultar_podando(&chave, agora_s, JANELA_AUTH_S)
            .0;
        reais.saturating_add(inex)
    }

    /// Quantidade atual de falhas ativas em `primeira-entrada` para uma conta real (24 h).
    pub fn falhas_ativas_primeira_entrada_real(&mut self, pessoa: &str, agora_s: i64) -> usize {
        let p = normalizar_identificador_pessoa(pessoa);
        consultar_podando_mapa_simples(
            &mut self.falhas_primeira_entrada_reais,
            &p,
            agora_s,
            JANELA_PRIMEIRA_ENTRADA_CONTA_S,
        )
        .0
    }

    /// Quantidade total de chaves atualmente armazenadas nos mapas de pares `(pessoa, IP)`.
    pub fn total_chaves_falhas_par(&self) -> usize {
        self.falhas_par_reais
            .len()
            .saturating_add(self.falhas_par_inexistentes.len())
    }

    /// Quantidade total de chaves atualmente armazenadas em `falhas_ip`.
    pub fn total_chaves_falhas_ip(&self) -> usize {
        self.falhas_ip.len()
    }

    /// Quantidade de entradas em voo atualmente ativas (após expirar órfãs no instante `agora_s`).
    pub fn total_em_voo(&mut self, agora_s: i64) -> usize {
        self.expirar_reservas_orfas(agora_s);
        self.em_voo.len()
    }

    /// Injeta timestamps diretamente no par `(pessoa, IP_chave)` (para ensaios de recuo de relógio).
    pub fn injetar_timestamps_par(&mut self, pessoa: &str, ip_chave: &str, timestamps: Vec<i64>) {
        let chave = (
            normalizar_identificador_pessoa(pessoa),
            ip_chave.trim().to_owned(),
        );
        self.falhas_par_reais.injetar(chave, timestamps);
    }
}

fn consultar_podando_mapa_simples(
    mapa: &mut HashMap<String, Vec<i64>>,
    chave: &str,
    agora_s: i64,
    janela_s: i64,
) -> (usize, u64) {
    let mut ficou_vazia = false;
    let res = match mapa.get_mut(chave) {
        Some(v) => {
            podar_janela(v, agora_s, janela_s);
            if v.is_empty() {
                ficou_vazia = true;
                (0, 1)
            } else {
                (v.len(), calcular_retry_after(v, agora_s, janela_s))
            }
        }
        None => (0, 1),
    };
    if ficou_vazia {
        mapa.remove(chave);
    }
    res
}

fn normalizar_identificador_pessoa(pessoa: &str) -> String {
    pessoa.trim().to_ascii_lowercase()
}

/// Poda timestamps expirados falhando fechado em recuo de relógio:
/// - timestamps futuros (`ts > agora_s`) **permanecem contando como ativos** (não são descartados);
/// - timestamps passados permanecem enquanto `agora_s - ts < janela_s`.
fn podar_janela(timestamps: &mut Vec<i64>, agora_s: i64, janela_s: i64) {
    timestamps.retain(|&ts| ts > agora_s || agora_s.saturating_sub(ts) < janela_s);
}

fn calcular_retry_after(timestamps: &[i64], agora_s: i64, janela_s: i64) -> u64 {
    let teto = u64::try_from(janela_s.max(1)).unwrap_or(1);
    let Some(&mais_antigo) = timestamps.iter().min() else {
        return 1;
    };
    // Quando o relógio volta (`mais_antigo > agora_s`), decorrido fica 0 -> retry_after == teto.
    let decorrido = agora_s.saturating_sub(mais_antigo).max(0);
    let restante = janela_s.saturating_sub(decorrido);
    let bruto = u64::try_from(restante.max(1)).unwrap_or(1);
    bruto.clamp(1, teto)
}

// =========================================================================
// C3-05 / C3-12 / C3-18.1/.2 (+ C4-12.4) — Cadeia fechada de autorização
// =========================================================================

/// Método HTTP da requisição avaliada pelo middleware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetodoHttp {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl MetodoHttp {
    pub const fn eh_leitura_segura(self) -> bool {
        matches!(self, Self::Get | Self::Head)
    }
}

/// Credencial apresentada na requisição HTTP/SSE/WS (`C3-05.1.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case")]
pub enum CredencialRequisicao {
    Ausente,
    CookieLegadoMotorSessao,
    CookieSessaoWeb {
        versao_seguranca: u64,
        epoca_seguranca_global: u64,
    },
    BearerDpopAparelho {
        aparelho_id: String,
        escopo: EscopoAparelho,
        dpop_valido: bool,
        versao_seguranca: u64,
        epoca_seguranca_global: u64,
        epoca_aparelhos: u64,
        revogado: bool,
    },
    TokenEstaticoConfig {
        tipo_ator: TipoAtor,
    },
    ProxyConfiavelLocal {
        assinatura_valida: bool,
        versao_seguranca: u64,
        epoca_seguranca_global: u64,
    },
}

/// Estado vigente da conta associada à credencial (`auth_contas` + instalação).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoContaAuth {
    pub pessoa: String,
    pub tipo_ator: TipoAtor,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    pub estado: EstadoConta,
    pub versao_seguranca: u64,
    pub epoca_seguranca_global: u64,
    pub epoca_aparelhos: u64,
    pub totp_ativo: bool,
    pub tem_passkey: bool,
}

/// Política de segurança global usada pelo middleware central (`C3-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoliticaAutorizacao {
    pub modo_producao: bool,
    pub epoca_seguranca_global: u64,
    pub origens_permitidas: Vec<String>,
    pub origens_nativas: Vec<String>,
    pub exigir_2fa_admin: bool,
    pub exigir_2fa_equipe: bool,
}

impl Default for PoliticaAutorizacao {
    fn default() -> Self {
        Self {
            modo_producao: true,
            epoca_seguranca_global: 1,
            origens_permitidas: Vec::new(),
            origens_nativas: Vec::new(),
            exigir_2fa_admin: true,
            exigir_2fa_equipe: false,
        }
    }
}

/// Método criptográfico usado na confirmação de desafio (`C3-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "metodo", rename_all = "snake_case")]
pub enum MetodoConfirmacao {
    Passkey {
        uv: bool,
        up: bool,
    },
    ChaveHardwareAparelho {
        presenca_usuario: bool,
        escopo_aparelho: EscopoAparelho,
    },
    SenhaETotpWeb {
        conta_tem_passkey: bool,
    },
    TotpSozinho,
    /// Nível 3 administrativo confirmado só pela sessão já autenticada, sem Passkey, para as ações
    /// que a instalação liberou em `[cadernos.c3_pessoas] nivel3_sem_passkey` (decisão do Leo na
    /// ). Quem confere a lista é o serviço, antes de montar este
    /// método; aqui ele só vale em `admin_nivel3` e nunca em `titular_reauth`.
    SessaoSemPasskeyConfig,
    /// Reautenticação do titular confirmada só pela sessão já autenticada, sem Passkey, para ações
    /// liberadas em `[cadernos.c3_pessoas] titular_sem_passkey`.
    SessaoSemPasskeyTitularConfig,
}

/// Desafio de confirmação `admin_nivel3` ou `titular_reauth` apresentado na requisição (`C3-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesafioConfirmacaoApresentado {
    pub tipo: TipoDesafioConfirmacao,
    pub pessoa_titular: String,
    pub acao_hash_sha256: String,
    pub metodo: MetodoConfirmacao,
    pub criado_em: i64,
    pub expira_em: i64,
    pub consumido: bool,
    pub em_primeiro_plano: bool,
}

/// Exigência de confirmação e papel imposta pela rota (`C3-05.1.8` / `C3-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "exigencia", rename_all = "snake_case")]
pub enum ExigenciaConfirmacao {
    Nenhuma,
    SomenteAdministrador,
    ModoSemPermissao,
    AdminNivel3 { acao_hash_esperado: String },
    TitularReauth { acao_hash_esperado: String },
}

/// Requisição tipada avaliada pela cadeia fechada de autorização de 9 passos (`C3-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequisicaoMiddleware {
    pub metodo: MetodoHttp,
    pub caminho: String,
    pub query: String,
    pub origin: Option<String>,
    pub sec_fetch_site: Option<String>,
    pub leva_cookie: bool,
    pub eh_ws_ou_sse: bool,
    pub rota_ps_a5: bool,
    pub permite_ator_servico: bool,
    pub credencial: CredencialRequisicao,
    pub conta: Option<EstadoContaAuth>,
    pub exigencia: ExigenciaConfirmacao,
    pub desafio: Option<DesafioConfirmacaoApresentado>,
    pub agora_s: i64,
    /// Slugs de apps onde a conta possui acesso ativo (`pessoas_apps_acesso`).
    pub apps_autorizados: Vec<String>,
    /// Slugs solicitados no corpo de `PUT /api/v1/apps/fixados`.
    pub apps_fixados_solicitados: Vec<String>,
    /// Campo `recurso_tipo` do corpo de `POST /api/v1/leituras`.
    pub recurso_tipo_leitura: Option<String>,
    /// Tópicos solicitados em `GET /api/v1/fluxo`.
    pub topicos_fluxo_solicitados: Vec<String>,
    /// Escopo de aparelho solicitado no pareamento (`POST /api/v1/aparelhos/parear`).
    pub escopo_pareamento_solicitado: Option<EscopoAparelho>,
    /// Resultado da etapa 9 (autorização do recurso concreto: área, app, nó ou caminho).
    pub autorizacao_recurso_ok: bool,
}

impl RequisicaoMiddleware {
    pub fn nova(metodo: MetodoHttp, caminho: impl Into<String>) -> Self {
        Self {
            metodo,
            caminho: caminho.into(),
            query: String::new(),
            origin: None,
            sec_fetch_site: None,
            leva_cookie: false,
            eh_ws_ou_sse: false,
            rota_ps_a5: false,
            permite_ator_servico: false,
            credencial: CredencialRequisicao::Ausente,
            conta: None,
            exigencia: ExigenciaConfirmacao::Nenhuma,
            desafio: None,
            agora_s: 0,
            apps_autorizados: Vec::new(),
            apps_fixados_solicitados: Vec::new(),
            recurso_tipo_leitura: None,
            topicos_fluxo_solicitados: Vec::new(),
            escopo_pareamento_solicitado: None,
            autorizacao_recurso_ok: false,
        }
    }
}

/// Decisão positiva da cadeia fechada de autorização (`C3-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisaoAutorizacao {
    pub pessoa: String,
    pub tipo_ator: TipoAtor,
    pub papel: PapelContaS4,
    pub escopo_acesso: EscopoAcesso,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtro_fluxo_so_apps: Option<Vec<String>>,
    pub permitir_cors_credentials: bool,
}

/// Confere se a query string contém qualquer uma das `20` chaves proibidas (`C3-05.1.1`).
///
/// Nunca devolve o valor do parâmetro; apenas o nome da chave canônica violada.
pub fn detectar_parametro_proibido(query: &str) -> Option<&'static str> {
    let limpa = query.strip_prefix('?').unwrap_or(query);
    if limpa.is_empty() {
        return None;
    }
    for par in limpa.split('&') {
        if par.is_empty() {
            continue;
        }
        let chave_crua = par.split_once('=').map(|(k, _)| k).unwrap_or(par).trim();
        let chave_decodificada = decodificar_percent_ascii(chave_crua);
        for &proibida in &PARAMETROS_PROIBIDOS {
            if chave_crua.eq_ignore_ascii_case(proibida)
                || chave_decodificada.eq_ignore_ascii_case(proibida)
            {
                return Some(proibida);
            }
        }
    }
    None
}

fn decodificar_percent_ascii(entrada: &str) -> String {
    let bytes = entrada.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            let b = (hi << 4) | lo;
            if b.is_ascii() {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Indica se o servidor pode emitir `Access-Control-Allow-Credentials: true` para `origin`.
///
/// Jamais retorna `true` para `origens_nativas` ou `Origin: null` (`C3-05.1.2` / `M-11`).
pub fn pode_emitir_cors_credentials(origin: Option<&str>, politica: &PoliticaAutorizacao) -> bool {
    let Some(orig) = origin.map(str::trim).filter(|o| !o.is_empty()) else {
        return false;
    };
    if orig.eq_ignore_ascii_case("null") || origem_na_lista(orig, &politica.origens_nativas) {
        return false;
    }
    origem_na_lista(orig, &politica.origens_permitidas)
}

fn origem_na_lista(origem: &str, lista: &[String]) -> bool {
    lista
        .iter()
        .any(|item| item.trim().eq_ignore_ascii_case(origem))
}

fn eh_rota_sessao_web(caminho: &str) -> bool {
    caminho == "/api/v1/sessao-web" || caminho.starts_with("/api/v1/sessao-web/")
}

/// Executa a guarda pré-autenticação de `C3-05.2`:
/// `(1) PARAMETROS_PROIBIDOS (401)` → `(2) Origin em origens_permitidas (403)`.
pub fn validar_pre_autenticacao(
    caminho: &str,
    query: &str,
    origin: Option<&str>,
    leva_cookie: bool,
    politica: &PoliticaAutorizacao,
) -> Result<(), ErroC3> {
    // 1. PARAMETROS_PROIBIDOS -> 401
    if let Some(chave) = detectar_parametro_proibido(query) {
        return Err(ErroC3::nao_autenticado(
            "auth.parametro_proibido_na_url",
            "Parâmetro sensível proibido na URL.",
        )
        .com_regra("C3-05.1.1")
        .com_detalhes(json!({ "parametro": chave })));
    }

    // 2. Origin em origens_permitidas (e fronteira nativa) -> 403
    let Some(orig) = origin.map(str::trim).filter(|o| !o.is_empty()) else {
        return Err(ErroC3::proibido(
            "auth.origem_obrigatoria",
            "Cabeçalho Origin obrigatório em rota pré-autenticação.",
        )
        .com_regra("C3-05.2"));
    };
    if orig.eq_ignore_ascii_case("null") || origem_na_lista(orig, &politica.origens_nativas) {
        let codigo = if eh_rota_sessao_web(caminho) || leva_cookie {
            "auth.superficie_nativa_cookie_proibido"
        } else {
            "auth.origem_recusada"
        };
        return Err(
            ErroC3::proibido(codigo, "Origem nativa ou nula não permitida nesta rota.")
                .com_regra("C3-05.1.2"),
        );
    }
    if !origem_na_lista(orig, &politica.origens_permitidas) {
        return Err(ErroC3::proibido(
            "auth.origem_recusada",
            "Origem HTTP não pertence às origens permitidas.",
        )
        .com_regra("C3-05.2"));
    }
    Ok(())
}

/// Avalia estritamente os **9 passos** da cadeia fechada de autorização do middleware (`C3-05.1`).
pub fn avaliar_cadeia_autorizacao(
    req: &RequisicaoMiddleware,
    politica: &PoliticaAutorizacao,
) -> Result<DecisaoAutorizacao, ErroC3> {
    // =====================================================================
    // PASSO 1 — Filtro PARAMETROS_PROIBIDOS (CM-18 -> 401)
    // =====================================================================
    if let Some(chave) = detectar_parametro_proibido(&req.query) {
        return Err(ErroC3::nao_autenticado(
            "auth.parametro_proibido_na_url",
            "Parâmetro sensível proibido na query string.",
        )
        .com_regra("C3-05.1.1")
        .com_detalhes(json!({ "parametro": chave })));
    }

    // =====================================================================
    // PASSO 2 — Fronteira superfície nativa / sessão web (CM-17, M-11 -> 403)
    // =====================================================================
    let origem_trim = req
        .origin
        .as_deref()
        .map(str::trim)
        .filter(|o| !o.is_empty());
    let origem_nativa_ou_nula = origem_trim.is_some_and(|orig| {
        orig.eq_ignore_ascii_case("null") || origem_na_lista(orig, &politica.origens_nativas)
    });
    if origem_nativa_ou_nula && (eh_rota_sessao_web(&req.caminho) || req.leva_cookie) {
        return Err(ErroC3::proibido(
            "auth.superficie_nativa_cookie_proibido",
            "Superfície nativa ou origem nula não pode acessar sessao-web nem enviar Cookie.",
        )
        .com_regra("C3-05.1.2"));
    }

    // =====================================================================
    // PASSO 3 — Autenticação e vigência de credencial (C5-04.1.1 -> 401)
    // Executa ANTES de validar Origin estranho (passo 4)!
    // =====================================================================
    let (eh_cookie_web, escopo_aparelho_cred) = validar_passo3_autenticacao(req, politica)?;
    let Some(conta) = req.conta.as_ref() else {
        return Err(ErroC3::nao_autenticado(
            "auth.nao_autenticado",
            "Credencial válida obrigatória.",
        )
        .com_regra("C3-05.1.3"));
    };

    // =====================================================================
    // PASSO 4 — Validação de Origin e Fetch Metadata (C-15, CM-17, PS-A5 -> 403)
    // =====================================================================
    validar_passo4_origin_e_fetch(req, politica, eh_cookie_web, escopo_aparelho_cred.is_some())?;

    // =====================================================================
    // PASSO 5 — Exigência de 2FA pendente (ENT-09 -> 403 auth.dois_passos_obrigatorio)
    // =====================================================================
    let requer_2fa = conta.tipo_ator == TipoAtor::Pessoa
        && ((conta.papel == PapelContaS4::Administrador && politica.exigir_2fa_admin)
            || politica.exigir_2fa_equipe);
    let sem_segundo_fator = !conta.totp_ativo && !conta.tem_passkey;
    if requer_2fa && sem_segundo_fator && !rota_permitida_com_2fa_pendente(req.metodo, &req.caminho)
    {
        return Err(ErroC3::proibido(
            "auth.dois_passos_obrigatorio",
            "Ativação de 2FA (TOTP ou Passkey) obrigatória antes de prosseguir.",
        )
        .com_regra("C3-05.1.5"));
    }

    // =====================================================================
    // PASSO 6 — Tipo de ator (S-8/S-24 -> 403)
    // =====================================================================
    if conta.tipo_ator == TipoAtor::Servico && !req.permite_ator_servico {
        return Err(ErroC3::proibido(
            "auth.tipo_ator_proibido",
            "Credencial de serviço não é permitida em rotas humanas.",
        )
        .com_regra("C3-05.1.6"));
    }

    // =====================================================================
    // PASSO 7 — Papel S-4 e guarda so_apps default-deny (W-98, C3-18.1/.2 -> 403)
    // =====================================================================
    if conta.papel == PapelContaS4::Administrador && conta.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroC3::proibido(
            "acesso.somente_apps",
            "Combinação inválida de papel administrador com escopo so_apps.",
        )
        .com_regra("C3-17.2"));
    }
    let filtro_fluxo_so_apps = if conta.escopo_acesso == EscopoAcesso::SoApps {
        validar_allowlist_so_apps(req)?
    } else {
        None
    };

    // =====================================================================
    // PASSO 8 — Escopo de aparelho (CM-13) e Nível 3 vs titular_reauth (C3-12)
    // =====================================================================
    validar_passo8_aparelho_e_confirmacao(req, conta, eh_cookie_web, escopo_aparelho_cred)?;

    // =====================================================================
    // PASSO 9 — Autorização de recurso (área / app / nó / caminho)
    // =====================================================================
    if !req.autorizacao_recurso_ok {
        return Err(ErroC3::proibido(
            "recurso.acesso_negado",
            "Acesso negado ao recurso solicitado.",
        )
        .com_regra("C3-05.1.9"));
    }

    Ok(DecisaoAutorizacao {
        pessoa: conta.pessoa.clone(),
        tipo_ator: conta.tipo_ator,
        papel: conta.papel,
        escopo_acesso: conta.escopo_acesso,
        filtro_fluxo_so_apps,
        permitir_cors_credentials: pode_emitir_cors_credentials(req.origin.as_deref(), politica),
    })
}

fn validar_passo3_autenticacao(
    req: &RequisicaoMiddleware,
    politica: &PoliticaAutorizacao,
) -> Result<(bool, Option<EscopoAparelho>), ErroC3> {
    match &req.credencial {
        CredencialRequisicao::Ausente => Err(ErroC3::nao_autenticado(
            "auth.nao_autenticado",
            "Autenticação obrigatória.",
        )
        .com_regra("C3-05.1.3")),
        CredencialRequisicao::CookieLegadoMotorSessao => Err(ErroC3::nao_autenticado(
            "auth.cookie_legado_recusado",
            "Cookie legado motor_sessao não é aceito.",
        )
        .com_regra("CM-3.2")),
        CredencialRequisicao::TokenEstaticoConfig { tipo_ator } => {
            if *tipo_ator == TipoAtor::Pessoa && politica.modo_producao {
                return Err(ErroC3::nao_autenticado(
                    "auth.token_estatico_pessoa_proibido",
                    "Token estático [[token]] de pessoa é proibido em produção.",
                )
                .com_regra("CM-3.1"));
            }
            let conta = req.conta.as_ref().ok_or_else(|| {
                ErroC3::nao_autenticado("auth.nao_autenticado", "Conta não encontrada.")
            })?;
            if conta.tipo_ator != *tipo_ator {
                return Err(ErroC3::nao_autenticado(
                    "auth.tipo_ator_divergente",
                    "Tipo de ator do token estático diverge da conta.",
                )
                .com_regra("C3-05.1.3"));
            }
            if conta.estado != EstadoConta::Ativa {
                return Err(ErroC3::nao_autenticado(
                    "auth.conta_inativa",
                    "Conta não está ativa.",
                ));
            }
            Ok((false, None))
        }
        CredencialRequisicao::CookieSessaoWeb {
            versao_seguranca,
            epoca_seguranca_global,
        } => {
            let conta = req.conta.as_ref().ok_or_else(|| {
                ErroC3::nao_autenticado("auth.nao_autenticado", "Sessão inválida.")
            })?;
            validar_vigencia_conta_e_versao(
                conta,
                politica,
                *versao_seguranca,
                *epoca_seguranca_global,
                false,
            )?;
            Ok((true, None))
        }
        CredencialRequisicao::ProxyConfiavelLocal {
            assinatura_valida,
            versao_seguranca,
            epoca_seguranca_global,
        } => {
            if !assinatura_valida {
                return Err(ErroC3::nao_autenticado(
                    "auth.proxy_local_invalido",
                    "Asserção HMAC do proxy confiável local inválida ou vencida.",
                )
                .com_regra("S-5.2"));
            }
            let conta = req.conta.as_ref().ok_or_else(|| {
                ErroC3::nao_autenticado("auth.nao_autenticado", "Conta não encontrada.")
            })?;
            validar_vigencia_conta_e_versao(
                conta,
                politica,
                *versao_seguranca,
                *epoca_seguranca_global,
                false,
            )?;
            Ok((false, None))
        }
        CredencialRequisicao::BearerDpopAparelho {
            escopo,
            dpop_valido,
            versao_seguranca,
            epoca_seguranca_global,
            epoca_aparelhos,
            revogado,
            ..
        } => {
            if !dpop_valido {
                return Err(ErroC3::nao_autenticado(
                    "auth.dpop_invalido",
                    "Prova DPoP ausente ou inválida.",
                )
                .com_regra("CM-11"));
            }
            if *revogado {
                return Err(
                    ErroC3::nao_autenticado("aparelho_revogado", "Aparelho revogado.")
                        .com_regra("C3-05.1.3"),
                );
            }
            let conta = req.conta.as_ref().ok_or_else(|| {
                ErroC3::nao_autenticado("auth.nao_autenticado", "Conta não encontrada.")
            })?;
            validar_vigencia_conta_e_versao(
                conta,
                politica,
                *versao_seguranca,
                *epoca_seguranca_global,
                true,
            )?;
            if *epoca_aparelhos != conta.epoca_aparelhos {
                return Err(ErroC3::nao_autenticado(
                    "aparelho_revogado",
                    "Época de aparelhos rotacionada; aparelho revogado.",
                )
                .com_regra("C3-05.1.3"));
            }
            Ok((false, Some(*escopo)))
        }
    }
}

fn validar_vigencia_conta_e_versao(
    conta: &EstadoContaAuth,
    politica: &PoliticaAutorizacao,
    versao_seguranca: u64,
    epoca_seguranca_global: u64,
    eh_aparelho: bool,
) -> Result<(), ErroC3> {
    let codigo_revogacao = if eh_aparelho {
        "aparelho_revogado"
    } else {
        "auth.sessao_invalidada"
    };
    if conta.estado != EstadoConta::Ativa {
        return Err(
            ErroC3::nao_autenticado(codigo_revogacao, "Conta suspensa ou pendente.")
                .com_regra("C3-05.1.3"),
        );
    }
    if versao_seguranca != conta.versao_seguranca {
        return Err(ErroC3::nao_autenticado(
            codigo_revogacao,
            "Versão de segurança da credencial divergente da conta.",
        )
        .com_regra("C3-05.1.3"));
    }
    if epoca_seguranca_global != politica.epoca_seguranca_global
        || epoca_seguranca_global != conta.epoca_seguranca_global
    {
        return Err(ErroC3::nao_autenticado(
            codigo_revogacao,
            "Época de segurança global invalidada.",
        )
        .com_regra("C3-05.1.3"));
    }
    Ok(())
}

fn validar_passo4_origin_e_fetch(
    req: &RequisicaoMiddleware,
    politica: &PoliticaAutorizacao,
    eh_cookie_web: bool,
    eh_bearer_dpop: bool,
) -> Result<(), ErroC3> {
    let mutacao_cookie = eh_cookie_web && !req.metodo.eh_leitura_segura();
    let requer_validacao = mutacao_cookie || req.eh_ws_ou_sse || req.rota_ps_a5;
    if !requer_validacao {
        return Ok(());
    }

    // Fetch Metadata (PS-A5 exige same-origin | none; cross-site sempre recusado em mutação/WS/SSE)
    if let Some(sfs) = req
        .sec_fetch_site
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let permitido = sfs.eq_ignore_ascii_case("same-origin") || sfs.eq_ignore_ascii_case("none");
        if !permitido {
            return Err(ErroC3::proibido(
                "auth.fetch_metadata_recusado",
                "Sec-Fetch-Site incompatível com política same-origin.",
            )
            .com_regra("C3-05.1.4"));
        }
    } else if req.rota_ps_a5 && req.origin.is_none() {
        return Err(ErroC3::proibido(
            "auth.fetch_metadata_recusado",
            "Rota protegida por PS-A5 exige Sec-Fetch-Site ou Origin válido.",
        )
        .com_regra("C3-05.1.4"));
    }

    let orig_opt = req
        .origin
        .as_deref()
        .map(str::trim)
        .filter(|o| !o.is_empty());
    match orig_opt {
        Some(orig) => {
            if orig.eq_ignore_ascii_case("null") {
                return Err(
                    ErroC3::proibido("auth.origem_recusada", "Origin: null recusado.")
                        .com_regra("C3-05.1.4"),
                );
            }
            let em_permitidas = origem_na_lista(orig, &politica.origens_permitidas);
            let em_nativas_valido = eh_bearer_dpop
                && !eh_rota_sessao_web(&req.caminho)
                && origem_na_lista(orig, &politica.origens_nativas);
            if !em_permitidas && !em_nativas_valido {
                return Err(ErroC3::proibido(
                    "auth.origem_recusada",
                    "Origin fora das origens permitidas.",
                )
                .com_regra("C3-05.1.4"));
            }
        }
        None => {
            // Mutação por cookie ou qualquer WS/SSE exige Origin explícito (C3-05.1.4).
            if mutacao_cookie || req.eh_ws_ou_sse {
                return Err(ErroC3::proibido(
                    "auth.origem_obrigatoria",
                    "Cabeçalho Origin obrigatório para mutação por cookie ou WS/SSE.",
                )
                .com_regra("C3-05.1.4"));
            }
        }
    }
    Ok(())
}

fn rota_permitida_com_2fa_pendente(metodo: MetodoHttp, caminho: &str) -> bool {
    if !caminho_canonico_seguro(caminho) {
        return false;
    }
    if matches!(
        (metodo, caminho),
        (MetodoHttp::Get, "/saude")
            | (MetodoHttp::Get, "/api/v1/sessao-web/atual")
            | (MetodoHttp::Post, "/api/v1/sessao-web/sair")
            | (MetodoHttp::Post, "/api/v1/aparelhos/sair")
            | (MetodoHttp::Post, "/api/v1/config/conta/dois-passos/iniciar")
            | (
                MetodoHttp::Post,
                "/api/v1/config/conta/dois-passos/confirmar"
            )
            | (
                MetodoHttp::Post,
                "/api/v1/config/conta/passkeys/registrar/iniciar"
            )
            | (
                MetodoHttp::Post,
                "/api/v1/config/conta/passkeys/registrar/concluir"
            )
            | (MetodoHttp::Post, "/api/v1/auth/titular/desafios")
    ) {
        return true;
    }
    if metodo == MetodoHttp::Get
        && caminho
            .strip_prefix("/api/v1/auth/titular/desafios/")
            .is_some_and(segmento_unico_valido)
    {
        return true;
    }
    if metodo == MetodoHttp::Post
        && caminho
            .strip_prefix("/api/v1/auth/titular/desafios/")
            .and_then(|r| r.strip_suffix("/confirmar"))
            .is_some_and(segmento_unico_valido)
    {
        return true;
    }
    false
}

/// Verifica se o caminho é estruturalmente canônico (sem traversal, barras duplas ou encoding de barra).
fn caminho_canonico_seguro(caminho: &str) -> bool {
    if !caminho.starts_with('/') || caminho.contains("//") || caminho.contains('\\') {
        return false;
    }
    let baixo = caminho.to_ascii_lowercase();
    if baixo.contains("%2f") || baixo.contains("%2e") || baixo.contains("%5c") {
        return false;
    }
    if caminho.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    !caminho.split('/').any(|seg| seg == "." || seg == "..")
}

fn segmento_unico_valido(seg: &str) -> bool {
    !seg.is_empty() && !seg.contains('/') && seg != "." && seg != ".."
}

/// Aplica a allowlist fechada `so_apps` default-deny (`C3-18.1/.2` + extensão `C4-12.4`).
///
/// Retorna `Ok(filtro_fluxo_opcional)` se permitido, ou `Err(403 acesso.somente_apps)`.
pub fn validar_allowlist_so_apps(
    req: &RequisicaoMiddleware,
) -> Result<Option<Vec<String>>, ErroC3> {
    let negar = || {
        ErroC3::proibido(
            "acesso.somente_apps",
            "Conta restrita a aplicativos autorizados (so_apps).",
        )
        .com_regra("C3-18.1")
    };

    if !caminho_canonico_seguro(&req.caminho) {
        return Err(negar());
    }

    let c = req.caminho.as_str();
    let m = req.metodo;

    // 1. Saúde e sessão web básica
    if matches!(
        (m, c),
        (MetodoHttp::Get, "/saude")
            | (MetodoHttp::Get, "/api/v1/sessao-web/atual")
            | (MetodoHttp::Post, "/api/v1/sessao-web/sair")
    ) {
        return Ok(None);
    }

    // 2. Própria conta (/api/v1/config/conta*)
    if matches!(
        (m, c),
        (MetodoHttp::Get | MetodoHttp::Patch, "/api/v1/config/conta")
            | (MetodoHttp::Post, "/api/v1/config/conta/senha")
            | (MetodoHttp::Get, "/api/v1/config/conta/sessoes")
            | (
                MetodoHttp::Post,
                "/api/v1/config/conta/dois-passos/iniciar"
                    | "/api/v1/config/conta/dois-passos/confirmar"
                    | "/api/v1/config/conta/dois-passos/desativar"
                    | "/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar"
            )
            | (MetodoHttp::Get, "/api/v1/config/conta/passkeys")
            | (
                MetodoHttp::Post,
                "/api/v1/config/conta/passkeys/registrar/iniciar"
                    | "/api/v1/config/conta/passkeys/registrar/concluir"
            )
    ) {
        return Ok(None);
    }
    if m == MetodoHttp::Delete {
        if let Some(id) = c.strip_prefix("/api/v1/config/conta/sessoes/")
            && segmento_unico_valido(id)
        {
            return Ok(None);
        }
        if let Some(id) = c.strip_prefix("/api/v1/config/conta/passkeys/")
            && segmento_unico_valido(id)
        {
            return Ok(None);
        }
    }

    // 3. Reautenticação pessoal do titular (/api/v1/auth/titular/desafios*)
    if (m == MetodoHttp::Post && c == "/api/v1/auth/titular/desafios")
        || (m == MetodoHttp::Get
            && c.strip_prefix("/api/v1/auth/titular/desafios/")
                .is_some_and(segmento_unico_valido))
        || (m == MetodoHttp::Post
            && c.strip_prefix("/api/v1/auth/titular/desafios/")
                .and_then(|r| r.strip_suffix("/confirmar"))
                .is_some_and(segmento_unico_valido))
    {
        return Ok(None);
    }

    // 4. Aparelhos próprios (nunca escopo admin)
    if matches!(
        (m, c),
        (MetodoHttp::Get, "/api/v1/aparelhos")
            | (
                MetodoHttp::Post,
                "/api/v1/aparelhos/parear/resgatar"
                    | "/api/v1/aparelhos/renovar"
                    | "/api/v1/aparelhos/sair"
                    | "/api/v1/aparelhos/revogar-todos"
            )
    ) {
        return Ok(None);
    }
    if m == MetodoHttp::Post && c == "/api/v1/aparelhos/parear" {
        if req.escopo_pareamento_solicitado == Some(EscopoAparelho::Admin) {
            return Err(negar());
        }
        return Ok(None);
    }
    if m == MetodoHttp::Post
        && let Some(id) = c
            .strip_prefix("/api/v1/aparelhos/parear/")
            .and_then(|r| r.strip_suffix("/confirmar"))
        && segmento_unico_valido(id)
    {
        if req.escopo_pareamento_solicitado == Some(EscopoAparelho::Admin) {
            return Err(negar());
        }
        return Ok(None);
    }
    if m == MetodoHttp::Post
        && let Some(id) = c
            .strip_prefix("/api/v1/aparelhos/")
            .and_then(|r| r.strip_suffix("/revogar"))
        && segmento_unico_valido(id)
    {
        return Ok(None);
    }

    // 5. Apps autorizados (C3-18.1 + extensão controlada C4-12.4)
    if m == MetodoHttp::Get && c == "/api/v1/apps" {
        return Ok(None);
    }
    if matches!(m, MetodoHttp::Get | MetodoHttp::Put) && c == "/api/v1/apps/fixados" {
        if m == MetodoHttp::Put {
            let permitidos: HashSet<&str> =
                req.apps_autorizados.iter().map(String::as_str).collect();
            for slug in &req.apps_fixados_solicitados {
                if !permitidos.contains(slug.as_str()) {
                    return Err(negar());
                }
            }
        }
        return Ok(None);
    }
    if m == MetodoHttp::Get
        && let Some(slug) = c.strip_prefix("/api/v1/apps/")
        && segmento_unico_valido(slug)
        && !matches!(slug, "manifestos" | "telas" | "fixados")
    {
        if req.apps_autorizados.iter().any(|a| a == slug) {
            return Ok(None);
        }
        return Err(negar());
    }
    if m == MetodoHttp::Post
        && let Some(slug) = c
            .strip_prefix("/api/v1/apps/")
            .and_then(|r| r.strip_suffix("/bilhete"))
        && segmento_unico_valido(slug)
    {
        if req.apps_autorizados.iter().any(|a| a == slug) {
            return Ok(None);
        }
        return Err(negar());
    }

    // 6. Avisos, push e leituras (somente recurso_tipo == "aviso")
    if matches!(
        (m, c),
        (MetodoHttp::Get, "/api/v1/por-ti/avisos")
            | (MetodoHttp::Get, "/api/v1/push/vapid")
            | (
                MetodoHttp::Post | MetodoHttp::Delete,
                "/api/v1/push/inscricoes"
            )
            | (
                MetodoHttp::Get | MetodoHttp::Put,
                "/api/v1/push/preferencias"
            )
    ) {
        return Ok(None);
    }
    if m == MetodoHttp::Get
        && (c
            .strip_prefix("/api/v1/por-ti/avisos/")
            .is_some_and(segmento_unico_valido)
            || c.strip_prefix("/api/v1/avisos/")
                .is_some_and(segmento_unico_valido))
    {
        return Ok(None);
    }
    if m == MetodoHttp::Delete
        && c.strip_prefix("/api/v1/push/inscricoes/")
            .is_some_and(segmento_unico_valido)
    {
        return Ok(None);
    }
    if m == MetodoHttp::Post && c == "/api/v1/leituras" {
        if req.recurso_tipo_leitura.as_deref() == Some("aviso") {
            return Ok(None);
        }
        return Err(negar());
    }

    // 7. Fluxo SSE restrito exclusivamente a aviso e leitura
    if m == MetodoHttp::Get && c == "/api/v1/fluxo" {
        let permitidos = ["aviso", "leitura"];
        if req
            .topicos_fluxo_solicitados
            .iter()
            .any(|t| !permitidos.contains(&t.as_str()))
        {
            return Err(negar());
        }
        return Ok(Some(vec!["aviso".to_owned(), "leitura".to_owned()]));
    }

    // Default-deny absoluto
    Err(negar())
}

fn mutacao_permitida_em_aparelho_leitura(metodo: MetodoHttp, caminho: &str) -> bool {
    match (metodo, caminho) {
        (MetodoHttp::Post, "/api/v1/aparelhos/renovar")
        | (MetodoHttp::Post, "/api/v1/aparelhos/sair")
        | (MetodoHttp::Post | MetodoHttp::Delete, "/api/v1/push/inscricoes")
        | (MetodoHttp::Post, "/api/v1/leituras") => true,
        (MetodoHttp::Delete, c) => c
            .strip_prefix("/api/v1/push/inscricoes/")
            .is_some_and(segmento_unico_valido),
        _ => false,
    }
}

fn validar_passo8_aparelho_e_confirmacao(
    req: &RequisicaoMiddleware,
    conta: &EstadoContaAuth,
    eh_cookie_web: bool,
    escopo_aparelho: Option<EscopoAparelho>,
) -> Result<(), ErroC3> {
    if let Some(escopo) = escopo_aparelho {
        if conta.papel != PapelContaS4::Administrador && escopo == EscopoAparelho::Admin {
            return Err(ErroC3::proibido(
                "auth.escopo_aparelho_invalido",
                "Conta não administrativa não pode operar aparelho em escopo admin.",
            )
            .com_regra("CM-13"));
        }
        if escopo == EscopoAparelho::Leitura
            && !req.metodo.eh_leitura_segura()
            && !mutacao_permitida_em_aparelho_leitura(req.metodo, &req.caminho)
        {
            return Err(ErroC3::proibido(
                "auth.aparelho_somente_leitura",
                "Aparelho em escopo leitura só permite leitura, SSE e manutenção fechada.",
            )
            .com_regra("C3-05.1.8"));
        }
    }

    match &req.exigencia {
        ExigenciaConfirmacao::Nenhuma => Ok(()),
        ExigenciaConfirmacao::SomenteAdministrador => {
            if conta.papel != PapelContaS4::Administrador
                || conta.escopo_acesso != EscopoAcesso::Completo
            {
                return Err(ErroC3::proibido(
                    "auth.somente_administrador",
                    "Operação restrita a administradores completos.",
                )
                .com_regra("C3-17.2"));
            }
            Ok(())
        }
        ExigenciaConfirmacao::ModoSemPermissao => {
            if let Some(escopo) = escopo_aparelho
                && escopo != EscopoAparelho::Admin
            {
                return Err(ErroC3::proibido(
                    "auth.aparelho_requer_admin",
                    "Modo sem permissão exige aparelho em escopo admin.",
                )
                .com_regra("CM-13"));
            }
            if conta.papel != PapelContaS4::Administrador {
                return Err(ErroC3::proibido(
                    "auth.somente_administrador",
                    "Modo sem permissão restrito a administradores.",
                )
                .com_regra("C3-05.1.8"));
            }
            Ok(())
        }
        ExigenciaConfirmacao::AdminNivel3 { acao_hash_esperado } => validar_confirmacao_nivel3(
            conta,
            escopo_aparelho,
            req.desafio.as_ref(),
            acao_hash_esperado,
            req.agora_s,
        ),
        ExigenciaConfirmacao::TitularReauth { acao_hash_esperado } => {
            validar_confirmacao_titular_reauth(
                conta,
                eh_cookie_web,
                escopo_aparelho,
                req.desafio.as_ref(),
                acao_hash_esperado,
                req.agora_s,
            )
        }
    }
}

/// Valida os requisitos cumulativos de **Nível 3 administrativo** (`C3-12.1` / `CM-27`).
pub fn validar_confirmacao_nivel3(
    conta: &EstadoContaAuth,
    escopo_aparelho: Option<EscopoAparelho>,
    desafio: Option<&DesafioConfirmacaoApresentado>,
    acao_hash_esperado: &str,
    agora_s: i64,
) -> Result<(), ErroC3> {
    if conta.papel != PapelContaS4::Administrador
        || conta.escopo_acesso != EscopoAcesso::Completo
        || conta.tipo_ator != TipoAtor::Pessoa
    {
        return Err(ErroC3::proibido(
            "auth.nivel3_requer_administrador",
            "Nível 3 administrativo exige pessoa administradora com escopo completo.",
        )
        .com_regra("C3-12.1"));
    }
    if let Some(escopo) = escopo_aparelho
        && escopo != EscopoAparelho::Admin
    {
        return Err(ErroC3::proibido(
            "auth.aparelho_requer_admin",
            "Nível 3 administrativo em aparelho exige escopo admin.",
        )
        .com_regra("C3-12.1"));
    }

    let Some(d) = desafio else {
        return Err(ErroC3::proibido(
            "auth.nivel3_obrigatorio",
            "Confirmação Nível 3 administrativa obrigatória.",
        )
        .com_regra("C3-12.1"));
    };

    if d.tipo != TipoDesafioConfirmacao::AdminNivel3 {
        return Err(ErroC3::proibido(
            "auth.dominio_desafio_invalido",
            "Desafio titular_reauth não é aceito em operação Nível 3 administrativa.",
        )
        .com_regra("C3-12.2"));
    }

    validar_estrutura_desafio(d, &conta.pessoa, acao_hash_esperado, agora_s)?;

    match d.metodo {
        MetodoConfirmacao::Passkey { uv, .. } => {
            if !uv {
                return Err(ErroC3::proibido(
                    "auth.verificacao_usuario_obrigatoria",
                    "Passkey em Nível 3 exige verificação do usuário (UV == true).",
                )
                .com_regra("C3-11.4"));
            }
            Ok(())
        }
        MetodoConfirmacao::ChaveHardwareAparelho {
            presenca_usuario,
            escopo_aparelho: escopo_chave,
        } => {
            if !presenca_usuario {
                return Err(ErroC3::proibido(
                    "auth.verificacao_usuario_obrigatoria",
                    "Chave de hardware em Nível 3 exige presença verificada do usuário.",
                )
                .com_regra("C3-12.1"));
            }
            if escopo_chave != EscopoAparelho::Admin {
                return Err(ErroC3::proibido(
                    "auth.aparelho_requer_admin",
                    "Chave de hardware em Nível 3 deve pertencer a aparelho admin.",
                )
                .com_regra("C3-12.1"));
            }
            Ok(())
        }
        // As travas de papel, escopo de acesso, tipo de ator e aparelho `admin` acima já valeram;
        // a lista de ações liberadas é conferida pelo serviço antes de montar o método.
        MetodoConfirmacao::SessaoSemPasskeyConfig => Ok(()),
        MetodoConfirmacao::SessaoSemPasskeyTitularConfig
        | MetodoConfirmacao::TotpSozinho
        | MetodoConfirmacao::SenhaETotpWeb { .. } => {
            Err(ErroC3::proibido(
                "auth.totp_proibido_nivel3",
                "TOTP ou senha não satisfazem confirmação Nível 3 administrativa.",
            )
            .com_regra("C3-12.1"))
        }
    }
}

/// Valida os requisitos de **Reautenticação Pessoal do Titular** (`C3-12.2` / `C5-04.1.5`).
///
/// Permitido para qualquer conta humana ativa (`administrador`, `membro` ou `so_apps`) em Web/PWA
/// ou aparelho `operacao`/`admin`, sem exigir papel `administrador` nem escopo `admin`.
pub fn validar_confirmacao_titular_reauth(
    conta: &EstadoContaAuth,
    eh_cookie_web: bool,
    escopo_aparelho: Option<EscopoAparelho>,
    desafio: Option<&DesafioConfirmacaoApresentado>,
    acao_hash_esperado: &str,
    agora_s: i64,
) -> Result<(), ErroC3> {
    if conta.tipo_ator != TipoAtor::Pessoa {
        return Err(ErroC3::proibido(
            "auth.tipo_ator_proibido",
            "Reautenticação do titular exige ator humano (pessoa).",
        )
        .com_regra("C3-12.2"));
    }
    if let Some(escopo) = escopo_aparelho
        && escopo == EscopoAparelho::Leitura
    {
        return Err(ErroC3::proibido(
            "auth.aparelho_somente_leitura",
            "Aparelho em escopo leitura não pode concluir reautenticação do titular.",
        )
        .com_regra("C3-12.2"));
    }

    let Some(d) = desafio else {
        return Err(ErroC3::proibido(
            "auth.reauth_titular_obrigatoria",
            "Reautenticação pessoal do titular obrigatória.",
        )
        .com_regra("C3-12.2"));
    };

    if d.tipo != TipoDesafioConfirmacao::TitularReauth {
        return Err(ErroC3::proibido(
            "auth.dominio_desafio_invalido",
            "Desafio admin_nivel3 não é aceito em endpoint titular_reauth.",
        )
        .com_regra("C3-12.2"));
    }

    validar_estrutura_desafio(d, &conta.pessoa, acao_hash_esperado, agora_s)?;

    match d.metodo {
        MetodoConfirmacao::Passkey { uv, .. } => {
            if !uv {
                return Err(ErroC3::proibido(
                    "auth.verificacao_usuario_obrigatoria",
                    "Passkey na reautenticação do titular exige UV == true.",
                )
                .com_regra("C3-11.4"));
            }
            Ok(())
        }
        MetodoConfirmacao::ChaveHardwareAparelho {
            presenca_usuario,
            escopo_aparelho: escopo_chave,
        } => {
            if !presenca_usuario {
                return Err(ErroC3::proibido(
                    "auth.verificacao_usuario_obrigatoria",
                    "Chave de hardware exige verificação biométrica/SO.",
                )
                .com_regra("C3-12.2"));
            }
            if escopo_chave == EscopoAparelho::Leitura {
                return Err(ErroC3::proibido(
                    "auth.aparelho_somente_leitura",
                    "Aparelho em escopo leitura não pode assinar reautenticação do titular.",
                )
                .com_regra("C3-12.2"));
            }
            Ok(())
        }
        MetodoConfirmacao::SenhaETotpWeb { conta_tem_passkey } => {
            if !eh_cookie_web || conta_tem_passkey || conta.tem_passkey {
                return Err(ErroC3::proibido(
                    "auth.reauth_metodo_invalido",
                    "Reconfirmação por senha+TOTP só é permitida em Web/PWA sem Passkey cadastrada.",
                )
                .com_regra("C3-12.2"));
            }
            Ok(())
        }
        MetodoConfirmacao::TotpSozinho => Err(ErroC3::proibido(
            "auth.reauth_metodo_invalido",
            "TOTP isolado não satisfaz reautenticação do titular.",
        )
        .com_regra("C3-12.2")),
        MetodoConfirmacao::SessaoSemPasskeyTitularConfig => Ok(()),
        MetodoConfirmacao::SessaoSemPasskeyConfig => Err(ErroC3::proibido(
            "auth.reauth_metodo_invalido",
            "A sessão sem Passkey não satisfaz reautenticação do titular.",
        )
        .com_regra("C3-12.2")),
    }
}

fn validar_estrutura_desafio(
    d: &DesafioConfirmacaoApresentado,
    pessoa_conta: &str,
    acao_hash_esperado: &str,
    agora_s: i64,
) -> Result<(), ErroC3> {
    if !d.em_primeiro_plano {
        return Err(ErroC3::proibido(
            "auth.desafio_fora_primeiro_plano",
            "Confirmação só é aceita em primeiro plano (nunca notificação ou fila offline).",
        )
        .com_regra("C3-12"));
    }
    if d.consumido {
        return Err(ErroC3::proibido(
            "auth.desafio_ja_consumido",
            "Desafio de confirmação já foi consumido.",
        )
        .com_regra("C3-12"));
    }
    if !d.pessoa_titular.eq_ignore_ascii_case(pessoa_conta) {
        return Err(ErroC3::proibido(
            "auth.desafio_titular_divergente",
            "Desafio pertence a outro titular.",
        )
        .com_regra("C3-12"));
    }
    if d.expira_em <= d.criado_em
        || d.expira_em.saturating_sub(d.criado_em) > TTL_MAX_DESAFIO_CONFIRMACAO_S
        || agora_s >= d.expira_em
        || agora_s < d.criado_em
    {
        return Err(ErroC3::proibido(
            "auth.desafio_expirado",
            "Desafio de confirmação vencido ou com TTL inválido (> 120 s).",
        )
        .com_regra("C3-12"));
    }
    if !eh_hex_64(acao_hash_esperado)
        || !eh_hex_64(&d.acao_hash_sha256)
        || !d.acao_hash_sha256.eq_ignore_ascii_case(acao_hash_esperado)
    {
        return Err(ErroC3::proibido(
            "auth.desafio_acao_divergente",
            "Hash da ação no desafio não corresponde à operação solicitada.",
        )
        .com_regra("C3-12"));
    }
    Ok(())
}
