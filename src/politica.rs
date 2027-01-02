//! Política local (seção 4 da especificação) e configuração local do motor.
//!
//! A política é `$XDG_CONFIG_HOME/motor/politica.toml`. O servidor não
//! consegue alterá-la: nenhum comando escreve nela.
//!
//! - M-69: só vale se o arquivo for do dono do nó e não for gravável por
//!   grupo nem por outros (`caminhos::ler_arquivo_do_dono`). Fora disso, é
//!   tratada como ausente, com o motivo.
//! - M-11: sem política, vale o padrão mais fechado: nenhuma pasta, nenhum
//!   agente, só o modo que sempre pergunta.
//! - Campo desconhecido torna a política inválida (tratada como ausente):
//!   um erro de digitação num campo que restringe não pode ser ignorado.
//!
//! A configuração local (`config.toml`) ajusta prazos e tetos da seção 9 do
//! contrato. Segue a mesma regra de dono; inválida, valem os padrões.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::agentes::ClasseModo;
use crate::caminhos;
use crate::contrato::{self, CodigoErro, Erro};
use crate::padroes;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArquivoPolitica {
    #[serde(default)]
    pub pastas_permitidas: Vec<PathBuf>,
    #[serde(default)]
    pub agentes_permitidos: Vec<String>,
    /// Classes de modo. `sem_permissao` e `automatico` aqui são a liberação
    /// explícita do M-14.
    #[serde(default = "modos_padrao")]
    pub modos_permitidos: Vec<String>,
    /// Mantido por compatibilidade com `politica.toml` existente (`deny_unknown_fields`).
    /// Sem efeito: não há teto fixo de sessões acordadas com o agente de pé.
    #[serde(default = "teto_sessoes_padrao")]
    pub teto_sessoes_acordadas: u32,
    #[serde(default = "teto_mem_sessao_padrao")]
    pub teto_memoria_sessao_mb: u64,
    #[serde(default = "teto_mem_no_padrao")]
    pub teto_memoria_no_mb: u64,
    #[serde(default)]
    pub rotinas_permitidas: bool,
    /// M-71.
    #[serde(default)]
    pub permitir_sempre_proibido: bool,
    /// M-70: liberar ganho de privilégio nos processos da sessão.
    #[serde(default)]
    pub privilegio_liberado: bool,
    /// M-77: abrir sessão mesmo sem conseguir impor os limites de recurso.
    #[serde(default)]
    pub abrir_sem_limites_impostos: bool,
    /// M-40 (nona entrega, P-26 (a)): perfil do tipo "login feito pela
    /// pessoa no próprio agente" só pode ser criado, usado e aberto pelo
    /// `motor perfil login` com isto ligado. Padrão: falso. Mora só na
    /// política local; o contrato não muda.
    #[serde(default)]
    pub permitir_login_no_agente: bool,
    /// EP10-07 / C10-25.3: permite ao servidor criar, marcar como gerido e
    /// remover perfis neste nó. Padrão: falso.
    #[serde(default)]
    pub permitir_perfis_geridos: bool,
    /// EP10-07 / C10-25.3: permite ao servidor iniciar o login conduzido
    /// neste nó (exige também `permitir_login_no_agente = true`). Padrão: falso.
    #[serde(default)]
    pub permitir_login_conduzido: bool,
    /// EP10-07 / C10-25.3: permite ao servidor importar perfil a partir de
    /// uma pasta dentro de `pastas_importacao`. Padrão: falso.
    #[serde(default)]
    pub permitir_importar_perfil: bool,
    /// EP10-07 / C10-25.3: pastas de origem liberadas para `perfil.importar`.
    /// Nunca é publicado em `no.estado`.
    #[serde(default)]
    pub pastas_importacao: Vec<PathBuf>,
}

fn modos_padrao() -> Vec<String> {
    vec!["pergunta_sempre".into()]
}
fn teto_sessoes_padrao() -> u32 {
    0
}
fn teto_mem_sessao_padrao() -> u64 {
    2048
}
/// Calcula o teto padrão de memória do nó (MiB) como 75% da RAM total informada em `/proc/meminfo`,
/// com piso de 8192 MiB e teto de 262144 MiB (fallback 8192 MiB se ilegível).
fn teto_mem_no_de_meminfo(meminfo: &str) -> u64 {
    let kb = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|resto| resto.split_whitespace().next())
        .and_then(|n| n.parse::<u64>().ok());
    match kb {
        Some(k) if k > 0 => {
            let mb = k / 1024;
            let tres_quartos = mb.saturating_mul(3) / 4;
            tres_quartos.clamp(8192, 262_144)
        }
        _ => 8192,
    }
}

fn teto_mem_no_padrao() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .map(|s| teto_mem_no_de_meminfo(&s))
        .unwrap_or(8192)
}

impl ArquivoPolitica {
    /// M-11: o padrão mais fechado.
    pub fn fechada() -> Self {
        toml::from_str("").expect("política vazia sempre lê")
    }
}

/// A política em vigor.
#[derive(Debug, Clone)]
pub struct Politica {
    pub regras: ArquivoPolitica,
    /// `None` quando a política é válida; senão o motivo (M-69, M-11).
    pub motivo_invalida: Option<String>,
    /// Pastas permitidas já resolvidas pelo caminho real (M-12).
    pastas_reais: Vec<PathBuf>,
    /// Pastas permitidas para `perfil.importar` resolvidas pelo caminho real (EP10-07 / C10-17.4).
    pastas_importacao_reais: Vec<PathBuf>,
}

impl Politica {
    pub fn carregar(arquivo: &Path) -> Self {
        Self::carregar_com(arquivo, caminhos::ler_arquivo_do_dono)
    }

    /// Carrega com o leitor que confere dono e permissão (M-69). O leitor é
    /// parâmetro para o teste do esqueleto do Windows rodar aqui.
    pub(crate) fn carregar_com(arquivo: &Path, ler: fn(&Path) -> Result<String, String>) -> Self {
        match ler(arquivo) {
            Err(motivo) => Self::ausente(motivo),
            Ok(texto) => match toml::from_str::<ArquivoPolitica>(&texto) {
                Err(e) => {
                    Self::ausente(format!("{} é inválida: {}", arquivo.display(), e.message()))
                }
                Ok(regras) => {
                    let pastas_reais = regras
                        .pastas_permitidas
                        .iter()
                        .filter(|p| p.is_absolute())
                        .filter_map(|p| std::fs::canonicalize(p).ok())
                        .collect();
                    let pastas_importacao_reais = regras
                        .pastas_importacao
                        .iter()
                        .filter(|p| p.is_absolute())
                        .filter_map(|p| std::fs::canonicalize(p).ok())
                        .collect();
                    Politica {
                        regras,
                        motivo_invalida: None,
                        pastas_reais,
                        pastas_importacao_reais,
                    }
                }
            },
        }
    }

    fn ausente(motivo: String) -> Self {
        Politica {
            regras: ArquivoPolitica::fechada(),
            motivo_invalida: Some(motivo),
            pastas_reais: Vec::new(),
            pastas_importacao_reais: Vec::new(),
        }
    }

    pub fn valida(&self) -> bool {
        self.motivo_invalida.is_none()
    }

    /// M-11, M-69: sem política válida, nenhuma sessão abre.
    pub fn exigir_valida(&self) -> Result<(), Erro> {
        match &self.motivo_invalida {
            None => Ok(()),
            Some(m) => {
                let mut e = Erro::da_politica(
                    contrato::POLITICA_AUSENTE,
                    format!("Não há política local válida: {m}."),
                    "politica",
                );
                e.detalhes = Some(json!({ "motivo": m }));
                Err(e)
            }
        }
    }

    pub fn conferir_agente(&self, agente: &str) -> Result<(), Erro> {
        if self.regras.agentes_permitidos.iter().any(|a| a == agente) {
            Ok(())
        } else {
            Err(Erro::da_politica(
                contrato::POLITICA_AGENTE,
                format!("O agente '{agente}' não está entre os permitidos pela política local."),
                "agentes_permitidos",
            ))
        }
    }

    /// M-14, M-10: a classe de modo pedida.
    pub fn conferir_modo(&self, classe: ClasseModo) -> Result<(), Erro> {
        let listada = self
            .regras
            .modos_permitidos
            .iter()
            .any(|m| m == classe.nome());
        if classe == ClasseModo::Desconhecido {
            return Err(Erro::da_politica(
                contrato::POLITICA_MODO,
                "Modo desconhecido: a tabela de agentes não sabe o que ele faz.",
                "modos_permitidos",
            ));
        }
        if listada {
            return Ok(());
        }
        let (codigo, frase): (CodigoErro, &str) = if classe.exige_liberacao_explicita() {
            (
                contrato::POLITICA_MODO_SEM_PERMISSAO,
                "O modo que não pede permissão a uma pessoa só pode ser usado com liberação explícita na política local.",
            )
        } else {
            (
                contrato::POLITICA_MODO,
                "Este modo não está entre os permitidos pela política local.",
            )
        };
        Err(Erro::da_politica(codigo, frase, "modos_permitidos"))
    }

    pub fn modo_permitido(&self, classe: ClasseModo) -> bool {
        self.conferir_modo(classe).is_ok()
    }

    /// M-12: confere a pasta pelo caminho real, por componente. Devolve o
    /// caminho real.
    pub fn conferir_pasta(&self, pasta: &Path) -> Result<PathBuf, Erro> {
        let recusa = || {
            Erro::da_politica(
                contrato::POLITICA_PASTA,
                format!(
                    "A pasta {} não está dentro das pastas permitidas pela política local.",
                    pasta.display()
                ),
                "pastas_permitidas",
            )
        };
        if !pasta.is_absolute() {
            return Err(recusa());
        }
        let real = match std::fs::canonicalize(pasta) {
            Ok(r) => r,
            Err(_) => {
                // Pasta inexistente: só se diz que não existe se estaria dentro.
                let aprox = caminhos::caminho_real_aproximado(pasta).ok_or_else(recusa)?;
                if self.dentro_das_permitidas(&aprox) {
                    return Err(Erro::novo(
                        contrato::SESSAO_PASTA_INEXISTENTE,
                        format!("A pasta {} não existe.", pasta.display()),
                    ));
                }
                return Err(recusa());
            }
        };
        if !real.is_dir() {
            return Err(Erro::novo(
                contrato::SESSAO_PASTA_INEXISTENTE,
                format!("{} não é uma pasta.", pasta.display()),
            ));
        }
        if self.dentro_das_permitidas(&real) {
            Ok(real)
        } else {
            Err(recusa())
        }
    }

    pub fn dentro_das_permitidas(&self, real: &Path) -> bool {
        self.pastas_reais
            .iter()
            .any(|b| caminhos::dentro_de(b, real))
    }

    /// Pastas permitidas resolvidas pelo caminho real (`M-12`).
    pub fn pastas_permitidas_reais(&self) -> &[PathBuf] {
        &self.pastas_reais
    }

    /// EP10-07 / C10-25.3: exige `permitir_perfis_geridos = true`.
    pub fn exigir_perfis_geridos(&self) -> Result<(), Erro> {
        if self.regras.permitir_perfis_geridos {
            Ok(())
        } else {
            Err(Erro::da_politica(
                contrato::POLITICA_PERFIS_GERIDOS,
                "A política local não libera perfis geridos pelo servidor (permitir_perfis_geridos = false).",
                "permitir_perfis_geridos",
            ))
        }
    }

    /// EP10-07 / C10-25.3: exige `permitir_login_conduzido = true` e `permitir_login_no_agente = true`.
    pub fn exigir_login_conduzido(&self) -> Result<(), Erro> {
        if !self.regras.permitir_login_conduzido {
            return Err(Erro::da_politica(
                contrato::POLITICA_LOGIN_CONDUZIDO,
                "A política local não libera login conduzido pelo servidor (permitir_login_conduzido = false).",
                "permitir_login_conduzido",
            ));
        }
        if !self.regras.permitir_login_no_agente {
            return Err(Erro::da_politica(
                contrato::POLITICA_LOGIN_CONDUZIDO,
                "A política local não libera login no próprio agente (permitir_login_no_agente = false).",
                "permitir_login_no_agente",
            ));
        }
        Ok(())
    }

    /// EP10-07 / C10-25.3: exige `permitir_importar_perfil = true`.
    pub fn exigir_importar_perfil(&self) -> Result<(), Erro> {
        if self.regras.permitir_importar_perfil {
            Ok(())
        } else {
            Err(Erro::da_politica(
                contrato::POLITICA_IMPORTAR_PERFIL,
                "A política local não libera importação de perfil pelo servidor (permitir_importar_perfil = false).",
                "permitir_importar_perfil",
            ))
        }
    }

    /// EP10-07 / C10-17.4: verifica se o caminho real está dentro de `pastas_importacao`.
    pub fn dentro_das_pastas_importacao(&self, real: &Path) -> bool {
        self.pastas_importacao_reais
            .iter()
            .any(|b| caminhos::dentro_de(b, real))
    }

    /// Objeto `politica` de `no.estado` (sem segredo).
    pub fn para_no_estado(&self) -> Value {
        let r = &self.regras;
        json!({
            "valida": self.valida(),
            "motivo": self.motivo_invalida,
            "pastas_permitidas": r.pastas_permitidas,
            "agentes_permitidos": r.agentes_permitidos,
            "modos_permitidos": r.modos_permitidos,
            "teto_sessoes_acordadas": 0,
            "teto_memoria_sessao_mb": r.teto_memoria_sessao_mb,
            "teto_memoria_no_mb": r.teto_memoria_no_mb,
            "rotinas_permitidas": r.rotinas_permitidas,
            "permitir_sempre_proibido": r.permitir_sempre_proibido,
            "privilegio_liberado": r.privilegio_liberado,
            "abrir_sem_limites_impostos": r.abrir_sem_limites_impostos,
            "permitir_perfis_geridos": r.permitir_perfis_geridos,
            "permitir_login_conduzido": r.permitir_login_conduzido,
            "permitir_importar_perfil": r.permitir_importar_perfil,
            "regras_permissao": 0,
        })
    }
}

/// Configuração local do motor (prazos e tetos da seção 9 do contrato).
/// Cada campo é opcional; o que falta fica no padrão de `padroes.rs`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArquivoConfig {
    pub prazo_permissao_s: Option<f64>,
    pub teto_pedidos_permissao_por_turno: Option<u32>,
    pub prazo_parada_apos_cancelar_s: Option<f64>,
    pub degrau1_eventos: Option<u64>,
    pub degrau1_bytes: Option<u64>,
    pub degrau2_eventos: Option<u64>,
    pub degrau2_bytes: Option<u64>,
    pub teto_registro_eventos_bytes: Option<u64>,
    pub teto_registro_confirmados_bytes: Option<u64>,
    pub teto_saidas_total_bytes: Option<u64>,
    pub reserva_disco_bytes: Option<u64>,
    pub dormir_apos_s: Option<f64>,
    pub sinal_de_vida_s: Option<f64>,
    pub reconexao_inicial_s: Option<f64>,
    pub reconexao_teto_s: Option<f64>,
    pub janela_idempotencia_s: Option<u64>,
    pub validade_credencial_ferramentas_s: Option<u64>,
    /// ADR-001: liga/desliga o anfitrião persistente destacado por sessão (padrão `true`).
    pub anfitriao_persistente: Option<bool>,
    /// ADR-001: teto de bytes não confirmados no diário `0600` do anfitrião (1 MiB..=256 MiB).
    pub teto_diario_anfitriao_bytes: Option<u64>,
    /// ADR-001: prazo para anfitrião ocioso sem controlador encerrar sozinho (1 s..=86400 s).
    pub prazo_orfao_anfitriao_s: Option<f64>,
    /// ADR-002: validade padrão do lease de visualização (`sessao.presenca`, até 120 s).
    pub prazo_presenca_s: Option<f64>,
    /// ADR-002: prazo mais curto para hibernar quando ninguém está olhando (opcional).
    pub hibernar_sem_observador_apos_s: Option<f64>,
    /// C10-08.2: prazo máximo de espera na partida serializada por perfil (padrão 60 s).
    pub prazo_partida_perfil_s: Option<f64>,
    /// C10-17.4: teto de bytes por importação (padrão 1 GiB, máximo 8 GiB).
    pub teto_importacao_bytes: Option<u64>,
    /// C10-17.4: teto de arquivos por importação (padrão 100.000, máximo 1.000.000).
    pub teto_importacao_arquivos: Option<u64>,
    /// C12-07.1: janela monotônica de sossego após o último evento do turno real (500..=30000 ms).
    pub prazo_sossego_ms: Option<u64>,
    /// C12-07.1: guarda monotônica de silêncio de passo sem `usage_update` (1000..=60000 ms).
    pub prazo_passo_sem_uso_ms: Option<u64>,
    /// C12-08.1: prazo máximo para comando em fundo antes de promover para 2º plano (60..=3600 s).
    pub prazo_comando_turno_s: Option<u64>,
    /// C12-09.4: teto de turnos espontâneos consecutivos sem novo pedido (1..=100).
    pub max_turnos_espontaneos_consecutivos: Option<u32>,
    /// Processamento local de voz no nó (loopback OpenAI-compatível, ex.: Speaches/Kokoro).
    pub voz_url: Option<String>,
    pub voz_stt_url: Option<String>,
    pub voz_tts_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub prazo_permissao: Duration,
    pub teto_pedidos_por_turno: u32,
    pub prazo_parada_apos_cancelar: Duration,
    pub degrau1_eventos: u64,
    pub degrau1_bytes: u64,
    pub degrau2_eventos: u64,
    pub degrau2_bytes: u64,
    pub teto_registro_bytes: u64,
    /// M-34: teto de eventos já confirmados mantidos em disco.
    pub teto_confirmados_bytes: u64,
    /// M-36: teto total da tabela `saidas` em disco (0 desliga poda de `saidas`).
    pub teto_saidas_bytes: u64,
    /// M-72: espaço livre mínimo no disco do armazenamento (0 desliga).
    pub reserva_disco_bytes: u64,
    /// M-24: tempo sem atividade até a sessão dormir.
    pub dormir_apos: Duration,
    pub sinal_de_vida: Duration,
    pub reconexao_inicial: Duration,
    pub reconexao_teto: Duration,
    pub janela_idempotencia: Duration,
    /// ADR-001: anfitrião persistente destacado por sessão.
    pub anfitriao_persistente: bool,
    /// ADR-001: teto de bytes não confirmados no diário `0600` do anfitrião.
    pub teto_diario_anfitriao_bytes: u64,
    /// ADR-001: prazo máximo de anfitrião ocioso sem controlador antes de encerrar.
    pub prazo_orfao_anfitriao: Duration,
    /// ADR-002: validade padrão do lease de presença de visualização.
    pub prazo_presenca: Duration,
    /// ADR-002: prazo opcional mais curto para hibernar sem observador ativo.
    pub hibernar_sem_observador_apos: Option<Duration>,
    /// C10-08.2: prazo máximo de espera na partida serializada por perfil.
    pub prazo_partida_perfil: Duration,
    /// C10-17.4: teto de bytes por importação.
    pub teto_importacao_bytes: u64,
    /// C10-17.4: teto de arquivos por importação.
    pub teto_importacao_arquivos: u64,
    /// C12-07..C12-09: configuração calibrada da máquina de fim de turno real.
    pub turno_real: motor_provedor_interno::turno::ConfigTurnoReal,
    /// URLs opcionais (apenas loopback) para STT e TTS locais neste nó.
    pub voz_stt_url: Option<String>,
    pub voz_tts_url: Option<String>,
    /// Aviso quando o arquivo existe mas não vale.
    pub aviso: Option<String>,
}

fn segundos(v: Option<f64>, padrao: Duration) -> Duration {
    match v {
        Some(s) if s.is_finite() && s > 0.0 => Duration::from_secs_f64(s),
        _ => padrao,
    }
}

impl Config {
    pub fn carregar(arquivo: &Path) -> Self {
        let (a, aviso) = if !arquivo.exists() {
            (ArquivoConfig::default(), None)
        } else {
            match caminhos::ler_arquivo_do_dono(arquivo) {
                Err(m) => (ArquivoConfig::default(), Some(m)),
                Ok(t) => match toml::from_str::<ArquivoConfig>(&t) {
                    Ok(a) => (a, None),
                    Err(e) => (
                        ArquivoConfig::default(),
                        Some(format!("{}: {}", arquivo.display(), e.message())),
                    ),
                },
            }
        };
        let prazo_parada = segundos(
            a.prazo_parada_apos_cancelar_s,
            padroes::PRAZO_PARADA_APOS_CANCELAR,
        );
        let turno_real = motor_provedor_interno::turno::ConfigTurnoReal {
            prazo_sossego_ms: a
                .prazo_sossego_ms
                .unwrap_or(motor_provedor_interno::PRAZO_SOSSEGO_MS_PADRAO),
            prazo_passo_sem_uso_ms: a
                .prazo_passo_sem_uso_ms
                .unwrap_or(motor_provedor_interno::PRAZO_PASSO_SEM_USO_MS_PADRAO),
            prazo_comando_turno_s: a
                .prazo_comando_turno_s
                .unwrap_or(motor_provedor_interno::PRAZO_COMANDO_TURNO_S_PADRAO),
            max_turnos_espontaneos_consecutivos: a
                .max_turnos_espontaneos_consecutivos
                .unwrap_or(motor_provedor_interno::MAX_TURNOS_ESPONTANEOS_PADRAO),
            prazo_parada_m74_ms: prazo_parada.as_millis().min(60_000) as u64,
            permitir_prazos_curtos_teste: false,
        }
        .sanitizar();
        Config {
            prazo_permissao: segundos(a.prazo_permissao_s, padroes::PRAZO_PERMISSAO),
            teto_pedidos_por_turno: a
                .teto_pedidos_permissao_por_turno
                .unwrap_or(padroes::TETO_PEDIDOS_PERMISSAO_POR_TURNO),
            prazo_parada_apos_cancelar: prazo_parada,
            degrau1_eventos: a.degrau1_eventos.unwrap_or(padroes::DEGRAU1_EVENTOS),
            degrau1_bytes: a.degrau1_bytes.unwrap_or(padroes::DEGRAU1_BYTES),
            degrau2_eventos: a.degrau2_eventos.unwrap_or(padroes::DEGRAU2_EVENTOS),
            degrau2_bytes: a.degrau2_bytes.unwrap_or(padroes::DEGRAU2_BYTES),
            teto_registro_bytes: a
                .teto_registro_eventos_bytes
                .unwrap_or(padroes::TETO_REGISTRO_EVENTOS_BYTES),
            teto_confirmados_bytes: a
                .teto_registro_confirmados_bytes
                .unwrap_or(padroes::TETO_REGISTRO_CONFIRMADOS_BYTES),
            teto_saidas_bytes: a
                .teto_saidas_total_bytes
                .unwrap_or(padroes::TETO_SAIDAS_TOTAL_BYTES),
            reserva_disco_bytes: a
                .reserva_disco_bytes
                .unwrap_or(padroes::RESERVA_DISCO_BYTES),
            dormir_apos: segundos(a.dormir_apos_s, padroes::DORMIR_APOS),
            sinal_de_vida: segundos(a.sinal_de_vida_s, padroes::SINAL_DE_VIDA),
            reconexao_inicial: segundos(a.reconexao_inicial_s, padroes::RECONEXAO_INICIAL),
            reconexao_teto: segundos(a.reconexao_teto_s, padroes::RECONEXAO_TETO),
            janela_idempotencia: a
                .janela_idempotencia_s
                .map(Duration::from_secs)
                .filter(|d| *d >= Duration::from_secs(24 * 3600))
                .unwrap_or(padroes::JANELA_IDEMPOTENCIA),
            anfitriao_persistente: a
                .anfitriao_persistente
                .unwrap_or(padroes::ANFITRIAO_PERSISTENTE),
            teto_diario_anfitriao_bytes: a
                .teto_diario_anfitriao_bytes
                .unwrap_or(padroes::TETO_DIARIO_ANFITRIAO_BYTES)
                .clamp(
                    padroes::TETO_DIARIO_ANFITRIAO_MIN_BYTES,
                    padroes::TETO_DIARIO_ANFITRIAO_MAX_BYTES,
                ),
            prazo_orfao_anfitriao: segundos(
                a.prazo_orfao_anfitriao_s,
                padroes::PRAZO_ORFAO_ANFITRIAO,
            )
            .clamp(
                padroes::PRAZO_ORFAO_ANFITRIAO_MIN,
                padroes::PRAZO_ORFAO_ANFITRIAO_MAX,
            ),
            prazo_presenca: segundos(a.prazo_presenca_s, padroes::PRAZO_PRESENCA)
                .min(padroes::TETO_PRAZO_PRESENCA),
            hibernar_sem_observador_apos: a
                .hibernar_sem_observador_apos_s
                .filter(|s| s.is_finite() && *s > 0.0)
                .map(Duration::from_secs_f64),
            prazo_partida_perfil: segundos(a.prazo_partida_perfil_s, padroes::PRAZO_PARTIDA_PERFIL),
            teto_importacao_bytes: a
                .teto_importacao_bytes
                .filter(|&n| n > 0)
                .unwrap_or(padroes::TETO_IMPORTACAO_BYTES)
                .min(padroes::TETO_IMPORTACAO_BYTES_MAX),
            teto_importacao_arquivos: a
                .teto_importacao_arquivos
                .filter(|&n| n > 0)
                .unwrap_or(padroes::TETO_IMPORTACAO_ARQUIVOS)
                .min(padroes::TETO_IMPORTACAO_ARQUIVOS_MAX),
            turno_real,
            voz_stt_url: a.voz_stt_url.or_else(|| a.voz_url.clone()),
            voz_tts_url: a.voz_tts_url.or(a.voz_url),
            aviso,
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn pasta(nome: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("motor-pol-{}-{}", nome, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        caminhos::criar_pasta_privada(&p).unwrap();
        p
    }

    #[test]
    fn sem_arquivo_e_fechada() {
        let d = pasta("sem");
        let p = Politica::carregar(&d.join("politica.toml"));
        assert!(!p.valida());
        assert_eq!(p.exigir_valida().unwrap_err().codigo, "politica.ausente");
        assert!(p.conferir_pasta(&d).is_err());
        assert!(p.conferir_modo(ClasseModo::PerguntaSempre).is_ok());
        assert!(p.conferir_modo(ClasseModo::SemPermissao).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn modos_e_liberacao_explicita() {
        let d = pasta("modos");
        let f = d.join("politica.toml");
        caminhos::gravar_privado(&f, b"modos_permitidos = [\"pergunta_sempre\"]\n").unwrap();
        let p = Politica::carregar(&f);
        assert!(p.valida());
        assert_eq!(
            p.conferir_modo(ClasseModo::SemPermissao)
                .unwrap_err()
                .codigo,
            "politica.modo_sem_permissao_nao_liberado"
        );
        assert_eq!(
            p.conferir_modo(ClasseModo::Automatico).unwrap_err().codigo,
            "politica.modo_sem_permissao_nao_liberado"
        );
        assert_eq!(
            p.conferir_modo(ClasseModo::AceitaEdicoes)
                .unwrap_err()
                .codigo,
            "politica.modo_nao_permitido"
        );
        assert_eq!(
            p.conferir_modo(ClasseModo::AceitaEdicoes)
                .unwrap_err()
                .regra
                .as_deref(),
            Some("modos_permitidos")
        );
        caminhos::gravar_privado(
            &f,
            b"modos_permitidos = [\"pergunta_sempre\", \"sem_permissao\"]\n",
        )
        .unwrap();
        assert!(
            Politica::carregar(&f)
                .conferir_modo(ClasseModo::SemPermissao)
                .is_ok()
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn campo_desconhecido_e_grupo_gravavel_invalidam() {
        let d = pasta("inval");
        let f = d.join("politica.toml");
        caminhos::gravar_privado(&f, b"pastas_permitida = [\"/x\"]\n").unwrap();
        assert!(!Politica::carregar(&f).valida());
        caminhos::gravar_privado(&f, b"pastas_permitidas = []\n").unwrap();
        assert!(Politica::carregar(&f).valida());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o660)).unwrap();
        let p = Politica::carregar(&f);
        assert!(p.motivo_invalida.unwrap().contains("grupo ou por outros"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn pasta_por_componente_e_atalho() {
        let d = pasta("pastas");
        let proj = d.join("projeto");
        fs::create_dir_all(proj.join("sub")).unwrap();
        fs::create_dir_all(d.join("projeto-b")).unwrap();
        std::os::unix::fs::symlink(d.join("projeto-b"), proj.join("atalho")).unwrap();
        let f = d.join("politica.toml");
        caminhos::gravar_privado(
            &f,
            format!("pastas_permitidas = [{:?}]\n", proj.display().to_string()).as_bytes(),
        )
        .unwrap();
        let p = Politica::carregar(&f);
        assert!(p.conferir_pasta(&proj.join("sub")).is_ok());
        for fora in [
            d.join("projeto-b"),
            d.clone(),
            proj.join("../projeto-b"),
            proj.join("atalho"),
        ] {
            let e = p.conferir_pasta(&fora).unwrap_err();
            assert_eq!(
                e.codigo,
                "politica.pasta_nao_permitida",
                "{}",
                fora.display()
            );
            assert_eq!(e.regra.as_deref(), Some("pastas_permitidas"));
        }
        assert_eq!(
            p.conferir_pasta(&proj.join("nao-existe"))
                .unwrap_err()
                .codigo,
            "sessao.pasta_inexistente"
        );
        assert_eq!(
            p.conferir_pasta(&d.join("nao-existe")).unwrap_err().codigo,
            "politica.pasta_nao_permitida"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn config_com_padroes() {
        let d = pasta("cfg");
        let c = Config::carregar(&d.join("config.toml"));
        assert_eq!(c.prazo_permissao, padroes::PRAZO_PERMISSAO);
        caminhos::gravar_privado(
            &d.join("config.toml"),
            b"prazo_permissao_s = 2\njanela_idempotencia_s = 60\n",
        )
        .unwrap();
        let c = Config::carregar(&d.join("config.toml"));
        assert_eq!(c.prazo_permissao, Duration::from_secs(2));
        assert_eq!(
            c.janela_idempotencia,
            padroes::JANELA_IDEMPOTENCIA,
            "janela abaixo de 24 h não vale (M-15)"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn teto_sessoes_acordadas_legado_e_ignorado_e_publicado_como_zero() {
        let d = pasta("teto-zero");
        let f = d.join("politica.toml");
        caminhos::gravar_privado(&f, b"teto_sessoes_acordadas = 2\n").unwrap();
        let p = Politica::carregar(&f);
        assert!(p.valida());
        assert_eq!(p.regras.teto_sessoes_acordadas, 2);
        assert_eq!(p.para_no_estado()["teto_sessoes_acordadas"], 0);
        caminhos::gravar_privado(&f, b"pastas_permitidas = []\n").unwrap();
        let p2 = Politica::carregar(&f);
        assert_eq!(p2.regras.teto_sessoes_acordadas, 0);
        assert_eq!(p2.para_no_estado()["teto_sessoes_acordadas"], 0);
        fs::remove_dir_all(&d).unwrap();
    }

    /// Esqueleto do Windows (M-69, M-11): uma política que no Linux vale
    /// conta como ausente, com o motivo, e nada abre.
    #[test]
    fn esqueleto_windows_politica_conta_como_ausente() {
        use crate::sistema::arquivos::{Arquivos, windows::Windows};
        let d = pasta("win");
        let f = d.join("politica.toml");
        caminhos::gravar_privado(
            &f,
            format!("pastas_permitidas = [{:?}]\nmodos_permitidos = [\"pergunta_sempre\", \"sem_permissao\"]\n", d.display().to_string())
                .as_bytes(),
        )
        .unwrap();
        assert!(Politica::carregar(&f).valida(), "no Linux ela vale");
        let p = Politica::carregar_com(&f, Windows::ler_arquivo_do_dono);
        assert!(!p.valida());
        let e = p.exigir_valida().unwrap_err();
        assert_eq!(e.codigo, "politica.ausente");
        assert!(e.mensagem.contains("Windows"), "{}", e.mensagem);
        assert!(p.conferir_pasta(&d).is_err());
        assert!(p.conferir_modo(ClasseModo::SemPermissao).is_err());
        let v = p.para_no_estado();
        assert_eq!(v["valida"], false);
        assert!(v["motivo"].as_str().unwrap().contains("recusa"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn teto_memoria_no_padrao_escala_com_ram_do_host() {
        assert_eq!(
            teto_mem_no_de_meminfo("MemTotal:        4096000 kB\n"),
            8192
        );
        assert_eq!(
            teto_mem_no_de_meminfo("MemTotal:       16777216 kB\n"),
            12288
        );
        assert_eq!(
            teto_mem_no_de_meminfo("MemTotal:       33554432 kB\n"),
            24576
        );
        assert_eq!(
            teto_mem_no_de_meminfo("MemTotal:       67108864 kB\n"),
            49152
        );
        assert_eq!(teto_mem_no_de_meminfo("invalido"), 8192);
    }
}
