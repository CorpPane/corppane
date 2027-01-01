#![forbid(unsafe_code)]
//! Camada servidor de contas de agentes, login conduzido, cofre de chaves de API,
//! resolução determinística de conta por sessão, pedidos do nó (`perfil.login_codigo`,
//! `credencial_agente.obter`) e projeção de eventos (`CADERNO-10` v1.6 + `EP12-03`/`EP12-04`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use nucleo_fundacao::chave_mestra::{
    FonteChaveMestra, OrigemChave, VAR_CREDENCIAIS_SYSTEMD, montar_cofre,
};
use nucleo_fundacao::{Cofre, EscopoCofre, Recusa};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use crate::agentes_catalogo::{CatalogoAgentes, provedor_valido};
use crate::agentes_url::{
    SegredoVolatil, UrlVolatil, extrair_host_seguro, identificacao_guardavel, impressao_identidade,
    mascarar_identificacao, parece_email, redigir_detalhe_auditoria, validar_url_login,
};
use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::banco::{NOS, SESSOES};
use crate::canal::No;
use crate::i2_comum::{ProvaUsada, exigir_nivel3, exigir_titular};
use crate::seguranca::Credencial;
use crate::{Publico, Srv, travar, util};

type HmacSha256 = Hmac<Sha256>;

pub const AVISO_COBRANCA_VERSAO: &str = "cob-1";
pub const AVISO_RISCO_TIME_VERSAO: &str = "risco-1";
pub const AVISO_TROCA_AUTO_VERSAO: &str = "troca-1";

pub const PRAZO_LOGIN_EXECUCAO_S: i64 = 900;
pub const PRAZO_LOGIN_AGUARDANDO_ADMIN_S: i64 = 86_400;
pub const TTL_CODIGO_RAM_S: u64 = 30;
pub const MAX_LOGINS_EM_15_MIN: usize = 5;
pub const MAX_LOGINS_EM_24_H: i64 = 20;
pub const MAX_REAUTH_EM_15_MIN: i64 = 3;
pub const JANELA_TAXA_LOGIN_S: u64 = 900;
pub const MAX_CONFERENCIAS_10_MIN: usize = 6;
pub const MAX_VERIFICACAO_CONCLUIDA_10_MIN: usize = 3;
pub const JANELA_CONFERENCIA_S: u64 = 600;
pub const INTERVALO_SONDA_VERIFICACAO_S: u64 = 10;
pub const JANELA_SUSPEITA_RENOVACAO_S: u64 = 120;
pub const JANELA_AVISO_DEDUP_S: i64 = 86_400;
pub const TTL_CACHE_CONSUMO_S: u64 = 60;
const TETO_FILA_EVENTOS_NO: usize = 1024;

/// Fila serializada por `no_id` para processamento FIFO de eventos de contas/limites (`M1-R2`).
/// Compartilhada entre reconexões (`Substituida`) e drenada por no máximo 1 task por nó,
/// evitando sobreposição paralela, deadlock em `laco()` e crescimento ilimitado.
struct FilaEventosNoEstado {
    lotes: VecDeque<Vec<Value>>,
    ativo: bool,
}

/// Resultado fail-closed da checagem de isolamento devolvida por `perfil.conferir` (`C2` revisão R1,
/// contrato rev 7 `src/login_conduzido.rs:1657-1694`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultadoIsolamento {
    Ok,
    Reprovado,
    AusenteOuInvalido,
}

pub fn avaliar_isolamento_conferencia(res: &Value) -> ResultadoIsolamento {
    match res.get("isolamento").and_then(Value::as_str) {
        Some("ok") => ResultadoIsolamento::Ok,
        Some("reprovado") => ResultadoIsolamento::Reprovado,
        _ => ResultadoIsolamento::AusenteOuInvalido,
    }
}

/// Código colado mantido apenas em RAM até busca única pelo nó (`TTL_CODIGO_RAM_S = 30s`).
pub struct CodigoEmVoo {
    pub tentativa: u32,
    pub codigo: SegredoVolatil,
    pub criado_em: Instant,
}

/// Operação em voo autorizada a pedir `credencial_agente.obter` (`finalidade = "sessao"`, `C3`).
pub struct AberturaChaveEmVoo {
    pub token: u64,
    pub conta_id: String,
    pub dono_pessoa: String,
    pub expira_em: Instant,
}

pub type MapaChavesCandidatas = HashMap<(String, String), (u64, SegredoVolatil, Instant)>;
pub type MapaTravasPerfil = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

/// Estado volátil em memória do módulo de contas de agentes (`C10-05`, `C10-13`, `C10-28`).
/// Estado da janela anti-laço para retomada automática após `sessao.interrompida_por_reinicio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoRetomadaReinicio {
    Pronta,
    EmEspera,
    Esgotada,
}

const MAX_RETOMADAS_REINICIO_JANELA: usize = 3;
const JANELA_RETOMADA_REINICIO_S: u64 = 1_800;
const ESPERA_ENTRE_RETOMADAS_REINICIO_S: u64 = 30;

pub struct EstadoAgentes {
    pub codigos_login: Mutex<HashMap<String, CodigoEmVoo>>,
    pub conferencias_em_voo: Mutex<HashMap<(String, String), usize>>,
    pub aberturas_chave_em_voo: Mutex<HashMap<(String, String), Vec<AberturaChaveEmVoo>>>,
    pub chaves_candidatas_em_voo: Mutex<MapaChavesCandidatas>,
    pub prox_token_chave: AtomicU64,
    pub travas_sessao: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// S7: serializa `perfil.conferir` e rotação de chave candidata por `(no_id, perfil_nome)`.
    pub travas_perfil: Mutex<MapaTravasPerfil>,
    pub taxa_logins: Mutex<HashMap<String, VecDeque<Instant>>>,
    pub taxa_conferencia: Mutex<HashMap<(String, String), VecDeque<Instant>>>,
    pub taxa_verificacao_concluida: Mutex<HashMap<(String, String), VecDeque<Instant>>>,
    pub taxa_verificacao: Mutex<HashMap<(String, String), Instant>>,
    pub cache_consumo: Mutex<HashMap<String, (Instant, Value)>>,
    pub saude_perfil_recente: Mutex<HashMap<(String, String), HashMap<String, Instant>>>,
    /// C6-20.3 / PLT-AGT-21: contas já tentadas na mesma parada por limite de cada sessão.
    pub tentativas_failover_parada: Mutex<HashMap<String, (Instant, HashSet<String>)>>,
    /// Backoff em memória da varredura de recuperação de sessões em `parada_no_limite`.
    pub recuperacao_parada_tentativas: Mutex<HashMap<String, (Instant, u32)>>,
    /// Janela anti-laço para retomada automática após `sessao.interrompida_por_reinicio`
    /// (não limpa na reconexão do nó; só em `limpar_tentadas_parada` após turno concluído).
    pub retomada_reinicio_tentativas: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// C6-21 / C6-31: acorda o agendador de esperas por limite sem polling de 1 s.
    pub acordar_esperas: Arc<tokio::sync::Notify>,
    filas_eventos_nos: Mutex<HashMap<String, Arc<Mutex<FilaEventosNoEstado>>>>,
    /// H13: rastreia workers ativos de `enfileirar_eventos_no` para drenagem limpa no `SIGTERM`.
    workers_eventos_ativos: Arc<AtomicUsize>,
    workers_eventos_notify: Arc<tokio::sync::Notify>,
    pub cofre: Arc<Cofre>,
    chave_hmac_idem: Zeroizing<[u8; 32]>,
    chave_identidade: Zeroizing<[u8; 32]>,
}

struct GuardaWorkerEventos {
    ativos: Arc<AtomicUsize>,
    notify: Arc<tokio::sync::Notify>,
}

impl Drop for GuardaWorkerEventos {
    fn drop(&mut self) {
        if self.ativos.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// Lê chave-mestra existente em arquivo `0600` (anti-symlink) sem criar arquivo.
fn ler_chave_cofre_0600(caminho: &Path) -> Result<Option<Zeroizing<String>>, Recusa> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut arq = match opts.open(caminho) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Recusa::erro_interno(format!(
                "Falha ao abrir chave-mestra do cofre (anti-symlink): {e}"
            )));
        }
    };
    let meta = arq
        .metadata()
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler metadados do segredo: {e}")))?;
    if !meta.is_file() {
        return Err(Recusa::erro_interno(
            "Arquivo de segredo não é um arquivo regular.",
        ));
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(Recusa::erro_interno(
            "Arquivo de segredo existente possui permissões inseguras (exige 0600).",
        ));
    }
    let mut bruto = Zeroizing::new(String::new());
    arq.read_to_string(&mut bruto)
        .map_err(|e| Recusa::erro_interno(format!("Falha ao ler arquivo de segredo: {e}")))?;
    let limpo = Zeroizing::new(bruto.trim().to_owned());
    if limpo.chars().count() < 32 {
        return Err(Recusa::erro_interno(
            "Arquivo de segredo existente é inválido ou curto demais.",
        ));
    }
    Ok(Some(limpo))
}

fn pasta_credenciais_systemd() -> Option<PathBuf> {
    std::env::var_os(VAR_CREDENCIAIS_SYSTEMD)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_dir())
}

/// Monta o cofre unificado (`nucleo-n2`) usando `$CREDENTIALS_DIRECTORY`, rotação (`versao_ativa`
/// e `anteriores`) e fallback para `<pasta_dados>/nucleo-n2`, idêntico ao `NucleoDominio` (#9).
pub fn montar_cofre_n2(
    pasta_dados: &Path,
    versao_ativa: u16,
    anteriores: &[u16],
    chave_inline: Option<&str>,
    permitir_gerar: bool,
) -> Result<(Cofre, Vec<OrigemChave>), String> {
    let pasta_n2 = pasta_dados.join("nucleo-n2");
    let pasta_cred = pasta_credenciais_systemd();
    let (cofre, origens) = montar_cofre(
        &FonteChaveMestra {
            versao_ativa,
            anteriores,
            pasta_credenciais: pasta_cred.as_deref(),
            pasta_dados: &pasta_n2,
            chave_inline,
        },
        &ler_chave_cofre_0600,
        &|p: &Path| {
            if !permitir_gerar {
                return Err(Recusa::indisponivel(
                    "Chave-mestra do cofre ausente e geração automática não permitida.",
                ));
            }
            crate::nucleo::estado::carregar_ou_gerar_segredo_0600(p)
        },
    )
    .map_err(|e| format!("abrir cofre.key: {}", e.mensagem))?;
    if !cofre.pronto() {
        return Err("cofre não inicializou".to_owned());
    }
    Ok((cofre, origens))
}

/// Versão somente leitura de [`montar_cofre_n2`]: devolve `Ok(None)` se a v1 ainda não existe em
/// nenhum lugar (ex.: ensaio antes da primeira gravação), sem nunca criar arquivo.
pub fn montar_cofre_n2_somente_leitura(
    pasta_dados: &Path,
    versao_ativa: u16,
    anteriores: &[u16],
    chave_inline: Option<&str>,
) -> Result<Option<Cofre>, String> {
    let pasta_n2 = pasta_dados.join("nucleo-n2");
    let pasta_cred = pasta_credenciais_systemd();
    let tentou_gerar = std::cell::Cell::new(false);
    match montar_cofre(
        &FonteChaveMestra {
            versao_ativa,
            anteriores,
            pasta_credenciais: pasta_cred.as_deref(),
            pasta_dados: &pasta_n2,
            chave_inline,
        },
        &ler_chave_cofre_0600,
        &|_p: &Path| {
            tentou_gerar.set(true);
            Err(Recusa::indisponivel("somente leitura"))
        },
    ) {
        Ok((cofre, _)) => {
            if !cofre.pronto() {
                return Err("cofre não inicializou".to_owned());
            }
            Ok(Some(cofre))
        }
        Err(_) if tentou_gerar.get() => Ok(None),
        Err(e) => Err(format!("abrir cofre.key: {}", e.mensagem)),
    }
}

/// Monta o cofre unificado a partir da [`crate::config::Config`] do serviço.
pub fn montar_cofre_da_config(
    cfg: &crate::config::Config,
    permitir_gerar: bool,
) -> Result<Cofre, String> {
    let (cofre, _) = montar_cofre_n2(
        &cfg.pasta_dados,
        cfg.cadernos.c5_cofres.versao_ativa_efetiva(),
        &cfg.cadernos.c5_cofres.versoes_anteriores,
        None,
        permitir_gerar,
    )?;
    Ok(cofre)
}

impl EstadoAgentes {
    /// Caminho canônico compartilhado com `NucleoDominio` (`ConfigNucleoDominio::da_config`:
    /// `<pasta_dados>/nucleo-n2/cofre.key`).
    pub fn caminho_cofre_key(pasta_dados: &Path) -> PathBuf {
        pasta_dados.join("nucleo-n2").join("cofre.key")
    }

    pub fn novo(pasta_dados: &Path, semente_servidor: &[u8]) -> Result<Self, String> {
        let (cofre, _) = montar_cofre_n2(pasta_dados, 1, &[], None, true)?;
        Self::novo_com_cofre(Arc::new(cofre), semente_servidor)
    }

    pub fn da_config(cfg: &crate::config::Config, semente_servidor: &[u8]) -> Result<Self, String> {
        let cofre = montar_cofre_da_config(cfg, true)?;
        Self::novo_com_cofre(Arc::new(cofre), semente_servidor)
    }

    pub fn novo_com_cofre(cofre: Arc<Cofre>, semente_servidor: &[u8]) -> Result<Self, String> {
        if !cofre.pronto() {
            return Err("cofre agentes não inicializou".to_owned());
        }

        let mut h_idem = Sha256::new();
        h_idem.update(b"orq-c10-idem-hmac-v1\0");
        h_idem.update(semente_servidor);
        let chave_hmac_idem: [u8; 32] = h_idem.finalize().into();

        let mut h_id = Sha256::new();
        h_id.update(b"orq-c10-identidade-chave-v1\0");
        h_id.update(semente_servidor);
        let chave_identidade: [u8; 32] = h_id.finalize().into();

        Ok(Self {
            codigos_login: Mutex::new(HashMap::new()),
            conferencias_em_voo: Mutex::new(HashMap::new()),
            aberturas_chave_em_voo: Mutex::new(HashMap::new()),
            chaves_candidatas_em_voo: Mutex::new(HashMap::new()),
            prox_token_chave: AtomicU64::new(1),
            travas_sessao: Mutex::new(HashMap::new()),
            travas_perfil: Mutex::new(HashMap::new()),
            taxa_logins: Mutex::new(HashMap::new()),
            taxa_conferencia: Mutex::new(HashMap::new()),
            taxa_verificacao_concluida: Mutex::new(HashMap::new()),
            taxa_verificacao: Mutex::new(HashMap::new()),
            cache_consumo: Mutex::new(HashMap::new()),
            saude_perfil_recente: Mutex::new(HashMap::new()),
            tentativas_failover_parada: Mutex::new(HashMap::new()),
            recuperacao_parada_tentativas: Mutex::new(HashMap::new()),
            retomada_reinicio_tentativas: Mutex::new(HashMap::new()),
            acordar_esperas: Arc::new(tokio::sync::Notify::new()),
            filas_eventos_nos: Mutex::new(HashMap::new()),
            workers_eventos_ativos: Arc::new(AtomicUsize::new(0)),
            workers_eventos_notify: Arc::new(tokio::sync::Notify::new()),
            cofre,
            chave_hmac_idem: Zeroizing::new(chave_hmac_idem),
            chave_identidade: Zeroizing::new(chave_identidade),
        })
    }

    pub fn chave_identidade(&self) -> &[u8] {
        self.chave_identidade.as_slice()
    }

    /// Calcula resumo HMAC-SHA256 para `idempotencia_http.corpo_sha256` quando o pedido
    /// contém segredos (`codigo`, `chave.valor`), evitando gravar ou expor digest simples (`C10-05.6`).
    pub fn resumo_corpo_idempotencia(&self, dados_canonicos: &str) -> String {
        let Ok(mut mac) = <HmacSha256 as KeyInit>::new_from_slice(self.chave_hmac_idem.as_slice())
        else {
            return util::sha256_hex(dados_canonicos.as_bytes());
        };
        mac.update(dados_canonicos.as_bytes());
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub fn trava_sessao(&self, sessao_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = travar(&self.travas_sessao);
        if map.len() > 2048 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        map.entry(sessao_id.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// S7: serializa operações `perfil.conferir` e rotação de chave candidata por `(no_id, perfil)`.
    pub fn trava_perfil(&self, no_id: &str, perfil: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = travar(&self.travas_perfil);
        if map.len() > 2048 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        map.entry((no_id.to_owned(), perfil.to_owned()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// H13: aguarda até `prazo` a drenagem dos workers FIFO de `enfileirar_eventos_no` no shutdown.
    pub async fn aguardar_drenagem_eventos(&self, prazo: Duration) {
        let fim = Instant::now() + prazo;
        while self.workers_eventos_ativos.load(Ordering::Acquire) > 0 {
            let Some(restante) = fim.checked_duration_since(Instant::now()) else {
                break;
            };
            let notified = self.workers_eventos_notify.notified();
            if self.workers_eventos_ativos.load(Ordering::Acquire) == 0 {
                break;
            }
            if tokio::time::timeout(restante, notified).await.is_err() {
                break;
            }
        }
    }

    /// Indica se a fila FIFO de pós-processamento de eventos deste nó atingiu o teto (`M1-R2`).
    pub fn fila_eventos_cheia(&self, no_id: &str) -> bool {
        let fila_opt = travar(&self.filas_eventos_nos).get(no_id).cloned();
        fila_opt.is_some_and(|f| travar(&f).lotes.len() >= TETO_FILA_EVENTOS_NO)
    }

    /// Enfileira um lote já gravado em `nucleo.db` no worker FIFO serializado por `no_id` (`M1-R2`).
    /// Não bloqueia `laco()`, preserva ordem estrita mesmo em reconexão (`Substituida`) e encerra
    /// a task assim que a fila esvazia (zero vazamento de `Arc<Srv>`).
    pub fn enfileirar_eventos_no(&self, srv: &Arc<Srv>, no_id: &str, lote: Vec<Value>) {
        if lote.is_empty() {
            return;
        }
        let fila_no = {
            let mut mapa = travar(&self.filas_eventos_nos);
            if mapa.len() > 256 {
                mapa.retain(|k, v| {
                    if k == no_id {
                        return true;
                    }
                    let st = travar(v);
                    st.ativo || !st.lotes.is_empty()
                });
            }
            mapa.entry(no_id.to_owned())
                .or_insert_with(|| {
                    Arc::new(Mutex::new(FilaEventosNoEstado {
                        lotes: VecDeque::new(),
                        ativo: false,
                    }))
                })
                .clone()
        };
        let deve_subir = {
            let mut st = travar(&fila_no);
            st.lotes.push_back(lote);
            if !st.ativo {
                st.ativo = true;
                true
            } else {
                false
            }
        };
        if deve_subir {
            self.workers_eventos_ativos.fetch_add(1, Ordering::AcqRel);
            let guarda_w = GuardaWorkerEventos {
                ativos: self.workers_eventos_ativos.clone(),
                notify: self.workers_eventos_notify.clone(),
            };
            let srv_w = srv.clone();
            let no_w = no_id.to_owned();
            tokio::spawn(async move {
                let _guarda = guarda_w;
                loop {
                    let prox = {
                        let mut st = travar(&fila_no);
                        match st.lotes.pop_front() {
                            Some(l) => l,
                            None => {
                                st.ativo = false;
                                return;
                            }
                        }
                    };
                    processar_eventos_lote_no(&srv_w, &no_w, &prox).await;
                }
            });
        }
    }

    /// Registra uso de tentativa de login (`5` por `15 min` por pessoa, `TC10-04`).
    pub fn contar_taxa_login(&self, pessoa: &str) -> Result<(), u64> {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_TAXA_LOGIN_S);
        let mut map = travar(&self.taxa_logins);
        let fila = map.entry(pessoa.to_owned()).or_default();
        while fila
            .front()
            .is_some_and(|t| agora.duration_since(*t) >= janela)
        {
            fila.pop_front();
        }
        if fila.len() >= MAX_LOGINS_EM_15_MIN {
            let espera = fila
                .front()
                .map(|t| {
                    janela
                        .saturating_sub(agora.duration_since(*t))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(espera);
        }
        fila.push_back(agora);
        Ok(())
    }

    /// Registra conferência de conta (`6` por `10 min` por `(conta_id, no_id)`, `C10-22.8`).
    pub fn contar_taxa_conferencia(&self, conta_id: &str, no_id: &str) -> Result<(), u64> {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_CONFERENCIA_S);
        let mut map = travar(&self.taxa_conferencia);
        let fila = map
            .entry((conta_id.to_owned(), no_id.to_owned()))
            .or_default();
        while fila
            .front()
            .is_some_and(|t| agora.duration_since(*t) >= janela)
        {
            fila.pop_front();
        }
        if fila.len() >= MAX_CONFERENCIAS_10_MIN {
            let espera = fila
                .front()
                .map(|t| {
                    janela
                        .saturating_sub(agora.duration_since(*t))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(espera);
        }
        fila.push_back(agora);
        Ok(())
    }

    /// Balde dedicado para `POST .../verificacao-concluida` (`3` por `10 min` por `(conta_id, no_id)`,
    /// `C10-22.6`, `M6` revisão R1), isolado do balde de `/conferir`.
    pub fn contar_taxa_verificacao_concluida(
        &self,
        conta_id: &str,
        no_id: &str,
    ) -> Result<(), u64> {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_CONFERENCIA_S);
        let mut map = travar(&self.taxa_verificacao_concluida);
        let fila = map
            .entry((conta_id.to_owned(), no_id.to_owned()))
            .or_default();
        while fila
            .front()
            .is_some_and(|t| agora.duration_since(*t) >= janela)
        {
            fila.pop_front();
        }
        if fila.len() >= MAX_VERIFICACAO_CONCLUIDA_10_MIN {
            let espera = fila
                .front()
                .map(|t| {
                    janela
                        .saturating_sub(agora.duration_since(*t))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(60);
            return Err(espera);
        }
        fila.push_back(agora);
        Ok(())
    }

    pub fn ler_cache_consumo(&self, chave: &str) -> Option<Value> {
        let agora = Instant::now();
        let ttl = Duration::from_secs(TTL_CACHE_CONSUMO_S);
        let mut map = travar(&self.cache_consumo);
        map.retain(|_, (ts, _)| agora.duration_since(*ts) < ttl);
        map.get(chave).map(|(_, v)| v.clone())
    }

    pub fn gravar_cache_consumo(&self, chave: String, valor: Value) {
        let agora = Instant::now();
        let ttl = Duration::from_secs(TTL_CACHE_CONSUMO_S);
        let mut map = travar(&self.cache_consumo);
        map.retain(|_, (ts, _)| agora.duration_since(*ts) < ttl);
        if map.len() >= 256 {
            map.clear();
        }
        map.insert(chave, (agora, valor));
    }

    pub fn invalidar_cache_consumo(&self) {
        travar(&self.cache_consumo).clear();
    }

    /// Registra sonda de verificação (`1` por `10 s` por `(conta_id, no_id)`, `EP12-04`).
    pub fn contar_taxa_verificacao(&self, conta_id: &str, no_id: &str) -> Result<(), u64> {
        let agora = Instant::now();
        let janela = Duration::from_secs(INTERVALO_SONDA_VERIFICACAO_S);
        let mut map = travar(&self.taxa_verificacao);
        let chave = (conta_id.to_owned(), no_id.to_owned());
        if let Some(ult) = map.get(&chave) {
            let dec = agora.duration_since(*ult);
            if dec < janela {
                return Err(janela.saturating_sub(dec).as_secs().max(1));
            }
        }
        map.insert(chave, agora);
        Ok(())
    }

    pub fn registrar_sessao_saudavel(&self, no_id: &str, perfil: &str, sessao: &str) {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_SUSPEITA_RENOVACAO_S);
        let mut map = travar(&self.saude_perfil_recente);
        let entry = map
            .entry((no_id.to_owned(), perfil.to_owned()))
            .or_default();
        entry.retain(|_, t| agora.duration_since(*t) < janela);
        entry.insert(sessao.to_owned(), agora);
    }

    pub fn ha_outra_sessao_saudavel(
        &self,
        no_id: &str,
        perfil: &str,
        excluir_sessao: Option<&str>,
    ) -> bool {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_SUSPEITA_RENOVACAO_S);
        let mut map = travar(&self.saude_perfil_recente);
        let Some(entry) = map.get_mut(&(no_id.to_owned(), perfil.to_owned())) else {
            return false;
        };
        entry.retain(|_, t| agora.duration_since(*t) < janela);
        entry
            .keys()
            .any(|s| excluir_sessao.is_none_or(|ex| s != ex))
    }

    pub fn guardar_codigo_login(&self, login_id: &str, tentativa: u32, codigo: SegredoVolatil) {
        travar(&self.codigos_login).insert(
            login_id.to_owned(),
            CodigoEmVoo {
                tentativa,
                codigo,
                criado_em: Instant::now(),
            },
        );
    }

    pub fn retirar_codigo_login(&self, login_id: &str, tentativa: u32) -> Option<SegredoVolatil> {
        let agora = Instant::now();
        let ttl = Duration::from_secs(TTL_CODIGO_RAM_S);
        let mut map = travar(&self.codigos_login);
        map.retain(|_, v| agora.duration_since(v.criado_em) < ttl);
        let casa = map
            .get(login_id)
            .is_some_and(|v| v.tentativa == tentativa && agora.duration_since(v.criado_em) < ttl);
        if casa {
            map.remove(login_id).map(|v| v.codigo)
        } else {
            None
        }
    }

    pub fn limpar_codigo_login(&self, login_id: &str) {
        travar(&self.codigos_login).remove(login_id);
    }

    /// Marca `conta_id` como já tentada na parada por limite atual de `sessao_id` (`PLT-AGT-21`)
    /// e devolve o conjunto completo das contas já tentadas (TTL 30 min).
    pub fn marcar_e_listar_tentadas_parada(
        &self,
        sessao_id: &str,
        conta_id: &str,
    ) -> HashSet<String> {
        let agora = Instant::now();
        let ttl = Duration::from_secs(1800);
        let mut map = travar(&self.tentativas_failover_parada);
        map.retain(|_, (ts, _)| agora.duration_since(*ts) < ttl);
        let entry = map
            .entry(sessao_id.to_owned())
            .or_insert_with(|| (agora, HashSet::new()));
        entry.0 = agora;
        entry.1.insert(conta_id.to_owned());
        entry.1.clone()
    }

    pub fn limpar_tentadas_parada(&self, sessao_id: &str) {
        travar(&self.tentativas_failover_parada).remove(sessao_id);
        travar(&self.recuperacao_parada_tentativas).remove(sessao_id);
        travar(&self.retomada_reinicio_tentativas).remove(sessao_id);
    }

    pub fn estado_retomada_reinicio(&self, sessao_id: &str) -> EstadoRetomadaReinicio {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_RETOMADA_REINICIO_S);
        let espera = Duration::from_secs(ESPERA_ENTRE_RETOMADAS_REINICIO_S);
        let mut map = travar(&self.retomada_reinicio_tentativas);
        let Some(fila) = map.get_mut(sessao_id) else {
            return EstadoRetomadaReinicio::Pronta;
        };
        while fila
            .front()
            .is_some_and(|t| agora.duration_since(*t) >= janela)
        {
            fila.pop_front();
        }
        if fila.is_empty() {
            map.remove(sessao_id);
            return EstadoRetomadaReinicio::Pronta;
        }
        if fila.len() >= MAX_RETOMADAS_REINICIO_JANELA {
            return EstadoRetomadaReinicio::Esgotada;
        }
        if fila
            .back()
            .is_some_and(|t| agora.duration_since(*t) < espera)
        {
            return EstadoRetomadaReinicio::EmEspera;
        }
        EstadoRetomadaReinicio::Pronta
    }

    pub fn registrar_retomada_reinicio(&self, sessao_id: &str) -> usize {
        let agora = Instant::now();
        let janela = Duration::from_secs(JANELA_RETOMADA_REINICIO_S);
        let mut map = travar(&self.retomada_reinicio_tentativas);
        map.retain(|_, f| {
            while f
                .front()
                .is_some_and(|t| agora.duration_since(*t) >= janela)
            {
                f.pop_front();
            }
            !f.is_empty()
        });
        let fila = map.entry(sessao_id.to_owned()).or_default();
        fila.push_back(agora);
        fila.len()
    }

    pub fn limpar_recuperacao_paradas(&self) {
        travar(&self.recuperacao_parada_tentativas).clear();
    }

    pub fn registrar_tentativa_recuperacao_parada(&self, sessao_id: &str) -> u32 {
        let agora = Instant::now();
        let mut map = travar(&self.recuperacao_parada_tentativas);
        map.retain(|_, (ts, _)| agora.duration_since(*ts) < Duration::from_secs(7_200));
        let entry = map.entry(sessao_id.to_owned()).or_insert((agora, 0));
        entry.0 = agora;
        entry.1 = entry.1.saturating_add(1);
        entry.1
    }

    pub fn pode_tentar_recuperacao_parada(&self, sessao_id: &str) -> bool {
        let map = travar(&self.recuperacao_parada_tentativas);
        let Some((ts, n)) = map.get(sessao_id) else {
            return true;
        };
        if *n >= 5 {
            return ts.elapsed() >= Duration::from_secs(1_800);
        }
        let espera_s: u64 = match *n {
            1 => 60,
            2 => 180,
            3 => 600,
            _ => 1_200,
        };
        ts.elapsed() >= Duration::from_secs(espera_s)
    }
}

/// Guarda RAII para marcar `(no_id, perfil_nome)` com `perfil.conferir` em voo (`C10-28.1`).
/// Usa contagem de referências para suportar conferências concorrentes sem colisões.
pub struct GuardaConferenciaEmVoo {
    agentes: Arc<EstadoAgentes>,
    chave: (String, String),
}

impl GuardaConferenciaEmVoo {
    pub fn entrar(agentes: Arc<EstadoAgentes>, no_id: &str, perfil: &str) -> Self {
        let chave = (no_id.to_owned(), perfil.to_owned());
        let mut map = travar(&agentes.conferencias_em_voo);
        *map.entry(chave.clone()).or_insert(0) += 1;
        drop(map);
        Self { agentes, chave }
    }
}

impl Drop for GuardaConferenciaEmVoo {
    fn drop(&mut self) {
        let mut map = travar(&self.agentes.conferencias_em_voo);
        if let Some(c) = map.get_mut(&self.chave) {
            if *c <= 1 {
                map.remove(&self.chave);
            } else {
                *c -= 1;
            }
        }
    }
}

/// Guarda RAII chaveada por `(no_id, perfil_nome)` com token único para autorizar
/// `credencial_agente.obter { finalidade: "sessao" }` (`C3` revisão R1).
pub struct GuardaAberturaChaveEmVoo {
    agentes: Arc<EstadoAgentes>,
    chave: (String, String),
    token: u64,
}

impl GuardaAberturaChaveEmVoo {
    pub fn entrar(
        agentes: Arc<EstadoAgentes>,
        no_id: &str,
        perfil: &str,
        conta_id: &str,
        dono_pessoa: &str,
    ) -> Self {
        let chave = (no_id.to_owned(), perfil.to_owned());
        let token = agentes.prox_token_chave.fetch_add(1, Ordering::Relaxed);
        let agora = Instant::now();
        let mut map = travar(&agentes.aberturas_chave_em_voo);
        let lista = map.entry(chave.clone()).or_default();
        lista.retain(|e| e.expira_em > agora);
        lista.push(AberturaChaveEmVoo {
            token,
            conta_id: conta_id.to_owned(),
            dono_pessoa: dono_pessoa.to_owned(),
            expira_em: agora + Duration::from_secs(120),
        });
        drop(map);
        Self {
            agentes,
            chave,
            token,
        }
    }
}

impl Drop for GuardaAberturaChaveEmVoo {
    fn drop(&mut self) {
        let mut map = travar(&self.agentes.aberturas_chave_em_voo);
        if let Some(lista) = map.get_mut(&self.chave) {
            lista.retain(|e| e.token != self.token);
            if lista.is_empty() {
                map.remove(&self.chave);
            }
        }
    }
}

/// Guarda RAII que mantém uma chave candidata em RAM durante `PUT .../chave` (`A7` revisão R1),
/// permitindo que `perfil.conferir` teste a chave candidata via `credencial_agente.obter`
/// sem sobrescrever `chaves_cofre` antes da confirmação.
pub struct GuardaChaveCandidataEmVoo {
    agentes: Arc<EstadoAgentes>,
    chave: (String, String),
    token: u64,
}

impl GuardaChaveCandidataEmVoo {
    /// S7: rejeita sobreposição concorrente em RAM (além da serialização por `trava_perfil`).
    pub fn entrar(
        agentes: Arc<EstadoAgentes>,
        no_id: &str,
        perfil: &str,
        segredo: SegredoVolatil,
    ) -> Result<Self, ErroApi> {
        let chave = (no_id.to_owned(), perfil.to_owned());
        let token = agentes.prox_token_chave.fetch_add(1, Ordering::Relaxed);
        let agora = Instant::now();
        let mut map = travar(&agentes.chaves_candidatas_em_voo);
        map.retain(|_, (_, _, exp)| *exp > agora);
        if map.contains_key(&chave) {
            return Err(ErroApi::novo(
                409,
                "conta.operacao_em_andamento",
                "Já existe rotação ou conferência de chave em andamento para este perfil.",
                true,
            ));
        }
        map.insert(
            chave.clone(),
            (token, segredo, agora + Duration::from_secs(90)),
        );
        drop(map);
        Ok(Self {
            agentes,
            chave,
            token,
        })
    }
}

impl Drop for GuardaChaveCandidataEmVoo {
    fn drop(&mut self) {
        let mut map = travar(&self.agentes.chaves_candidatas_em_voo);
        if map
            .get(&self.chave)
            .is_some_and(|(tok, _, _)| *tok == self.token)
        {
            map.remove(&self.chave);
        }
    }
}

// =========================================================================
// Helpers canônicos (JSON, ids, desafios, auditoria, avisos)
// =========================================================================

pub fn novo_id_c10(prefixo: &str) -> Result<String, ErroApi> {
    let bytes = util::aleatorio::<12>().map_err(|e| ErroApi::interno(&e))?;
    let mut hex = String::with_capacity(24);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("{prefixo}_{hex}"))
}

pub fn novo_etag() -> Result<String, ErroApi> {
    let bytes = util::aleatorio::<8>().map_err(|e| ErroApi::interno(&e))?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub fn nome_perfil_para_conta(conta_id: &str) -> String {
    format!("c10-{conta_id}")
}

/// Canonicaliza um `Value` com chaves ordenadas recursivamente para gerar `acao_hash_sha256` determinístico.
pub fn json_canonico(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let ordenado: BTreeMap<&String, Value> =
                map.iter().map(|(k, val)| (k, ordenar_value(val))).collect();
            serde_json::to_string(&ordenado).unwrap_or_else(|_| "{}".to_owned())
        }
        _ => serde_json::to_string(&ordenar_value(v)).unwrap_or_else(|_| "null".to_owned()),
    }
}

fn ordenar_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut btree: BTreeMap<String, Value> = BTreeMap::new();
            for (k, val) in map {
                btree.insert(k.clone(), ordenar_value(val));
            }
            let mut novo = Map::new();
            for (k, val) in btree {
                novo.insert(k, val);
            }
            Value::Object(novo)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(ordenar_value).collect()),
        outro => outro.clone(),
    }
}

/// Rejeita objeto JSON com qualquer chave fora da lista fechada (`C10-30`, `400 pedido.campo_invalido`).
pub fn validar_campos_permitidos<'a>(
    v: &'a Value,
    permitidos: &[&str],
) -> Result<&'a Map<String, Value>, ErroApi> {
    let Some(obj) = v.as_object() else {
        return Err(erro_campo_invalido("/"));
    };
    for k in obj.keys() {
        if !permitidos.contains(&k.as_str()) {
            return Err(erro_campo_invalido(&format!("/{k}")));
        }
    }
    Ok(obj)
}

/// Encaminha um comando ao nó gerando automaticamente `chave` de idempotência quando o contrato
/// declara `muda_estado = true` (`S-29`, `C10-26`).
pub async fn encaminhar_no(
    srv: &Arc<Srv>,
    no: &str,
    nome: &str,
    dados: Value,
    prazo: Duration,
) -> Result<crate::comandos::Resultado, ErroApi> {
    let chave = if motor_contrato::contrato::comando(nome).is_some_and(|c| c.muda_estado) {
        Some(util::novo_id("k").map_err(|e| ErroApi::interno(&e))?)
    } else {
        None
    };
    crate::comandos::encaminhar(srv, no, nome, dados, chave, prazo).await
}

/// Deriva o `EscopoCofre` HKDF-v2 canônico de `chaves_cofre` (alinhado a `C5-41` / `NucleoDominio`).
pub fn escopo_cofre_chave(escopo_chave: &str, dono_ou_app_id: &str) -> EscopoCofre {
    match escopo_chave {
        "time" => EscopoCofre::Time("_".to_owned()),
        "restrito" => EscopoCofre::Personalizado {
            escopo: "restrito".to_owned(),
            id: dono_ou_app_id.to_owned(),
        },
        _ => EscopoCofre::Pessoa(dono_ou_app_id.to_ascii_lowercase()),
    }
}

/// Deriva o escopo criptográfico HKDF-v2 para cifrar/abrir chave de API da conta (`C10-10`, `H11`).
pub fn escopo_cofre_conta(escopo_conta: &str, dono_pessoa: Option<&str>) -> EscopoCofre {
    if escopo_conta == "time" {
        escopo_cofre_chave("time", "_")
    } else {
        escopo_cofre_chave("pessoal", dono_pessoa.unwrap_or("_"))
    }
}

pub fn erro_campo_invalido(campo: &str) -> ErroApi {
    let msg = format!("Campo ausente, inválido ou desconhecido: {campo}.");
    ErroApi::novo(400, "pedido.campo_invalido", &msg, false).com_detalhes(json!({ "campo": campo }))
}

pub fn erro_com_detalhes(
    status: u16,
    codigo: &str,
    mensagem: impl Into<String>,
    pode_repetir: bool,
    detalhes: Value,
) -> ErroApi {
    let msg = mensagem.into();
    ErroApi::novo(status, codigo, &msg, pode_repetir).com_detalhes(detalhes)
}

/// Sessão que está servindo uma rotina: o primeiro pedido dela veio com `origem = "rotina"`
/// (inclusive continuação aberta pela troca no limite) ou o último item entregue na conversa
/// ligada a ela é de rotina. A troca automática no limite usa isto para não levar a rotina a um
/// agente sem `rotinas_suportadas` (conversas #104234/#104535/#104539/#104575, 21-22/12).
pub async fn sessao_serve_rotina(pool: &SqlitePool, sessao_id: &str, sessao: &Value) -> bool {
    if sessao["primeiro_pedido"]["origem"].as_str() == Some("rotina") {
        return true;
    }
    let origem: Option<String> = sqlx::query_scalar(
        "SELECT i.origem FROM itens i JOIN conversas c ON c.id = i.conversa_id \
          WHERE c.sessao = ?1 AND i.estado IN ('entregando', 'entregue') \
          ORDER BY i.id DESC LIMIT 1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    origem.as_deref() == Some("rotina")
}

/// Traduz `RAISE(ABORT, '...')` dos gatilhos SQLite da migração `050` para `ErroApi` (`C10-31`).
pub fn traduzir_erro_sql(err: &sqlx::Error) -> ErroApi {
    let msg = err.to_string();
    let mapeados: &[(&str, u16, &str, bool)] = &[
        (
            "teto_pessoa.quem_define",
            403,
            "Só o dono (conta pessoal) ou um administrador (conta do time) define teto por pessoa.",
            false,
        ),
        (
            "concessao.revogacao_invalida",
            403,
            "Só o dono, quem recebeu ou um administrador revoga este compartilhamento.",
            false,
        ),
        (
            "conta.tipo_desligado",
            422,
            "Tipo de conta desligado.",
            false,
        ),
        (
            "conta.provedor_desligado",
            422,
            "Provedor desligado nesta instalação.",
            false,
        ),
        (
            "conta.dono_inelegivel",
            403,
            "Conta pessoal exige pessoa ativa com acesso completo.",
            false,
        ),
        (
            "conta.requer_administrador",
            403,
            "Operação restrita a administrador.",
            false,
        ),
        (
            "conta.teto_pessoal",
            422,
            "Limite de contas pessoais deste provedor atingido.",
            false,
        ),
        (
            "conta.teto_time",
            422,
            "Limite de contas do time deste provedor atingido.",
            false,
        ),
        (
            "conta.chave_incoerente",
            422,
            "Chave de API incompatível com o escopo da conta.",
            false,
        ),
        (
            "conta.identidade_em_outro_escopo",
            409,
            "Esta identidade de fornecedor já está registrada em outro escopo.",
            false,
        ),
        (
            "conta.identidade_imutavel",
            409,
            "A identidade da conta não pode mudar após ser identificada.",
            false,
        ),
        (
            "conta.em_remocao",
            409,
            "A conta já está em remoção.",
            false,
        ),
        (
            "conta.remocao_fora_de_ordem",
            409,
            "A conta precisa concluir a fase 1 de remoção antes de ser apagada.",
            false,
        ),
        (
            "conta.acesso_invalido",
            422,
            "Pessoa inelegível para a lista de acesso.",
            false,
        ),
        (
            "perfil.isolamento_no",
            403,
            "Nó inválido ou sem permissão de manutenção.",
            false,
        ),
        (
            "provedor.desligado_no_no",
            409,
            "Provedor desligado neste nó.",
            false,
        ),
        (
            "perfil.identidade_desconhecida",
            422,
            "Não é possível provar que o perfil não pertence à conta do time.",
            false,
        ),
        (
            "provedor.liberacao_invalida",
            409,
            "Liberação exige prova de isolamento aprovada após o desligamento.",
            false,
        ),
        (
            "login.em_andamento_no_no",
            409,
            "Já existe um fluxo de login em andamento neste nó.",
            true,
        ),
        (
            "login.teto_instalacao",
            429,
            "Limite simultâneo de fluxos de login na instalação atingido.",
            true,
        ),
        (
            "login.sem_vaga",
            429,
            "Sem vaga disponível para assumir este fluxo de login agora.",
            true,
        ),
        (
            "login.alcance_perdido",
            409,
            "Quem solicitou o fluxo perdeu alcance ou o nó/provedor deixou de estar disponível.",
            false,
        ),
        (
            "login.transicao_invalida",
            409,
            "Ação incompatível com o estado atual do fluxo de login.",
            false,
        ),
        (
            "login.abertura_invalida",
            409,
            "Não foi possível abrir o fluxo de login neste estado.",
            false,
        ),
        (
            "login.condutor_invalido",
            403,
            "Somente administrador ativo pode assumir este fluxo.",
            false,
        ),
        (
            "padrao.conta_inelegivel",
            422,
            "Esta conta não pode ser definida como padrão.",
            false,
        ),
        (
            "conversa.conta_inelegivel",
            422,
            "Conta inelegível para esta conversa.",
            false,
        ),
        (
            "fila.conta_inacessivel",
            422,
            "Conta fora do alcance da pessoa para a fila de contingência.",
            false,
        ),
        (
            "fila.api_requer_confirmacao",
            422,
            "Conta por chave de API exige confirmação de cobrança para entrar na fila.",
            false,
        ),
        (
            "regra.requer_administrador",
            403,
            "Somente administrador ativo pode definir regras.",
            false,
        ),
    ];
    for &(cod, st, texto, rep) in mapeados {
        if msg.contains(cod) {
            if cod == "perfil.identidade_desconhecida" {
                return erro_com_detalhes(
                    st,
                    "perfil.importacao_recusada",
                    texto,
                    rep,
                    json!({ "motivo": "identidade_desconhecida", "saida": "conectar" }),
                );
            }
            return ErroApi::novo(st, cod, texto, rep);
        }
    }
    if msg.contains("uq_ag_contas_identidade") {
        return ErroApi::novo(
            409,
            "conta.ja_conectada",
            "Esta conta do fornecedor já está conectada neste escopo.",
            false,
        );
    }
    if msg.contains("uq_ag_logins_no_ativo") || msg.contains("uq_ag_logins_conta_no_vivo") {
        return ErroApi::novo(
            409,
            "login.em_andamento",
            "Já existe um fluxo de login ativo para este nó ou conta.",
            true,
        );
    }
    ErroApi::interno(&format!("erro ao gravar contas de agentes: {msg}"))
}

/// Grava linha append-only em `eventos.db::agentes_contas_auditoria` (`C10-32.3`).
#[allow(clippy::too_many_arguments)]
pub async fn auditar_agentes(
    srv: &Srv,
    pessoa: &str,
    tipo_ator: &str,
    acao: &str,
    conta_id: &str,
    provedor: &str,
    no_id: &str,
    login_id: &str,
    resultado: &str,
    codigo_erro: &str,
    detalhe: &str,
) {
    let pessoa_limpa: String = if pessoa.is_empty() {
        "sistema".to_owned()
    } else {
        pessoa.chars().take(128).collect()
    };
    let detalhe_seguro = redigir_detalhe_auditoria(detalhe);
    let conta_limpa: String = conta_id.chars().take(64).collect();
    let prov_limpo: String = provedor.chars().take(48).collect();
    let no_limpo: String = no_id.chars().take(128).collect();
    let login_limpo: String = login_id.chars().take(64).collect();
    let erro_limpo: String = codigo_erro.chars().take(64).collect();
    let em = util::agora_unix();
    if let Err(e) = sqlx::query(
        "INSERT INTO agentes_contas_auditoria \
         (pessoa, tipo_ator, acao, conta_id, provedor, no_id, login_id, resultado, codigo_erro, detalhe, em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(&pessoa_limpa)
    .bind(tipo_ator)
    .bind(acao)
    .bind(&conta_limpa)
    .bind(&prov_limpo)
    .bind(&no_limpo)
    .bind(&login_limpo)
    .bind(resultado)
    .bind(&erro_limpo)
    .bind(&detalhe_seguro)
    .bind(em)
    .execute(srv.banco.pool_eventos())
    .await
    {
        util::registrar(&format!("falha ao gravar agentes_contas_auditoria: {e}"));
    }
}

/// Emite aviso deduplicado em `avisos_central` + `avisos_contadores` (`C10-32.4`, `C6-16`).
#[allow(clippy::too_many_arguments)]
pub async fn emitir_aviso_dedup(
    srv: &Srv,
    destinatario: &str,
    origem_tipo: &str,
    origem_id: &str,
    chave_dedupe: &str,
    gravidade: &str,
    titulo: &str,
    detalhe: &str,
    rota_destino: &str,
    janela_s: i64,
) {
    let pool = srv.banco.pool_nucleo();
    let existe_pessoa: Option<String> = sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas WHERE pessoa = ?1 AND estado = 'ativa' AND escopo_acesso = 'completo'",
    )
    .bind(destinatario)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    if existe_pessoa.is_none() {
        return;
    }

    let titulo_seguro: String = redigir_detalhe_auditoria(titulo)
        .chars()
        .take(140)
        .collect();
    let detalhe_seguro: String = redigir_detalhe_auditoria(detalhe)
        .chars()
        .take(300)
        .collect();

    let agora = util::agora_unix();
    let corte = agora.saturating_sub(janela_s.max(1));
    let existente: Option<(String, String)> = sqlx::query_as(
        "SELECT id, detalhe FROM avisos_central \
         WHERE destinatario = ?1 AND origem_tipo = ?2 AND origem_id = ?3 \
           AND chave_dedupe = ?4 AND criado_em >= ?5 \
         ORDER BY criado_em DESC LIMIT 1",
    )
    .bind(destinatario)
    .bind(origem_tipo)
    .bind(origem_id)
    .bind(chave_dedupe)
    .bind(corte)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if let Some((aviso_id, detalhe_atual)) = existente {
        let atualizar_detalhe = !detalhe_seguro.is_empty()
            && (detalhe_atual.contains("()")
                || detalhe_atual.is_empty()
                || !(detalhe_atual.contains('(') && !detalhe_seguro.contains('(')));
        if atualizar_detalhe {
            let _ = sqlx::query(
                "UPDATE avisos_central \
                    SET ocorrencias = ocorrencias + 1, atualizado_em = ?1, detalhe = ?2 \
                  WHERE id = ?3",
            )
            .bind(agora)
            .bind(&detalhe_seguro)
            .bind(&aviso_id)
            .execute(pool)
            .await;
        } else {
            let _ = sqlx::query(
                "UPDATE avisos_central SET ocorrencias = ocorrencias + 1, atualizado_em = ?1 WHERE id = ?2",
            )
            .bind(agora)
            .bind(&aviso_id)
            .execute(pool)
            .await;
        }
        return;
    }

    let Ok(id) = novo_id_c10("av") else { return };
    let Ok(ref_bytes) = util::aleatorio::<24>() else {
        return;
    };
    let mut ref_push = String::with_capacity(48);
    for b in ref_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut ref_push, "{b:02x}");
    }
    let rota_segura = if rota_destino.starts_with('/')
        && !rota_destino.starts_with("//")
        && !rota_destino.contains('\\')
    {
        rota_destino
    } else {
        ""
    };

    if sqlx::query(
        "INSERT INTO avisos_central \
         (id, ref_push, destinatario, origem_tipo, origem_id, categoria_push, gravidade, \
          chave_dedupe, titulo, detalhe, rota_destino, ocorrencias, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'aviso', ?6, ?7, ?8, ?9, ?10, 1, ?11, ?11)",
    )
    .bind(&id)
    .bind(&ref_push)
    .bind(destinatario)
    .bind(origem_tipo)
    .bind(origem_id)
    .bind(gravidade)
    .bind(chave_dedupe)
    .bind(&titulo_seguro)
    .bind(&detalhe_seguro)
    .bind(rota_segura)
    .bind(agora)
    .execute(pool)
    .await
    .is_ok()
    {
        let inc_crit = if gravidade == "critico" { 1 } else { 0 };
        let inc_rot = if origem_tipo == "rotina" { 1 } else { 0 };
        let _ = sqlx::query(
            "INSERT INTO avisos_contadores \
             (pessoa, nao_lidos_total, nao_lidos_rotinas, nao_lidos_criticos, atualizado_em) \
             VALUES (?1, 1, ?2, ?3, ?4) \
             ON CONFLICT(pessoa) DO UPDATE SET \
                 nao_lidos_total = avisos_contadores.nao_lidos_total + 1, \
                 nao_lidos_rotinas = avisos_contadores.nao_lidos_rotinas + excluded.nao_lidos_rotinas, \
                 nao_lidos_criticos = avisos_contadores.nao_lidos_criticos + excluded.nao_lidos_criticos, \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(destinatario)
        .bind(inc_rot)
        .bind(inc_crit)
        .bind(agora)
        .execute(pool)
        .await;

        srv.avisar(
            "aviso.criado",
            json!({
                "id": id,
                "origem_tipo": origem_tipo,
                "origem_id": origem_id,
                "gravidade": gravidade,
                "titulo": titulo_seguro,
                "rota_destino": rota_segura,
            }),
            Publico::Pessoa(destinatario.to_owned()),
        );
    }
}

pub async fn listar_admins_ativos(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT pessoa FROM auth_contas \
         WHERE papel = 'administrador' AND escopo_acesso = 'completo' AND estado = 'ativa'",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
}

// =========================================================================
// Autorização e Desafios (C10-04, C10-15, C10-34)
// =========================================================================

pub struct ContextoPessoa {
    pub pessoa: String,
    pub admin: bool,
    pub escopo_aparelho: Option<String>,
}

/// Garante `tipo_ator == pessoa`, conta `ativa` e `escopo_acesso == completo` (nunca `so_apps`),
/// além de barrar aparelho `leitura` em mutações e exigir aparelho `admin` em ações Nível 3 (`TC10-02`).
pub async fn exigir_pessoa_completa(
    srv: &Srv,
    a: &Ator,
    cred: &Credencial,
    mutacao: bool,
    requer_admin: bool,
    requer_aparelho_admin: bool,
) -> Result<ContextoPessoa, ErroApi> {
    if !a.humano() {
        auditar_agentes(
            srv,
            &a.pessoa,
            "servico",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "acesso.proibido",
            "credencial de servico bloqueada em contas de agentes",
        )
        .await;
        return Err(ErroApi::proibido(
            "Credencial de serviço não acessa gestão de contas de agentes.",
        ));
    }

    let pool = srv.banco.pool_nucleo();
    let conta_db: Option<(String, String, String)> = sqlx::query_as(
        "SELECT papel, escopo_acesso, estado FROM auth_contas WHERE pessoa = ?1 LIMIT 1",
    )
    .bind(&a.pessoa)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&format!("consultar auth_contas: {e}")))?;

    // A5 (revisão R1) / C10-04 / C10-20.4: `auth_contas` é a fonte única de verdade para
    // contas humanas (sem fallback fail-open e sem `|| a.admin()`, garantindo efeito imediato
    // de rebaixamento de administrador em `auth_contas`).
    let Some((papel_efetivo, escopo_acesso, estado)) = conta_db else {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "acesso.proibido",
            "conta ausente em auth_contas",
        )
        .await;
        return Err(ErroApi::proibido("Conta de usuário não encontrada."));
    };

    if escopo_acesso == "so_apps" {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "acesso.somente_apps",
            "conta so_apps bloqueada",
        )
        .await;
        return Err(ErroApi::novo(
            403,
            "acesso.somente_apps",
            "Contas com escopo so_apps não acessam contas de agentes.",
            false,
        ));
    }
    if estado != "ativa" {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "acesso.proibido",
            "conta inativa",
        )
        .await;
        return Err(ErroApi::proibido("Conta de usuário inativa."));
    }

    let eh_admin = papel_efetivo == "administrador";
    if mutacao && cred.escopo_aparelho.as_deref() == Some("leitura") {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "acesso.proibido",
            "aparelho somente leitura em mutacao",
        )
        .await;
        return Err(ErroApi::proibido(
            "Aparelho com escopo leitura não executa mutações.",
        ));
    }
    if requer_admin && !eh_admin {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "conta.requer_administrador",
            "operacao requer administrador",
        )
        .await;
        return Err(ErroApi::novo(
            403,
            "conta.requer_administrador",
            "Esta operação requer administrador.",
            false,
        ));
    }
    if requer_aparelho_admin
        && let Some(esc) = cred.escopo_aparelho.as_deref()
        && esc != "admin"
    {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            "acesso.proibido",
            "operacao nivel 3 exige aparelho admin",
        )
        .await;
        return Err(ErroApi::proibido(
            "Operação Nível 3 exige aparelho com escopo admin.",
        ));
    }

    Ok(ContextoPessoa {
        pessoa: a.pessoa.clone(),
        admin: eh_admin,
        escopo_aparelho: cred.escopo_aparelho.clone(),
    })
}

/// Z14: prova da casa (`i2_comum::exigir_nivel3` / `i2_comum::exigir_titular`, `CM-27`, `C3-12`)
/// para as rotas de contas de agente (`C10-04.4`).
///
/// O desafio é criado pela rota do C3 (`POST /api/v1/auth/{nivel3|titular}/desafios` com
/// `{ acao_codigo, alvo }`) e confirmado em `/confirmar`; aqui só se confere e QUEIMA a confirmação
/// guardada (pessoa, tipo, ação, `alvo` montado pelo servidor, prazo, uso único). `tipo` é
/// `"admin_nivel3"` ou `"titular_reauth"` (o mesmo rótulo gravado em `agentes_contas.desafio_tipo`).
///
/// Recusa `403` da prova: grava `recusa_autorizacao` na auditoria de agentes (código do erro, sem
/// id de desafio nem hash) e devolve o erro da casa como veio (`auth.nivel3_obrigatorio`,
/// `auth.reauth_titular_obrigatoria`, `auth.desafio_expirado`, `auth.desafio_acao_divergente`, …).
pub async fn exigir_prova_agentes(
    srv: &Srv,
    a: &Ator,
    cred: &Credencial,
    tipo: &'static str,
    acao: &str,
    alvo: &Value,
    desafio_id: Option<&str>,
) -> Result<ProvaUsada, ErroApi> {
    let nucleo = srv.nucleo().ok_or_else(|| {
        ErroApi::novo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
            true,
        )
    })?;
    let r = match tipo {
        "admin_nivel3" => exigir_nivel3(srv, nucleo, a, cred, acao, alvo, desafio_id).await,
        "titular_reauth" => exigir_titular(srv, nucleo, a, cred, acao, alvo, desafio_id).await,
        _ => {
            return Err(ErroApi::interno(
                "exigir_prova_agentes: tipo de prova desconhecido",
            ));
        }
    };
    if let Err(e) = &r
        && e.status == 403
    {
        auditar_agentes(
            srv,
            &a.pessoa,
            "pessoa",
            "recusa_autorizacao",
            "",
            "",
            "",
            "",
            "negado",
            &e.codigo,
            tipo,
        )
        .await;
    }
    r
}

/// Garante que um nó existente em `servico_nos` tenha espelho válido em `nos_usuarios_so`
/// para satisfazer as FKs de `agentes_contas_perfis`, `agentes_contas_logins`, etc.
pub async fn garantir_no_em_nos_usuarios_so(srv: &Srv, no_id: &str) -> Result<No, ErroApi> {
    let n: No = srv
        .banco
        .ler(NOS, no_id)
        .map_err(|e| ErroApi::interno(&e))?
        .ok_or_else(|| ErroApi::nao_encontrado("Nó desconhecido."))?;

    let pool = srv.banco.pool_nucleo();
    // Garante que o dono exista em `auth_contas` caso seja um usuário de teste.
    let dono_existe: Option<String> =
        sqlx::query_scalar("SELECT pessoa FROM auth_contas WHERE pessoa = ?1")
            .bind(&n.dono)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
    if dono_existe.is_none() {
        return Ok(n);
    }

    let rev_em = if n.estado == "ativo" {
        None
    } else {
        Some(util::agora_unix())
    };
    let usuario_so: String = if n.usuario.trim().is_empty() {
        "motor".to_owned()
    } else {
        n.usuario.trim().chars().take(64).collect()
    };
    let impressao = if n.impressao_digital.trim().is_empty() {
        util::sha256_hex(n.no.as_bytes())
    } else {
        n.impressao_digital.clone()
    };
    let pareado_em = util::agora_unix();

    let _ = sqlx::query(
        "INSERT INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em, revogado_em) \
         VALUES (?1, ?2, ?3, 'linux', ?4, ?5, ?6) \
         ON CONFLICT(no_id) DO UPDATE SET \
             revogado_em = COALESCE(nos_usuarios_so.revogado_em, excluded.revogado_em)",
    )
    .bind(&n.no)
    .bind(&n.dono)
    .bind(&usuario_so)
    .bind(&impressao)
    .bind(pareado_em)
    .bind(rev_em)
    .execute(pool)
    .await;

    Ok(n)
}

/// Garante um cofre `local_hkdf` no escopo apropriado (`pessoal` ou `time`) para armazenar chaves de API.
pub async fn garantir_cofre_local(
    pool: &SqlitePool,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
    criado_por: &str,
) -> Result<String, ErroApi> {
    let existente: Option<String> = if escopo_conta == "pessoal" {
        sqlx::query_scalar(
            "SELECT id FROM cofres_externos \
              WHERE escopo = 'pessoal' AND dono_pessoa = ?1 AND provedor = 'local_hkdf' \
              ORDER BY prioridade ASC, id ASC LIMIT 1",
        )
        .bind(dono_pessoa)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    } else {
        sqlx::query_scalar(
            "SELECT id FROM cofres_externos \
              WHERE escopo = 'time' AND dono_pessoa IS NULL AND provedor = 'local_hkdf' \
              ORDER BY prioridade ASC, id ASC LIMIT 1",
        )
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?
    };

    if let Some(id) = existente {
        return Ok(id);
    }

    let id = novo_id_c10("cfr")?;
    let etag = novo_etag()?;
    let agora = util::agora_unix();
    let nome = if escopo_conta == "pessoal" {
        "Cofre local pessoal"
    } else {
        "Cofre local do time"
    };
    sqlx::query(
        "INSERT INTO cofres_externos \
         (id, nome, provedor, escopo, dono_pessoa, prioridade, estado, criado_por, criado_em, atualizado_em, etag) \
         VALUES (?1, ?2, 'local_hkdf', ?3, ?4, 100, 'ativo', ?5, ?6, ?6, ?7)",
    )
    .bind(&id)
    .bind(nome)
    .bind(escopo_conta)
    .bind(if escopo_conta == "pessoal" { dono_pessoa } else { None })
    .bind(criado_por)
    .bind(agora)
    .bind(&etag)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    Ok(id)
}

/// Verifica se o nó tem prova de isolamento aprovada para `(no_id, provedor)` ou se está desligado.
pub async fn estado_provedor_no_no(
    pool: &SqlitePool,
    no_id: &str,
    provedor: &str,
) -> Result<(bool, bool, Option<String>), ErroApi> {
    let row: Option<(String, String, Option<i64>)> = sqlx::query_as(
        "SELECT estado, motivo, prova_ok_em FROM agentes_provedores_nos WHERE no_id = ?1 AND provedor = ?2",
    )
    .bind(no_id)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    match row {
        Some((est, mot, prova_ok)) => Ok((est == "desligado", prova_ok.is_some(), Some(mot))),
        None => Ok((false, false, None)),
    }
}

/// Recalcula `estado_tecnico`, `estado_conta` e `motivo_estado` de uma conta com base nos seus perfis
/// ativos (`C10-22.3`), disparando `trg_ag_contas_projeta_cotas` automaticamente.
pub async fn recomputar_estado_conta(srv: &Srv, conta_id: &str) -> Result<String, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let conta_opt: Option<(String, String, i64, String, String, String)> = sqlx::query_as(
        "SELECT provedor, tipo, pausada, ciclo, escopo_conta, COALESCE(dono_pessoa, '') \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let Some((provedor, tipo, pausada, ciclo, escopo_conta, dono)) = conta_opt else {
        return Ok("indisponivel".to_owned());
    };

    // M2 (revisão R1) / C10-22.2 & C10-22.3:
    // - `motivo_estado` estritamente na enumeração fechada de `C10-22.2`;
    // - `chave_api` e `sem_conta` vigentes não dependem de perfil pré-criado (`ativa` se 0 perfis).
    let (estado_tecnico, motivo_estado) = if ciclo == "conectando" {
        ("indisponivel", "conectando")
    } else if ciclo == "removendo" {
        ("indisponivel", "em_remocao")
    } else if tipo == "sem_conta" {
        ("ativa", "")
    } else {
        let perfis: Vec<(String, String)> = sqlx::query_as(
            "SELECT estado_local, motivo_local FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND estado_local != 'removendo'",
        )
        .bind(conta_id)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if (perfis.is_empty() && tipo == "chave_api") || perfis.iter().any(|(e, _)| e == "pronto") {
            ("ativa", "")
        } else if perfis.iter().any(|(e, _)| e == "verificacao_pendente") {
            ("verificacao_pendente", "")
        } else if perfis.iter().any(|(e, _)| e == "sem_login") {
            ("login_vencido", "")
        } else if let Some((_, mot)) = perfis.iter().find(|(e, _)| e == "erro") {
            let mot_fechado = match mot.as_str() {
                "cli_ausente" => "cli_ausente",
                "cli_corrompida" => "cli_corrompida",
                "permissoes_inseguras" => "permissoes_inseguras",
                "isolamento_reprovado" => "isolamento_reprovado",
                "identidade_divergente" => "identidade_divergente",
                "provedor_desligado" => "provedor_desligado",
                "no_revogado" => "no_revogado",
                "sem_licenca" => "sem_licenca",
                _ => "nao_conferida",
            };
            ("indisponivel", mot_fechado)
        } else {
            ("indisponivel", "sem_perfil")
        }
    };

    let estado_conta = if pausada == 1 {
        "pausada"
    } else {
        estado_tecnico
    };
    let agora = util::agora_unix();
    let etag = novo_etag()?;
    sqlx::query(
        "UPDATE agentes_contas \
            SET estado_tecnico = ?1, estado_conta = ?2, motivo_estado = ?3, \
                etag = ?4, atualizada_em = ?5 \
          WHERE conta_id = ?6",
    )
    .bind(estado_tecnico)
    .bind(estado_conta)
    .bind(motivo_estado)
    .bind(&etag)
    .bind(agora)
    .bind(conta_id)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;

    emitir_evento_conta_alterada(
        srv,
        conta_id,
        &provedor,
        &escopo_conta,
        if dono.is_empty() {
            None
        } else {
            Some(dono.as_str())
        },
        estado_conta,
        motivo_estado,
        &ciclo,
        "estado",
    )
    .await;

    Ok(estado_conta.to_owned())
}

/// Garante linhas iniciais em `agentes_cotas_estado` para cada grupo de cota conhecido do provedor
/// assim que a conta vira `vigente` (`C6-19`, `TC10-18`).
pub async fn garantir_linhas_cota_da_conta(
    pool: &SqlitePool,
    conta_id: &str,
) -> Result<(), ErroApi> {
    let linha: Option<(String, Option<String>, String, String, String)> = sqlx::query_as(
        "SELECT escopo_conta, dono_pessoa, provedor, apelido, estado_conta \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((escopo, dono, provedor, apelido, estado_conta)) = linha else {
        return Ok(());
    };
    let grupos = CatalogoAgentes::global().grupos_cota(&provedor);
    let agora = util::agora_unix();
    for g in grupos {
        let existe: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM agentes_cotas_estado \
              WHERE escopo_conta = ?1 AND dono_pessoa IS ?2 AND provedor = ?3 \
                AND conta_id = ?4 AND grupo_cota = ?5",
        )
        .bind(&escopo)
        .bind(&dono)
        .bind(&provedor)
        .bind(conta_id)
        .bind(&g)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if existe.is_none() {
            let _ = sqlx::query(
                "INSERT INTO agentes_cotas_estado \
                 (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
                  estado_conta, estado_grupo, medido_em, atualizado_em) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'livre', ?8, ?8)",
            )
            .bind(&escopo)
            .bind(&dono)
            .bind(&provedor)
            .bind(conta_id)
            .bind(&g)
            .bind(&apelido)
            .bind(&estado_conta)
            .bind(agora)
            .execute(pool)
            .await;
        }
    }
    Ok(())
}

/// Garante a linha canônica de `(escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota)`
/// em `agentes_cotas_estado` e retorna seu `id` (`C6-19`, `EP10-13`).
#[allow(clippy::too_many_arguments)]
pub async fn garantir_linha_cota_grupo(
    pool: &SqlitePool,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
    provedor: &str,
    conta_id: &str,
    grupo_cota: &str,
    apelido: &str,
    estado_conta: &str,
    agora: i64,
) -> Result<i64, ErroApi> {
    if let Some(id) = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM agentes_cotas_estado \
          WHERE escopo_conta = ?1 AND dono_pessoa IS ?2 AND provedor = ?3 \
            AND conta_id = ?4 AND grupo_cota = ?5",
    )
    .bind(escopo_conta)
    .bind(dono_pessoa)
    .bind(provedor)
    .bind(conta_id)
    .bind(grupo_cota)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    {
        return Ok(id);
    }

    let _ = sqlx::query(
        "INSERT INTO agentes_cotas_estado \
         (escopo_conta, dono_pessoa, provedor, conta_id, grupo_cota, apelido_conta, \
          estado_conta, estado_grupo, medido_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'livre', ?8, ?8) \
         ON CONFLICT DO NOTHING",
    )
    .bind(escopo_conta)
    .bind(dono_pessoa)
    .bind(provedor)
    .bind(conta_id)
    .bind(grupo_cota)
    .bind(apelido)
    .bind(estado_conta)
    .bind(agora)
    .execute(pool)
    .await;

    sqlx::query_scalar::<_, i64>(
        "SELECT id FROM agentes_cotas_estado \
          WHERE escopo_conta = ?1 AND dono_pessoa IS ?2 AND provedor = ?3 \
            AND conta_id = ?4 AND grupo_cota = ?5",
    )
    .bind(escopo_conta)
    .bind(dono_pessoa)
    .bind(provedor)
    .bind(conta_id)
    .bind(grupo_cota)
    .fetch_one(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))
}

// =========================================================================
// Emissão de eventos SSE filtrados (C10-32.1 / C10-32.2)
// =========================================================================

#[allow(clippy::too_many_arguments)]
pub async fn emitir_evento_conta_alterada(
    srv: &Srv,
    conta_id: &str,
    provedor: &str,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
    estado_conta: &str,
    motivo_estado: &str,
    ciclo: &str,
    acao: &str,
) {
    let dados = json!({
        "conta_id": conta_id,
        "provedor": provedor,
        "escopo_conta": escopo_conta,
        "estado_conta": estado_conta,
        "motivo_estado": motivo_estado,
        "ciclo": ciclo,
        "acao": acao,
    });
    let dests =
        destinatarios_conta(srv.banco.pool_nucleo(), conta_id, escopo_conta, dono_pessoa).await;
    for p in dests {
        srv.avisar_persistido("agente_conta.alterada", dados.clone(), &p, "");
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn emitir_evento_login(
    srv: &Srv,
    login_id: &str,
    conta_id: Option<&str>,
    provedor: &str,
    no_id: &str,
    finalidade: &str,
    forma: &str,
    estado: &str,
    motivo_fim: &str,
    iniciado_por: &str,
    conduzido_por: Option<&str>,
    eh_conta_time: bool,
) {
    let mut dados = json!({
        "login_id": login_id,
        "conta_id": conta_id,
        "provedor": provedor,
        "no_id": no_id,
        "finalidade": finalidade,
        "forma": forma,
        "estado": estado,
    });
    if !motivo_fim.is_empty() {
        dados["motivo_fim"] = json!(motivo_fim);
    }
    let mut dests: HashSet<String> = HashSet::new();
    dests.insert(iniciado_por.to_owned());
    if let Some(c) = conduzido_por {
        dests.insert(c.to_owned());
    }
    if eh_conta_time {
        for adm in listar_admins_ativos(srv.banco.pool_nucleo()).await {
            dests.insert(adm);
        }
    }
    for p in dests {
        srv.avisar_persistido("agente_conta.login", dados.clone(), &p, no_id);
    }
}

pub async fn emitir_evento_provedor(
    srv: &Srv,
    no_id: &str,
    provedor: &str,
    estado: &str,
    motivo: &str,
    prova: Option<&str>,
) {
    let mut dados = json!({
        "no_id": no_id,
        "provedor": provedor,
        "estado": estado,
        "motivo": motivo,
    });
    if let Some(pr) = prova {
        dados["prova"] = json!(pr);
    }
    let mut dests: HashSet<String> = listar_admins_ativos(srv.banco.pool_nucleo())
        .await
        .into_iter()
        .collect();
    if let Ok(Some(dono)) =
        sqlx::query_scalar::<_, String>("SELECT dono_pessoa FROM nos_usuarios_so WHERE no_id = ?1")
            .bind(no_id)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
    {
        dests.insert(dono);
    }
    for p in dests {
        srv.avisar_persistido("agente_conta.provedor", dados.clone(), &p, no_id);
    }
}

pub async fn destinatarios_conta_pub(
    pool: &SqlitePool,
    conta_id: &str,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
) -> Vec<String> {
    destinatarios_conta(pool, conta_id, escopo_conta, dono_pessoa).await
}

async fn destinatarios_conta(
    pool: &SqlitePool,
    conta_id: &str,
    escopo_conta: &str,
    dono_pessoa: Option<&str>,
) -> Vec<String> {
    if escopo_conta == "pessoal" {
        return dono_pessoa.map(|d| vec![d.to_owned()]).unwrap_or_default();
    }
    let mut set: HashSet<String> = listar_admins_ativos(pool).await.into_iter().collect();
    if let Ok(alc) = sqlx::query_scalar::<_, String>(
        "SELECT pessoa FROM agentes_contas_alcance WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_all(pool)
    .await
    {
        for p in alc {
            set.insert(p);
        }
    }
    set.into_iter().collect()
}

// =========================================================================
// Resolução determinística de conta na abertura de sessão (C10-21, EP10-09)
// =========================================================================

#[derive(Debug, Clone)]
pub struct ContaResolvida {
    pub conta_id: String,
    pub perfil_nome: String,
    pub tipo: String,
    pub escolha: &'static str,
}

/// Verifica se o módulo de contas possui contas registradas (além da semente `sem_conta`)
/// ou regras/padrões ativos para o provedor (`C2-R2`).
pub async fn modulo_contas_ativo_para_provedor(
    pool: &SqlitePool,
    provedor: &str,
) -> Result<bool, ErroApi> {
    let ativo: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas WHERE provedor = ?1 AND tipo != 'sem_conta' \
         UNION ALL \
         SELECT 1 FROM agentes_contas_regras WHERE provedor = ?1 \
         UNION ALL \
         SELECT 1 FROM agentes_contas_padrao WHERE provedor = ?1 \
         LIMIT 1",
    )
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    Ok(ativo.is_some())
}

/// Resolve a conta e o perfil de uma sessão em abertura (`C10-21.3`, `C10-21.4`, `C10-21.7`, `EP10-09`).
/// Devolve `Ok(None)` apenas quando o pedido usa o caminho legado (sem `conta_id` e sem contas
/// registradas para aquele provedor).
/// Materializa sob demanda o perfil de uma conta `chave_api` em um nó onde ela ainda não possui
/// linha em `agentes_contas_perfis` (`C10-07.2`, `C10-21.3`, `M2` revisão R1).
pub async fn assegurar_perfil_chave_api_no_no(
    srv: &Arc<Srv>,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    conduzido_por: &str,
) -> Result<String, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    // F8: verifica primeiro se o dono do nó mantém esta conta. Se não for mantenedor, delega
    // diretamente ao fluxo de perfil de repasse (que valida concessão viva e limpa eventual perfil
    // antigo em `removendo` de uma concessão revogada anterior antes de recriar).
    let mut mantenedor: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM nos_usuarios_so n \
           JOIN agentes_contas_mantenedores m ON m.pessoa = n.dono_pessoa AND m.conta_id = ?2 \
          WHERE n.no_id = ?1 AND n.revogado_em IS NULL",
    )
    .bind(no_id)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if mantenedor.is_none() {
        let no_registrado: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM nos_usuarios_so WHERE no_id = ?1")
                .bind(no_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if no_registrado.is_none() && srv.conectado(no_id) {
            garantir_no_em_nos_usuarios_so(srv, no_id).await?;
            mantenedor = sqlx::query_scalar(
                "SELECT 1 FROM nos_usuarios_so n \
                   JOIN agentes_contas_mantenedores m ON m.pessoa = n.dono_pessoa AND m.conta_id = ?2 \
                  WHERE n.no_id = ?1 AND n.revogado_em IS NULL",
            )
            .bind(no_id)
            .bind(conta_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        }
    }

    if mantenedor.is_none() {
        return crate::agentes_repasse::assegurar_perfil_repasse_no_no(
            srv,
            no_id,
            provedor,
            conta_id,
            conduzido_por,
        )
        .await;
    }

    let perfil_opt: Option<(String, String)> = sqlx::query_as(
        "SELECT perfil_nome, estado_local FROM agentes_contas_perfis \
          WHERE conta_id = ?1 AND no_id = ?2",
    )
    .bind(conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if let Some((perfil_nome, estado_local)) = perfil_opt {
        if estado_local == "pronto" {
            return Ok(perfil_nome);
        }
        return match estado_local.as_str() {
            "sem_login" => Err(ErroApi::novo(
                422,
                "conta.login_vencido",
                "O perfil desta conta neste nó precisa de login.",
                false,
            )),
            _ => Err(ErroApi::novo(
                422,
                "conta.indisponivel",
                "O perfil desta conta neste nó não está pronto.",
                false,
            )),
        };
    }

    let perfil_nome = nome_perfil_para_conta(conta_id);
    if !srv.conectado(no_id) {
        return Err(crate::comandos::desconectado());
    }
    garantir_no_em_nos_usuarios_so(srv, no_id).await?;
    let r_criar = encaminhar_no(
        srv,
        no_id,
        "perfil.criar",
        json!({ "perfil": perfil_nome, "agente": provedor, "tipo": "chave_api" }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
    )
    .await?;
    match r_criar {
        crate::comandos::Resultado::Resposta(v)
            if v["ok"] == true || v["erro"]["codigo"].as_str() == Some("perfil.ja_existe") => {}
        crate::comandos::Resultado::Resposta(v) => {
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        crate::comandos::Resultado::EmAndamento { .. } => {
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado materializando perfil chave_api no nó.",
                true,
            ));
        }
    }
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'chave_do_cofre', 'pronto', ?4, ?5, ?5, ?5) \
         ON CONFLICT(conta_id, no_id) DO NOTHING",
    )
    .bind(conta_id)
    .bind(no_id)
    .bind(&perfil_nome)
    .bind(conduzido_por)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    Ok(perfil_nome)
}

/// Nome canônico do perfil `sem_credencial` no nó para uma conta `sem_conta` (`C2-R2`).
pub fn nome_perfil_sem_conta(provedor: &str) -> String {
    if provedor == "opencode" {
        "sem-conta".to_owned()
    } else {
        format!("sem-conta-{provedor}")
    }
}

/// Materializa sob demanda o perfil `sem_credencial` de uma conta `sem_conta` no nó via
/// `perfil.criar { perfil, agente, tipo: "sem_credencial" }` e registra em `agentes_contas_perfis`
/// (`C2-R2`, `docs/contrato.md:829`, `src/nucleo.rs:1105-1142`).
pub async fn assegurar_perfil_sem_conta_no_no(
    srv: &Arc<Srv>,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    conduzido_por: &str,
) -> Result<String, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let perfil_opt: Option<(String, String)> = sqlx::query_as(
        "SELECT perfil_nome, estado_local FROM agentes_contas_perfis \
          WHERE conta_id = ?1 AND no_id = ?2",
    )
    .bind(conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if let Some((perfil_nome, estado_local)) = perfil_opt {
        if estado_local == "pronto" {
            return Ok(perfil_nome);
        }
        return Err(ErroApi::novo(
            422,
            "conta.indisponivel",
            "O perfil sem conta neste nó não está pronto.",
            false,
        ));
    }

    let perfil_nome = nome_perfil_sem_conta(provedor);
    if !srv.conectado(no_id) {
        return Err(crate::comandos::desconectado());
    }
    garantir_no_em_nos_usuarios_so(srv, no_id).await?;
    let r_criar = encaminhar_no(
        srv,
        no_id,
        "perfil.criar",
        json!({ "perfil": perfil_nome, "agente": provedor, "tipo": "sem_credencial" }),
        Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
    )
    .await?;
    match r_criar {
        crate::comandos::Resultado::Resposta(v)
            if v["ok"] == true || v["erro"]["codigo"].as_str() == Some("perfil.ja_existe") => {}
        crate::comandos::Resultado::Resposta(v) => {
            return Err(ErroApi::do_no_pub(&v["erro"]));
        }
        crate::comandos::Resultado::EmAndamento { .. } => {
            return Err(ErroApi::novo(
                503,
                "no.tempo_esgotado",
                "Tempo esgotado materializando perfil sem_credencial no nó.",
                true,
            ));
        }
    }
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'sem_credencial', 'pronto', ?4, ?5, ?5, ?5) \
         ON CONFLICT(conta_id, no_id) DO NOTHING",
    )
    .bind(conta_id)
    .bind(no_id)
    .bind(&perfil_nome)
    .bind(conduzido_por)
    .bind(agora)
    .execute(pool)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    Ok(perfil_nome)
}

#[allow(clippy::too_many_arguments)]
pub async fn resolver_conta_para_abertura(
    srv: &Arc<Srv>,
    ator: &Ator,
    no_id: &str,
    provedor: &str,
    conta_id_opt: Option<&str>,
    perfil_opt: Option<&str>,
    origem_str: Option<&str>,
    modelo_opt: Option<&str>,
) -> Result<Option<ContaResolvida>, ErroApi> {
    resolver_conta_para_abertura_com(
        srv,
        ator,
        no_id,
        provedor,
        conta_id_opt,
        perfil_opt,
        origem_str,
        modelo_opt,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolver_conta_para_abertura_com(
    srv: &Arc<Srv>,
    ator: &Ator,
    no_id: &str,
    provedor: &str,
    conta_id_opt: Option<&str>,
    perfil_opt: Option<&str>,
    origem_str: Option<&str>,
    modelo_opt: Option<&str>,
    permitir_conta_interna: bool,
) -> Result<Option<ContaResolvida>, ErroApi> {
    // C12-04.3 / TC12-20: provedor com `rotinas_suportadas = false` recusa origem == "rotina"
    if origem_str == Some("rotina") && !CatalogoAgentes::global().rotinas_suportadas(provedor) {
        return Err(erro_com_detalhes(
            422,
            "agente.recurso_nao_suportado",
            "Este provedor não suporta execução automática em rotinas nesta versão.",
            false,
            json!({ "recurso": "rotinas" }),
        ));
    }

    // C10-21.5 / TC10-07: credencial de serviço NUNCA escolhe conta_id nem perfil manualmente
    // (apenas abertura interna de failover do servidor, que já validou a conta elegível, usa `permitir_conta_interna`).
    if !ator.humano() && !permitir_conta_interna && (conta_id_opt.is_some() || perfil_opt.is_some())
    {
        auditar_agentes(
            srv,
            &ator.pessoa,
            "servico",
            "recusa_autorizacao",
            conta_id_opt.unwrap_or_default(),
            provedor,
            no_id,
            "",
            "negado",
            "conta.escolha_so_pessoa",
            "servico tentou informar conta_id ou perfil",
        )
        .await;
        return Err(ErroApi::novo(
            403,
            "conta.escolha_so_pessoa",
            "Credencial de serviço não pode escolher conta ou perfil explicitamente.",
            false,
        ));
    }

    let pool = srv.banco.pool_nucleo();
    if !provedor_valido(provedor) {
        return Ok(None);
    }

    // Verifica bloqueio do provedor no nó (`409 provedor.desligado_no_no`).
    let (desligado, _, mot_desl) = estado_provedor_no_no(pool, no_id, provedor).await?;
    if desligado {
        return Err(erro_com_detalhes(
            409,
            "provedor.desligado_no_no",
            "Este provedor está desligado neste nó.",
            false,
            json!({ "motivo": mot_desl.unwrap_or_else(|| "isolamento_reprovado".to_owned()) }),
        ));
    }

    // Caso 1: `conta_id` explícito (`C10-21.4`, `TC10-21`: nunca substitui por outra conta).
    if let Some(cid) = conta_id_opt {
        let res =
            validar_conta_explicita(srv, &ator.pessoa, no_id, provedor, cid, modelo_opt).await?;
        return Ok(Some(res));
    }

    // Verifica se o módulo de contas gerenciadas está ativo para este provedor.
    let modulo_ativo = modulo_contas_ativo_para_provedor(pool, provedor).await?;

    // Caso 2: `perfil` informado diretamente com módulo ativo (`TC10-05`: perfil não registrado -> 403).
    if let Some(perf) = perfil_opt {
        let cid_do_perfil: Option<String> = sqlx::query_scalar(
            "SELECT conta_id FROM agentes_contas_perfis WHERE no_id = ?1 AND perfil_nome = ?2",
        )
        .bind(no_id)
        .bind(perf)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        match cid_do_perfil {
            Some(cid) => {
                let res =
                    validar_conta_explicita(srv, &ator.pessoa, no_id, provedor, &cid, modelo_opt)
                        .await?;
                return Ok(Some(res));
            }
            None if modulo_ativo => {
                return Err(ErroApi::novo(
                    403,
                    "conta.perfil_nao_registrado",
                    "Este perfil não está registrado no cadastro de contas de agentes.",
                    false,
                ));
            }
            None => return Ok(None),
        }
    }

    // Caso 3: resolução automática por regra (`C10-21.3` / `C10-21.4` / `TC10-21`).
    if !modulo_ativo {
        return Ok(None);
    }

    let mut res =
        resolver_conta_automatica(pool, &ator.pessoa, no_id, provedor, modelo_opt).await?;
    if res.tipo == "sem_conta" {
        res.perfil_nome =
            assegurar_perfil_sem_conta_no_no(srv, no_id, provedor, &res.conta_id, &ator.pessoa)
                .await?;
    } else if res.tipo == "chave_api" {
        let ja_pronto: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'pronto'",
        )
        .bind(&res.conta_id)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if ja_pronto.is_none() {
            res.perfil_nome =
                assegurar_perfil_chave_api_no_no(srv, no_id, provedor, &res.conta_id, &ator.pessoa)
                    .await?;
        }
    }
    Ok(Some(res))
}

async fn validar_conta_explicita(
    srv: &Arc<Srv>,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    _modelo_opt: Option<&str>,
) -> Result<ContaResolvida, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, String, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT provedor, tipo, escopo_conta, estado_conta, pausada, ciclo, COALESCE(dono_pessoa, '') \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((prov_c, tipo, escopo, estado_conta, pausada, ciclo, dono)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };

    // Verifica alcance (agentes_contas_alcance) — sem oráculo para contas alheias.
    let tem_alcance: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(pessoa)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if tem_alcance.is_none() {
        // Distingue `conta.sem_alcance` (vê a conta do time, mas regra barra) de `404` sem oráculo.
        if escopo == "pessoal" && dono != pessoa {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta de agente não encontrada.",
                false,
            ));
        }
        if ciclo == "removendo" {
            return Err(ErroApi::novo(
                409,
                "conta.em_remocao",
                "Esta conta está em remoção.",
                false,
            ));
        }
        // Para conta do time: só devolve `conta.sem_alcance` se a pessoa estiver na lista/todos/admin.
        let na_lista: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM agentes_contas c \
              WHERE c.conta_id = ?1 \
                AND (c.quem_usa = 'todos' \
                  OR EXISTS (SELECT 1 FROM auth_contas p WHERE p.pessoa = ?2 AND p.papel = 'administrador' AND p.estado = 'ativa') \
                  OR EXISTS (SELECT 1 FROM agentes_contas_acessos a WHERE a.conta_id = c.conta_id AND a.pessoa = ?2))",
        )
        .bind(conta_id)
        .bind(pessoa)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if na_lista.is_some() || (escopo == "pessoal" && dono == pessoa) {
            return Err(ErroApi::novo(
                403,
                "conta.sem_alcance",
                "A regra definida para este agente impede usar esta conta.",
                false,
            ));
        }
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }

    // Conta pessoal de outra pessoa, compartilhada comigo (075): só se usa por intermédio do
    // servidor (F8 para `chave_api`), nunca com o perfil de credencial dela no meu nó. Tipos sem
    // intermediário (ex.: `login_assinatura`) falham fechado antes de qualquer materialização.
    if escopo == "pessoal"
        && dono != pessoa
        && !crate::agentes_concessoes::tipo_compartilhavel(&tipo)
    {
        return Err(crate::agentes_concessoes::erro_compartilhamento_indisponivel(&tipo));
    }
    if prov_c != provedor {
        return Err(ErroApi::novo(
            422,
            "conta.provedor_diferente",
            "A conta escolhida pertence a outro provedor.",
            false,
        ));
    }
    if ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Esta conta está em remoção.",
            false,
        ));
    }
    if pausada == 1 || estado_conta == "pausada" {
        return Err(ErroApi::novo(
            422,
            "conta.pausada",
            "Esta conta está pausada.",
            false,
        ));
    }
    if estado_conta == "login_vencido" {
        return Err(ErroApi::novo(
            422,
            "conta.login_vencido",
            "Esta conta está com o login vencido.",
            false,
        ));
    }
    if estado_conta == "verificacao_pendente" || estado_conta == "indisponivel" {
        return Err(ErroApi::novo(
            422,
            "conta.indisponivel",
            "Esta conta está indisponível ou aguardando verificação.",
            false,
        ));
    }

    // M2 + C2-R2: `chave_api` e `sem_conta` materializam sob demanda no nó (nunca perfil vazio).
    let perfil_nome = if tipo == "sem_conta" {
        assegurar_perfil_sem_conta_no_no(srv, no_id, provedor, conta_id, pessoa).await?
    } else if tipo == "chave_api" {
        assegurar_perfil_chave_api_no_no(srv, no_id, provedor, conta_id, pessoa).await?
    } else {
        let perfil_opt: Option<(String, String)> = sqlx::query_as(
            "SELECT perfil_nome, estado_local FROM agentes_contas_perfis \
              WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(conta_id)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

        let Some((perfil_nome, estado_local)) = perfil_opt else {
            return Err(ErroApi::novo(
                422,
                "conta.sem_perfil_no_no",
                "Esta conta ainda não está materializada neste nó.",
                false,
            ));
        };
        if estado_local != "pronto" {
            return match estado_local.as_str() {
                "sem_login" => Err(ErroApi::novo(
                    422,
                    "conta.login_vencido",
                    "O perfil desta conta neste nó precisa de login.",
                    false,
                )),
                _ => Err(ErroApi::novo(
                    422,
                    "conta.indisponivel",
                    "O perfil desta conta neste nó não está pronto.",
                    false,
                )),
            };
        }
        perfil_nome
    };

    Ok(ContaResolvida {
        conta_id: conta_id.to_owned(),
        perfil_nome,
        tipo,
        escolha: "explicita",
    })
}

/// Validação prévia de `conta_id` explícito em `POST /api/orq/itens` (EP10-09 Fase B), com a
/// mesma semântica de acesso, estado, área e teto de `POST /api/v1/sessoes`, sem exigir nó
/// materializado antes do roteamento (a materialização ocorre na entrega em `abrir_sessao_com`).
pub async fn validar_conta_para_item(
    srv: &Arc<Srv>,
    ator: &Ator,
    conta_id: &str,
    area_id: &str,
    provedor_esperado: Option<&str>,
) -> Result<(), ErroApi> {
    if !ator.humano() {
        return Err(ErroApi::novo(
            403,
            "conta.escolha_so_pessoa",
            "Credencial de serviço não pode escolher conta ou perfil explicitamente.",
            false,
        ));
    }
    if !util::id_valido(conta_id) {
        return Err(ErroApi::invalido("conta_id inválido."));
    }
    let pool = srv.banco.pool_nucleo();
    let row: Option<(String, String, String, String, i64, String, String)> = sqlx::query_as(
        "SELECT provedor, tipo, escopo_conta, estado_conta, pausada, ciclo, COALESCE(dono_pessoa, '') \
           FROM agentes_contas WHERE conta_id = ?1",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((prov_c, tipo, escopo, estado_conta, pausada, ciclo, dono)) = row else {
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    };

    let tem_alcance: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(&ator.pessoa)
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if tem_alcance.is_none() {
        if escopo == "pessoal" && dono != ator.pessoa {
            return Err(ErroApi::novo(
                404,
                "conta.nao_encontrada",
                "Conta de agente não encontrada.",
                false,
            ));
        }
        if ciclo == "removendo" {
            return Err(ErroApi::novo(
                409,
                "conta.em_remocao",
                "Esta conta está em remoção.",
                false,
            ));
        }
        let na_lista: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM agentes_contas c \
              WHERE c.conta_id = ?1 \
                AND (c.quem_usa = 'todos' \
                  OR EXISTS (SELECT 1 FROM auth_contas p WHERE p.pessoa = ?2 AND p.papel = 'administrador' AND p.estado = 'ativa') \
                  OR EXISTS (SELECT 1 FROM agentes_contas_acessos a WHERE a.conta_id = c.conta_id AND a.pessoa = ?2))",
        )
        .bind(conta_id)
        .bind(&ator.pessoa)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if na_lista.is_some() || (escopo == "pessoal" && dono == ator.pessoa) {
            return Err(ErroApi::novo(
                403,
                "conta.sem_alcance",
                "A regra definida para este agente impede usar esta conta.",
                false,
            ));
        }
        return Err(ErroApi::novo(
            404,
            "conta.nao_encontrada",
            "Conta de agente não encontrada.",
            false,
        ));
    }

    if escopo == "pessoal"
        && dono != ator.pessoa
        && !crate::agentes_concessoes::tipo_compartilhavel(&tipo)
    {
        return Err(crate::agentes_concessoes::erro_compartilhamento_indisponivel(&tipo));
    }
    if let Some(prov_esp) = provedor_esperado
        && !prov_esp.is_empty()
        && prov_c != prov_esp
    {
        return Err(ErroApi::novo(
            422,
            "conta.provedor_diferente",
            "A conta escolhida pertence a outro provedor.",
            false,
        ));
    }
    if ciclo == "removendo" {
        return Err(ErroApi::novo(
            409,
            "conta.em_remocao",
            "Esta conta está em remoção.",
            false,
        ));
    }
    if pausada == 1 || estado_conta == "pausada" {
        return Err(ErroApi::novo(
            422,
            "conta.pausada",
            "Esta conta está pausada.",
            false,
        ));
    }
    if estado_conta == "login_vencido" {
        return Err(ErroApi::novo(
            422,
            "conta.login_vencido",
            "Esta conta está com o login vencido.",
            false,
        ));
    }
    if estado_conta == "verificacao_pendente" || estado_conta == "indisponivel" {
        return Err(ErroApi::novo(
            422,
            "conta.indisponivel",
            "Esta conta está indisponível ou aguardando verificação.",
            false,
        ));
    }
    crate::agentes_concessoes::verificar_area_concessao(srv, &ator.pessoa, conta_id, area_id)
        .await?;
    crate::agentes_concessoes::verificar_teto_pessoa(srv, &ator.pessoa, conta_id).await?;
    Ok(())
}

/// Variante de chave de API que o grupo de cota `grupo` exige no agente `provedor`: o grupo tem o
/// nome de uma variante de `chave_api_variaveis_por_variante` e não é o grupo genérico do próprio
/// agente. Hoje só `lyber` no opencode (modelos `lyber/…`, LYBER_API_KEY, Leo #5852); o grupo
/// `opencode` (OPENCODE_API_KEY) fica de fora de propósito: cobriria todo modelo `opencode/…`.
pub(crate) fn variante_de_chave_do_grupo(provedor: &str, grupo: &str) -> Option<&'static str> {
    if grupo.is_empty() || grupo == provedor {
        return None;
    }
    CatalogoAgentes::global()
        .entrada(provedor)?
        .credenciais
        .chave_api_variaveis_por_variante
        .get_key_value(grupo)
        .map(|(k, _)| k.as_str())
}

/// Resolução automática determinística (`C10-21.3`, `C10-21.4`, `TC10-07`, `TC10-21`, `M3` revisão R1).
/// Não seleciona `chave_api` na resolução automática, fora o modelo que só roda na variante da
/// chave (`variante_de_chave_do_grupo`, Leo #104667): aí só ela entra. Respeita estritamente a regra
/// (`so_propria`, `sempre_time`, `propria_senao_time`), o padrão (`agentes_contas_padrao`)
/// dentro da precedência da regra, e desempate por `criada_em ASC` ("mais antiga") em pessoais
/// e `(prioridade ASC, criada_em ASC)` em contas do time.
pub async fn resolver_conta_automatica(
    pool: &SqlitePool,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    modelo_opt: Option<&str>,
) -> Result<ContaResolvida, ErroApi> {
    let regra: String = sqlx::query_scalar(
        "SELECT regra FROM agentes_contas_regras WHERE pessoa = ?1 AND provedor = ?2",
    )
    .bind(pessoa)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?
    .unwrap_or_else(|| "so_propria".to_owned());

    let grupo_alvo = CatalogoAgentes::global().resolver_grupo_cota(provedor, modelo_opt);
    // Leo #104667 (dúvida #102308): modelo de um grupo que só roda com a chave de uma variante
    // (hoje `lyber/…` no opencode, com LYBER_API_KEY) abre sozinho só com conta `chave_api`
    // dessa variante; as outras contas do agente não têm a chave e o turno falharia.
    let variante_exigida = variante_de_chave_do_grupo(provedor, &grupo_alvo);
    let agora = util::agora_unix();

    // Carrega todas as contas ao alcance ordenadas por (prioridade, criada_em, conta_id); `chave_api`
    // só passa do laço abaixo na variante exigida pelo modelo.
    let candidatas = sqlx::query(
        "SELECT c.conta_id, c.escopo_conta, c.tipo, c.variante, c.estado_conta, c.prioridade, \
                c.criada_em, f.perfil_nome, f.estado_local, f.opcoes_json \
           FROM agentes_contas_alcance v \
           JOIN agentes_contas c ON c.conta_id = v.conta_id \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?3 \
          WHERE v.pessoa = ?1 AND v.provedor = ?2 \
            AND NOT (c.escopo_conta = 'pessoal' AND c.dono_pessoa != ?1) \
          ORDER BY c.prioridade ASC, c.criada_em ASC, c.conta_id ASC",
    )
    .bind(pessoa)
    .bind(provedor)
    .bind(no_id)
    .fetch_all(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let padrao_id: Option<String> = sqlx::query_scalar(
        "SELECT conta_id FROM agentes_contas_padrao WHERE pessoa = ?1 AND provedor = ?2",
    )
    .bind(pessoa)
    .bind(provedor)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let fila_cfg: Option<(i64, String)> = sqlx::query_as(
        "SELECT troca_automatica, estrategia FROM agentes_fila_config WHERE pessoa = ?1",
    )
    .bind(pessoa)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let (troca_auto_fila, estrategia_fila) = match fila_cfg {
        Some((t, s)) => (
            t == 1,
            crate::agentes_limites::EstrategiaFila::parse(&s)
                .unwrap_or_else(crate::agentes_limites::EstrategiaFila::padrao),
        ),
        None => (false, crate::agentes_limites::EstrategiaFila::padrao()),
    };
    let usar_estrategia_abertura = troca_auto_fila
        && !matches!(
            estrategia_fila,
            crate::agentes_limites::EstrategiaFila::MenorUso
        );
    let fila_itens_map: HashMap<String, (i64, bool)> = if usar_estrategia_abertura {
        let rows_fi = sqlx::query(
            "SELECT conta_id, posicao, entra FROM agentes_fila_itens WHERE pessoa = ?1",
        )
        .bind(pessoa)
        .fetch_all(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let mut m = HashMap::with_capacity(rows_fi.len());
        for rf in rows_fi {
            let cid_fi: String = rf
                .try_get("conta_id")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let pos_fi: i64 = rf
                .try_get("posicao")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            let ent_fi: i64 = rf
                .try_get("entra")
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
            m.insert(cid_fi, (pos_fi, ent_fi == 1));
        }
        m
    } else {
        HashMap::new()
    };

    struct Cand {
        conta_id: String,
        escopo_conta: String,
        tipo: String,
        perfil_nome: String,
        na_fila_entra: bool,
        metricas: crate::agentes_limites::MetricasCotaOrdenacao,
    }
    let mut elegiveis: Vec<Cand> = Vec::new();
    let mut motivos: Vec<String> = Vec::new();

    for r in candidatas {
        let conta_id: String = r
            .try_get("conta_id")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let escopo_conta: String = r
            .try_get("escopo_conta")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let tipo: String = r
            .try_get("tipo")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let variante: String = r
            .try_get("variante")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let estado_conta: String = r
            .try_get("estado_conta")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let perfil_nome: Option<String> = r
            .try_get("perfil_nome")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let estado_local: Option<String> = r
            .try_get("estado_local")
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
        let opcoes_json: Option<String> = r.try_get("opcoes_json").ok().flatten();

        if let Some(var) = variante_exigida {
            // Leo #104667: modelo da variante só abre com a chave dela (ver `variante_exigida`).
            if tipo != "chave_api" || variante != var {
                motivos.push(format!("{conta_id}:fora_da_variante_{var}"));
                continue;
            }
        } else if tipo == "chave_api" {
            // Chave de API nunca entra na resolução automática (TC10-07 / C10-10.3), fora o
            // modelo que só existe na variante dela (acima).
            motivos.push(format!("{conta_id}:chave_api_somente_explicita"));
            continue;
        }
        if estado_conta != "ativa" {
            motivos.push(format!("{conta_id}:{estado_conta}"));
            continue;
        }
        // H12: `sem_conta` sem perfil local ainda precisa passar pela conferência de restrições
        // de modelo e estado de cota (não pode dar `continue` antes de checar cota).
        let pnome = match perfil_nome {
            Some(p) => {
                if estado_local.as_deref() != Some("pronto") {
                    motivos.push(format!(
                        "{conta_id}:perfil_{}",
                        estado_local.as_deref().unwrap_or("ausente")
                    ));
                    continue;
                }
                p
            }
            None if tipo == "sem_conta" => nome_perfil_sem_conta(provedor),
            None if tipo == "chave_api" && variante_exigida.is_some() => {
                nome_perfil_para_conta(&conta_id)
            }
            None => {
                motivos.push(format!("{conta_id}:sem_perfil_no_no"));
                continue;
            }
        };
        // Verifica se a conta realmente oferece o modelo pedido (evita `agente.opcao_indisponivel`
        // quando uma conta só expõe subconjunto menor de modelos em `opcoes_json`).
        if let Some(mod_id) = modelo_opt
            && !crate::modelos_descoberta::perfil_oferece_modelo(
                opcoes_json.as_deref(),
                provedor,
                mod_id,
            )
        {
            motivos.push(format!("{conta_id}:modelo_nao_oferecido"));
            continue;
        }
        // Verifica restrição por modelo ativa (EP12-05) se modelo foi informado.
        if let Some(mod_id) = modelo_opt {
            let corte_credito = agora.saturating_sub(crate::agentes_limites::TTL_CREDITO_APARTE_S);
            let restrito: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM agentes_modelos_restricoes \
                  WHERE conta_id = ?1 AND modelo = ?2 \
                    AND ((motivo = 'credito_aparte' AND medido_em > ?3) \
                      OR (motivo = 'limitado_modelo' AND volta_em > ?4)) LIMIT 1",
            )
            .bind(&conta_id)
            .bind(mod_id)
            .bind(corte_credito)
            .bind(agora)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if restrito.is_some() {
                motivos.push(format!("{conta_id}:modelo_restrito"));
                continue;
            }
        }
        // Verifica cota do grupo (se existir linha limitada ainda não expirada, pula).
        // H12: quando `modelo_opt` é ausente num provedor multi-grupo (ex.: `antigravity` onde
        // `grupo_alvo == "desconhecido"`), consulta todos os grupos conhecidos e exclui a conta
        // se todos estiverem limitados (ou se houver linha explícita limitada em `desconhecido`).
        let conta_limitada = if grupo_alvo == "desconhecido" {
            let grupos_conhecidos = CatalogoAgentes::global().grupos_cota(provedor);
            let limitados_conhecidos: Vec<String> = sqlx::query_scalar(
                "SELECT grupo_cota FROM agentes_cotas_estado \
                  WHERE conta_id = ?1 AND provedor = ?2 \
                    AND (estado_grupo = 'credito_aparte' \
                      OR (estado_grupo IN ('limitado_5h', 'limitado_semanal') \
                          AND (volta_efetiva_em IS NULL OR volta_efetiva_em > ?3)))",
            )
            .bind(&conta_id)
            .bind(provedor)
            .bind(agora)
            .fetch_all(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            limitados_conhecidos.iter().any(|g| g == "desconhecido")
                || (!grupos_conhecidos.is_empty()
                    && grupos_conhecidos
                        .iter()
                        .all(|g| limitados_conhecidos.iter().any(|l| l == g)))
        } else {
            let limitado: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM agentes_cotas_estado \
                  WHERE conta_id = ?1 AND provedor = ?2 AND grupo_cota = ?3 \
                    AND (estado_grupo = 'credito_aparte' \
                      OR (estado_grupo IN ('limitado_5h', 'limitado_semanal') \
                          AND (volta_efetiva_em IS NULL OR volta_efetiva_em > ?4))) LIMIT 1",
            )
            .bind(&conta_id)
            .bind(provedor)
            .bind(&grupo_alvo)
            .bind(agora)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            limitado.is_some()
        };
        if conta_limitada {
            motivos.push(format!("{conta_id}:grupo_limitado"));
            continue;
        }

        let (na_fila_entra, metricas) = if usar_estrategia_abertura {
            let (pos_fila, entra_fila) = fila_itens_map
                .get(&conta_id)
                .copied()
                .unwrap_or((i64::MAX, false));
            let m = if grupo_alvo == "desconhecido" {
                let rows_q = sqlx::query(
                    "SELECT uso_5h_pct, volta_5h_em, uso_semanal_pct, volta_semanal_em \
                       FROM agentes_cotas_estado \
                      WHERE conta_id = ?1 AND provedor = ?2 \
                        AND (estado_grupo IN ('livre', 'aviso_80') \
                          OR (estado_grupo IN ('limitado_5h', 'limitado_semanal') \
                              AND volta_efetiva_em IS NOT NULL AND volta_efetiva_em <= ?3))",
                )
                .bind(&conta_id)
                .bind(provedor)
                .bind(agora)
                .fetch_all(pool)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
                let mut melhor: Option<crate::agentes_limites::MetricasCotaOrdenacao> = None;
                for rq in rows_q {
                    let cand_m = crate::agentes_limites::MetricasCotaOrdenacao {
                        uso_5h_pct: rq.try_get("uso_5h_pct").unwrap_or(0.0),
                        volta_5h_em: rq.try_get("volta_5h_em").ok().flatten(),
                        uso_semanal_pct: rq.try_get("uso_semanal_pct").unwrap_or(0.0),
                        volta_semanal_em: rq.try_get("volta_semanal_em").ok().flatten(),
                        posicao: pos_fila,
                    };
                    if melhor.is_none_or(|atual_m| {
                        crate::agentes_limites::comparar_por_estrategia(
                            estrategia_fila,
                            &cand_m,
                            &conta_id,
                            &atual_m,
                            &conta_id,
                            agora,
                        )
                        .is_lt()
                    }) {
                        melhor = Some(cand_m);
                    }
                }
                melhor.unwrap_or(crate::agentes_limites::MetricasCotaOrdenacao {
                    posicao: pos_fila,
                    ..Default::default()
                })
            } else {
                let row_q = sqlx::query(
                    "SELECT uso_5h_pct, volta_5h_em, uso_semanal_pct, volta_semanal_em \
                       FROM agentes_cotas_estado \
                      WHERE conta_id = ?1 AND provedor = ?2 AND grupo_cota = ?3 \
                      LIMIT 1",
                )
                .bind(&conta_id)
                .bind(provedor)
                .bind(&grupo_alvo)
                .fetch_optional(pool)
                .await
                .map_err(|e| ErroApi::interno(&e.to_string()))?;
                match row_q {
                    Some(rq) => crate::agentes_limites::MetricasCotaOrdenacao {
                        uso_5h_pct: rq.try_get("uso_5h_pct").unwrap_or(0.0),
                        volta_5h_em: rq.try_get("volta_5h_em").ok().flatten(),
                        uso_semanal_pct: rq.try_get("uso_semanal_pct").unwrap_or(0.0),
                        volta_semanal_em: rq.try_get("volta_semanal_em").ok().flatten(),
                        posicao: pos_fila,
                    },
                    None => crate::agentes_limites::MetricasCotaOrdenacao {
                        posicao: pos_fila,
                        ..Default::default()
                    },
                }
            };
            (entra_fila, m)
        } else {
            (
                false,
                crate::agentes_limites::MetricasCotaOrdenacao::default(),
            )
        };

        elegiveis.push(Cand {
            conta_id,
            escopo_conta,
            tipo,
            perfil_nome: pnome,
            na_fila_entra,
            metricas,
        });
    }

    // M3 (revisão R1) / C10-21.4(2):
    // 1. Se o padrão configurado pela pessoa é a conta `sem_conta` e está elegível, ele vence.
    if let Some(ref pid) = padrao_id
        && let Some(c) = elegiveis
            .iter()
            .find(|c| c.conta_id == *pid && c.tipo == "sem_conta")
    {
        return Ok(ContaResolvida {
            conta_id: c.conta_id.clone(),
            perfil_nome: c.perfil_nome.clone(),
            tipo: c.tipo.clone(),
            escolha: "padrao",
        });
    }

    // 2. Ordem estrita por regra (`C10-21.4(2)`):
    //    - `so_propria`: padrão pessoal -> pessoal mais antiga (`criada_em ASC`) -> `sem_conta`
    //    - `sempre_time`: padrão do time -> time de menor prioridade -> `sem_conta`
    //    - `propria_senao_time`: primeiro como `so_propria` (pessoal vence padrão do time!);
    //      só não havendo pessoal elegível, como `sempre_time` -> `sem_conta`.
    //    Quando a fila automática está ligada com estratégia de ordenação (`renova_primeiro`,
    //    `equilibrado` ou `ordem_fila`), a escolha dentro de cada faixa (`pessoal` / `time`)
    //    segue exatamente a mesma ordenação do failover (`comparar_por_estrategia`), priorizando
    //    as contas marcadas `entra = 1` na fila.
    let padrao_se = |filtro: &dyn Fn(&Cand) -> bool| -> Option<ContaResolvida> {
        let pid = padrao_id.as_deref()?;
        elegiveis
            .iter()
            .find(|c| c.conta_id == pid && filtro(c))
            .map(|c| ContaResolvida {
                conta_id: c.conta_id.clone(),
                perfil_nome: c.perfil_nome.clone(),
                tipo: c.tipo.clone(),
                escolha: "padrao",
            })
    };
    let escolher = |filtro: &dyn Fn(&Cand) -> bool| -> Option<ContaResolvida> {
        elegiveis
            .iter()
            .find(|c| filtro(c))
            .map(|c| ContaResolvida {
                conta_id: c.conta_id.clone(),
                perfil_nome: c.perfil_nome.clone(),
                tipo: c.tipo.clone(),
                escolha: "regra",
            })
    };
    let escolher_por_estrategia = |filtro: &dyn Fn(&Cand) -> bool| -> Option<ContaResolvida> {
        let mut faixa: Vec<&Cand> = elegiveis.iter().filter(|c| filtro(c)).collect();
        if faixa.is_empty() {
            return None;
        }
        let na_fila: Vec<&Cand> = faixa.iter().copied().filter(|c| c.na_fila_entra).collect();
        if !na_fila.is_empty() {
            faixa = na_fila;
        }
        faixa.sort_by(|a, b| {
            crate::agentes_limites::comparar_por_estrategia(
                estrategia_fila,
                &a.metricas,
                &a.conta_id,
                &b.metricas,
                &b.conta_id,
                agora,
            )
        });
        faixa.first().map(|c| ContaResolvida {
            conta_id: c.conta_id.clone(),
            perfil_nome: c.perfil_nome.clone(),
            tipo: c.tipo.clone(),
            escolha: if padrao_id.as_deref() == Some(c.conta_id.as_str()) {
                "padrao"
            } else {
                "regra"
            },
        })
    };

    let eh_pessoal = |c: &Cand| c.escopo_conta == "pessoal";
    let eh_time_real = |c: &Cand| c.escopo_conta == "time" && c.tipo != "sem_conta";
    let eh_sem_conta = |c: &Cand| c.tipo == "sem_conta";

    let escolhida = if usar_estrategia_abertura {
        match regra.as_str() {
            "so_propria" => {
                escolher_por_estrategia(&eh_pessoal).or_else(|| escolher(&eh_sem_conta))
            }
            "sempre_time" => {
                escolher_por_estrategia(&eh_time_real).or_else(|| escolher(&eh_sem_conta))
            }
            _ => escolher_por_estrategia(&eh_pessoal)
                .or_else(|| escolher_por_estrategia(&eh_time_real))
                .or_else(|| escolher(&eh_sem_conta)),
        }
    } else {
        match regra.as_str() {
            "so_propria" => padrao_se(&eh_pessoal)
                .or_else(|| escolher(&eh_pessoal))
                .or_else(|| escolher(&eh_sem_conta)),
            "sempre_time" => padrao_se(&eh_time_real)
                .or_else(|| escolher(&eh_time_real))
                .or_else(|| escolher(&eh_sem_conta)),
            _ => padrao_se(&eh_pessoal)
                .or_else(|| escolher(&eh_pessoal))
                .or_else(|| padrao_se(&eh_time_real))
                .or_else(|| escolher(&eh_time_real))
                .or_else(|| escolher(&eh_sem_conta)),
        }
    };

    escolhida.ok_or_else(|| {
        erro_com_detalhes(
            422,
            "conta.nenhuma_elegivel",
            "Nenhuma conta elegível disponível para este agente neste nó.",
            false,
            json!({ "motivos": motivos }),
        )
    })
}

/// Registra ou atualiza o vínculo da sessão em `agentes_contas_conversas` dentro de uma
/// transação síncrona existente (`A10` revisão R1: abertura tardia `202` em `reconciliar_abertura_tardia`).
pub fn registrar_conta_da_conversa_tx(
    tx: &mut crate::banco::Tx<'_>,
    sessao_id: &str,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    escolha: &str,
) -> Result<(), String> {
    let agora = util::agora_unix();
    let etag = novo_etag().map_err(|e| e.mensagem)?;
    let (conn, rt) = tx.conexao();
    rt.block_on(
        sqlx::query(
            "INSERT INTO agentes_contas_conversas \
             (sessao_id, pessoa, no_id, provedor, conta_id, escolha, conta_anterior, trocas_qtd, etag, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', 0, ?7, ?8, ?8) \
             ON CONFLICT(sessao_id) DO UPDATE SET \
                 conta_anterior = COALESCE(agentes_contas_conversas.conta_id, agentes_contas_conversas.conta_anterior), \
                 conta_id = excluded.conta_id, \
                 escolha = excluded.escolha, \
                 trocas_qtd = agentes_contas_conversas.trocas_qtd + 1, \
                 etag = excluded.etag, \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(sessao_id)
        .bind(pessoa)
        .bind(no_id)
        .bind(provedor)
        .bind(conta_id)
        .bind(escolha)
        .bind(&etag)
        .bind(agora)
        .execute(&mut *conn),
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// R5 (ALTO `projecao.rs:198` + MÉDIO `canal.rs:910`): tenta gravar o vínculo da sessão em
/// `agentes_contas_conversas` protegido por `SAVEPOINT`, sem derrubar a transação externa caso o
/// gatilho SQLite recuse a conta (ex.: perfil saiu de `pronto` após `202 Accepted`). Registra log
/// e auditoria em `servico_auditoria` e devolve `Ok(false)` para permitir o commit de `SESSOES`
/// e do restante do lote de eventos do nó.
#[allow(clippy::too_many_arguments)]
pub fn tentar_registrar_conta_da_conversa_tx(
    tx: &mut crate::banco::Tx<'_>,
    sessao_id: &str,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    escolha: &str,
    origem: &str,
) -> Result<bool, String> {
    {
        let (conn, rt) = tx.conexao();
        rt.block_on(sqlx::query("SAVEPOINT sp_ag_conta_conv").execute(&mut *conn))
            .map_err(|e| e.to_string())?;
    }
    match registrar_conta_da_conversa_tx(tx, sessao_id, pessoa, no_id, provedor, conta_id, escolha)
    {
        Ok(()) => {
            let (conn, rt) = tx.conexao();
            rt.block_on(sqlx::query("RELEASE SAVEPOINT sp_ag_conta_conv").execute(&mut *conn))
                .map_err(|e| e.to_string())?;
            Ok(true)
        }
        Err(motivo) => {
            {
                let (conn, rt) = tx.conexao();
                let _ = rt.block_on(
                    sqlx::query("ROLLBACK TO SAVEPOINT sp_ag_conta_conv").execute(&mut *conn),
                );
                let _ = rt.block_on(
                    sqlx::query("RELEASE SAVEPOINT sp_ag_conta_conv").execute(&mut *conn),
                );
            }
            util::registrar(&format!(
                "sessão {sessao_id} (nó {no_id}, origem {origem}): vínculo com conta {conta_id} recusado ({motivo}); mantendo sessão e lote"
            ));
            let _ = crate::banco::auditar(
                tx,
                &json!({
                    "tipo": "agente_conta.vinculo_ignorado",
                    "origem": origem,
                    "sessao": sessao_id,
                    "no": no_id,
                    "provedor": provedor,
                    "conta_id": conta_id,
                    "escolha": escolha,
                    "motivo": motivo,
                }),
            );
            Ok(false)
        }
    }
}

/// Registra ou atualiza o vínculo da sessão em `agentes_contas_conversas`.
pub async fn registrar_conta_da_conversa(
    srv: &Srv,
    sessao_id: &str,
    pessoa: &str,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    escolha: &str,
) -> Result<(), ErroApi> {
    let agora = util::agora_unix();
    let etag = novo_etag()?;
    sqlx::query(
        "INSERT INTO agentes_contas_conversas \
         (sessao_id, pessoa, no_id, provedor, conta_id, escolha, conta_anterior, trocas_qtd, etag, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', 0, ?7, ?8, ?8) \
         ON CONFLICT(sessao_id) DO UPDATE SET \
             conta_anterior = COALESCE(agentes_contas_conversas.conta_id, agentes_contas_conversas.conta_anterior), \
             conta_id = excluded.conta_id, \
             escolha = excluded.escolha, \
             trocas_qtd = agentes_contas_conversas.trocas_qtd + 1, \
             etag = excluded.etag, \
             atualizado_em = excluded.atualizado_em",
    )
    .bind(sessao_id)
    .bind(pessoa)
    .bind(no_id)
    .bind(provedor)
    .bind(conta_id)
    .bind(escolha)
    .bind(&etag)
    .bind(agora)
    .execute(srv.banco.pool_nucleo())
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    Ok(())
}

// =========================================================================
// Pedidos vindos do nó no canal do contrato (`canal.rs::pedido_do_no`)
// =========================================================================

fn retorno_erro_no(id: Value, codigo: &str, mensagem: &str, pode_repetir: bool) -> Value {
    json!({
        "v": 1,
        "tipo": "retorno",
        "id": id,
        "ok": false,
        "erro": {
            "codigo": codigo,
            "mensagem": mensagem,
            "pode_repetir": pode_repetir,
        }
    })
}

/// `pedido: perfil.login_codigo { login, tentativa }` (`EP10-02`, `C10-12.5`, `TC10-04`).
/// Consumo único em RAM (`TTL 30 s`), incrementa `tentativas_codigo` e devolve `{ codigo }`.
pub fn pedido_login_codigo(srv: &Srv, no: &str, v: &Value) -> Value {
    let id = v["id"].clone();
    let Some(login_id) = v["dados"]["login"].as_str().filter(|s| util::id_valido(s)) else {
        return retorno_erro_no(id, "perfil.login_nao_encontrado", "login ausente.", false);
    };
    let tentativa = v["dados"]["tentativa"].as_u64().unwrap_or(0) as u32;
    if tentativa == 0 || tentativa > 3 {
        return retorno_erro_no(
            id,
            "perfil.login_nao_encontrado",
            "tentativa inválida.",
            false,
        );
    }

    // H9: confere também `expira_em > agora` antes de entregar código colado ao nó.
    let agora_check = util::agora_unix();
    let pool = srv.banco.pool_nucleo().clone();
    let login_s = login_id.to_owned();
    let no_s = no.to_owned();
    let pertence = srv.banco.transacao(move |tx| {
        let (conn, rt) = tx.conexao();
        let ok: Option<String> = rt
            .block_on(
                sqlx::query_scalar(
                    "SELECT no_id FROM agentes_contas_logins \
                      WHERE login_id = ?1 AND no_id = ?2 AND estado = 'verificando' \
                        AND expira_em > ?3",
                )
                .bind(&login_s)
                .bind(&no_s)
                .bind(agora_check)
                .fetch_optional(&mut *conn),
            )
            .map_err(|e| e.to_string())?;
        Ok(ok.is_some())
    });

    if !matches!(pertence, Ok(true)) {
        return retorno_erro_no(
            id,
            "perfil.login_nao_encontrado",
            "Fluxo de login não está aguardando retirada de código neste nó.",
            false,
        );
    }

    let Some(seg) = srv.agentes.retirar_codigo_login(login_id, tentativa) else {
        return retorno_erro_no(
            id,
            "perfil.login_nao_encontrado",
            "Código ausente ou expirado.",
            false,
        );
    };

    let login_upd = login_id.to_owned();
    let agora = util::agora_unix();
    let _ = srv.banco.transacao(move |tx| {
        let (conn, rt) = tx.conexao();
        let _ = rt.block_on(
            sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET tentativas_codigo = MAX(tentativas_codigo, ?1), atualizado_em = ?2 \
                  WHERE login_id = ?3",
            )
            .bind(i64::from(tentativa))
            .bind(agora)
            .bind(&login_upd)
            .execute(&mut *conn),
        );
        Ok(())
    });
    let _ = pool;

    json!({
        "v": 1,
        "tipo": "retorno",
        "id": id,
        "ok": true,
        "resultado": {
            "codigo": seg.expor(),
        }
    })
}

/// `pedido: credencial_agente.obter { perfil, sessao?, finalidade }` (`EP10-05`, `C10-28`, `TC10-15`).
/// Só entrega nos 3 casos fechados de `C10-28.1`, com auditoria obrigatória e zero vazamento.
pub fn pedido_credencial_agente(srv: &Srv, no: &str, v: &Value) -> Value {
    let id = v["id"].clone();
    let Some(perfil) = v["dados"]["perfil"].as_str().filter(|s| util::id_valido(s)) else {
        return retorno_erro_no(
            id,
            "perfil.credencial_indisponivel",
            "Perfil ausente ou inválido.",
            false,
        );
    };
    let sessao_opt = v["dados"]["sessao"]
        .as_str()
        .filter(|s| util::id_valido(s))
        .map(str::to_owned);
    let Some(finalidade) = v["dados"]["finalidade"].as_str() else {
        return retorno_erro_no(
            id,
            "perfil.credencial_indisponivel",
            "Finalidade ausente.",
            false,
        );
    };

    let no_s = no.to_owned();
    let perfil_s = perfil.to_owned();
    let sessao_c = sessao_opt.clone();
    let finalidade_s = finalidade.to_owned();

    // Verifica autoridade do pedido síncrono via transação de leitura no nucleo.db.
    // C3 (revisão R1): nunca usa `ab_geral_em_voo`; só libera para `(no_id, perfil_nome)` exato
    // e para os valores canônicos do motor rev 7 (`"conferir"` e `"sessao"`).
    let chave_np = (no_s.clone(), perfil_s.clone());
    let conf_em_voo = travar(&srv.agentes.conferencias_em_voo)
        .get(&chave_np)
        .copied()
        .unwrap_or(0)
        > 0;
    let chave_candidata_ram: Option<String> = if finalidade_s == "conferir" && conf_em_voo {
        let agora_inst = Instant::now();
        let mut map = travar(&srv.agentes.chaves_candidatas_em_voo);
        map.retain(|_, (_, _, exp)| *exp > agora_inst);
        map.get(&chave_np)
            .filter(|(_, _, exp)| *exp > agora_inst)
            .map(|(_, seg, _)| seg.expor().to_owned())
    } else {
        None
    };
    let mut aberturas_candidatas: Vec<(String, String)> = {
        let agora_inst = Instant::now();
        let mut map = travar(&srv.agentes.aberturas_chave_em_voo);
        map.retain(|_, lista| {
            lista.retain(|e| e.expira_em > agora_inst);
            !lista.is_empty()
        });
        map.get(&chave_np)
            .map(|lista| {
                lista
                    .iter()
                    .map(|e| (e.conta_id.clone(), e.dono_pessoa.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    // Também reconhece abertura `202` em `srv.em_voo` SE E SOMENTE SE `conta_resolvida`
    // bater exatamente no `(perfil_nome, tipo == "chave_api")` (sem nunca aceitar outra conta!).
    if let Some(ab) = travar(&srv.em_voo).get(&no_s)
        && let Some((_, ref cr)) = ab.conta_resolvida
        && cr.tipo == "chave_api"
        && cr.perfil_nome == perfil_s
    {
        aberturas_candidatas.push((cr.conta_id.clone(), ab.pessoa.clone()));
    }

    let res = srv.banco.transacao(move |tx| {
        let (conn, rt) = tx.conexao();
        // 1. Nó precisa estar ativo e não revogado.
        let no_ok: Option<String> = rt
            .block_on(
                sqlx::query_scalar(
                    "SELECT no_id FROM nos_usuarios_so WHERE no_id = ?1 AND revogado_em IS NULL",
                )
                .bind(&no_s)
                .fetch_optional(&mut *conn),
            )
            .map_err(|e| e.to_string())?;
        if no_ok.is_none() {
            return Ok(Err(("no_revogado", "", "", "")));
        }

        // 2. Perfil deve estar registrado para uma conta `chave_api`.
        let linha = rt
            .block_on(
                sqlx::query(
                    "SELECT c.conta_id, c.provedor, c.escopo_conta, COALESCE(c.dono_pessoa, '') AS dono, \
                            c.tipo, COALESCE(c.variante, '') AS variante, c.ciclo, c.pausada, c.chave_cofre_id, f.estado_local, f.origem, \
                            k.valor_enc, COALESCE(k.escopo, '') AS chave_escopo, \
                            COALESCE(k.dono_ou_app_id, '') AS chave_dono \
                       FROM agentes_contas_perfis f \
                       JOIN agentes_contas c ON c.conta_id = f.conta_id \
                       LEFT JOIN chaves_cofre k ON k.id = c.chave_cofre_id \
                      WHERE f.no_id = ?1 AND f.perfil_nome = ?2",
                )
                .bind(&no_s)
                .bind(&perfil_s)
                .fetch_optional(&mut *conn),
            )
            .map_err(|e| e.to_string())?;
        let Some(r) = linha else {
            return Ok(Err(("perfil_nao_registrado", "", "", "")));
        };
        let conta_id: String = r.try_get("conta_id").map_err(|e| e.to_string())?;
        let provedor: String = r.try_get("provedor").map_err(|e| e.to_string())?;
        let escopo_conta: String = r.try_get("escopo_conta").map_err(|e| e.to_string())?;
        let dono: String = r.try_get("dono").map_err(|e| e.to_string())?;
        let tipo: String = r.try_get("tipo").map_err(|e| e.to_string())?;
        let variante: String = r.try_get("variante").map_err(|e| e.to_string())?;
        let ciclo: String = r.try_get("ciclo").map_err(|e| e.to_string())?;
        let pausada: i64 = r.try_get("pausada").map_err(|e| e.to_string())?;
        let estado_local: String = r.try_get("estado_local").map_err(|e| e.to_string())?;
        let origem_perfil: String = r.try_get("origem").map_err(|e| e.to_string())?;
        let valor_enc: Option<String> = r.try_get("valor_enc").map_err(|e| e.to_string())?;
        let chave_escopo: String = r.try_get("chave_escopo").map_err(|e| e.to_string())?;
        let chave_dono: String = r.try_get("chave_dono").map_err(|e| e.to_string())?;

        // F8: perfil de repasse (`origem = 'sem_credencial'`) nunca recebe chave em claro no nó.
        if origem_perfil != "chave_do_cofre" {
            return Ok(Err(("perfil_repasse_sem_credencial", "", "", "")));
        }
        if tipo != "chave_api" {
            return Ok(Err(("nao_e_chave_api", "", "", "")));
        }
        if ciclo == "removendo" || estado_local == "removendo" {
            return Ok(Err(("conta_pausada_ou_removendo", "", "", "")));
        }
        // X2: conta `pausada` não entrega chave para `sessao`, mas permite conferir a chave
        // candidata em RAM durante `PUT /contas/{id}/chave` (rotação de chave em conta pausada).
        let rotacao_pausada_ok =
            finalidade_s == "conferir" && conf_em_voo && chave_candidata_ram.is_some();
        if pausada == 1 && !rotacao_pausada_ok {
            return Ok(Err(("conta_pausada_ou_removendo", "", "", "")));
        }

        // 3. Provedor não pode estar desligado no nó.
        let prov_desl: Option<i64> = rt
            .block_on(
                sqlx::query_scalar(
                    "SELECT 1 FROM agentes_provedores_nos \
                      WHERE no_id = ?1 AND provedor = ?2 AND estado = 'desligado'",
                )
                .bind(&no_s)
                .bind(&provedor)
                .fetch_optional(&mut *conn),
            )
            .map_err(|e| e.to_string())?;
        if prov_desl.is_some() {
            return Ok(Err(("provedor_desligado", "", "", "")));
        }

        // 4. Confere estritamente as finalidades canônicas do motor rev 7 (`C3`, `C10-28.1`):
        //    - `"conferir"`: somente com `conferencias_em_voo` ativo para `(no, perfil)`.
        //    - `"sessao"`: abertura/troca em voo para `(no, perfil, conta_id)` com dono em
        //      `agentes_contas_alcance`, OU sessão ativa existente vinculada a `conta_id`
        //      com dono em `agentes_contas_alcance`.
        let permitido = match finalidade_s.as_str() {
            "conferir" => conf_em_voo && matches!(ciclo.as_str(), "conectando" | "vigente"),
            "sessao" => {
                if ciclo != "vigente" {
                    false
                } else {
                    let mut ok_ab = false;
                    for (cid_ab, dono_ab) in &aberturas_candidatas {
                        if cid_ab == &conta_id {
                            let alc: Option<i64> = rt
                                .block_on(
                                    sqlx::query_scalar(
                                        "SELECT 1 FROM agentes_contas_alcance \
                                          WHERE pessoa = ?1 AND conta_id = ?2",
                                    )
                                    .bind(dono_ab)
                                    .bind(&conta_id)
                                    .fetch_optional(&mut *conn),
                                )
                                .map_err(|e| e.to_string())?;
                            if alc.is_some() {
                                ok_ab = true;
                                break;
                            }
                        }
                    }
                    if ok_ab {
                        true
                    } else if let Some(ref sid) = sessao_c {
                        let sess_ok: Option<String> = rt
                            .block_on(
                                sqlx::query_scalar(
                                    "SELECT ac.pessoa \
                                       FROM agentes_contas_conversas ac \
                                       JOIN servico_sessoes ss ON ss.sessao_id = ac.sessao_id \
                                       JOIN agentes_contas_alcance v ON v.pessoa = ac.pessoa AND v.conta_id = ac.conta_id \
                                      WHERE ac.sessao_id = ?1 AND ac.no_id = ?2 AND ac.conta_id = ?3 \
                                        AND ss.estado != 'fechada'",
                                )
                                .bind(sid)
                                .bind(&no_s)
                                .bind(&conta_id)
                                .fetch_optional(&mut *conn),
                            )
                            .map_err(|e| e.to_string())?;
                        sess_ok.is_some()
                    } else {
                        false
                    }
                }
            }
            _ => false,
        };
        if !permitido {
            return Ok(Err(("fora_das_tres_situacoes", "", "", "")));
        }
        if let Some(cand_seg) = chave_candidata_ram {
            return Ok(Ok((
                conta_id,
                provedor,
                variante,
                escopo_conta,
                dono,
                chave_escopo,
                chave_dono,
                None,
                Some(cand_seg),
            )));
        }
        let Some(cifrado) = valor_enc else {
            return Ok(Err(("chave_ausente_no_cofre", "", "", "")));
        };
        Ok(Ok((
            conta_id,
            provedor,
            variante,
            escopo_conta,
            dono,
            chave_escopo,
            chave_dono,
            Some(cifrado),
            None,
        )))
    });

    match res {
        Ok(Ok((
            conta_id,
            provedor,
            variante,
            escopo_conta,
            dono,
            chave_escopo,
            chave_dono,
            cifrado_opt,
            cand_opt,
        ))) => {
            let aberto = if let Some(seg) = cand_opt {
                Some(seg)
            } else if let Some(cifrado) = cifrado_opt {
                let esc = if !chave_escopo.is_empty() {
                    escopo_cofre_chave(&chave_escopo, &chave_dono)
                } else {
                    escopo_cofre_conta(
                        &escopo_conta,
                        if dono.is_empty() {
                            None
                        } else {
                            Some(dono.as_str())
                        },
                    )
                };
                srv.agentes.cofre.abrir_no_escopo(&esc, &cifrado)
            } else {
                None
            };
            match aberto {
                Some(segredo) => {
                    let seg_zero = Zeroizing::new(segredo);
                    gravar_auditoria_sync(
                        srv,
                        "sistema",
                        "sistema",
                        "credencial_entregue",
                        &conta_id,
                        &provedor,
                        no,
                        "",
                        "ok",
                        "",
                        &format!("finalidade={finalidade}"),
                    );
                    let mut resultado = json!({
                        "segredo": seg_zero.as_str(),
                        "id": conta_id,
                    });
                    if !variante.is_empty() {
                        resultado["variante"] = json!(variante);
                    }
                    json!({
                        "v": 1,
                        "tipo": "retorno",
                        "id": id,
                        "ok": true,
                        "resultado": resultado,
                    })
                }
                None => {
                    gravar_auditoria_sync(
                        srv,
                        "sistema",
                        "sistema",
                        "credencial_recusada",
                        &conta_id,
                        &provedor,
                        no,
                        "",
                        "falhou",
                        "perfil.credencial_indisponivel",
                        "falha ao decifrar cofre",
                    );
                    retorno_erro_no(
                        id,
                        "perfil.credencial_indisponivel",
                        "Falha ao obter credencial no cofre.",
                        true,
                    )
                }
            }
        }
        Ok(Err((motivo, _, _, _))) => {
            gravar_auditoria_sync(
                srv,
                "sistema",
                "sistema",
                "credencial_recusada",
                "",
                "",
                no,
                "",
                "negado",
                "perfil.credencial_indisponivel",
                motivo,
            );
            retorno_erro_no(
                id,
                "perfil.credencial_indisponivel",
                "Credencial não autorizada para este pedido.",
                false,
            )
        }
        Err(_) => retorno_erro_no(
            id,
            "perfil.credencial_indisponivel",
            "Erro interno ao consultar credencial.",
            true,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn gravar_auditoria_sync(
    srv: &Srv,
    pessoa: &str,
    tipo_ator: &str,
    acao: &str,
    conta_id: &str,
    provedor: &str,
    no_id: &str,
    login_id: &str,
    resultado: &str,
    codigo_erro: &str,
    detalhe: &str,
) {
    let pool_ev = srv.banco.pool_eventos().clone();
    let p = pessoa.to_owned();
    let ta = tipo_ator.to_owned();
    let ac = acao.to_owned();
    let cid = conta_id.to_owned();
    let pr = provedor.to_owned();
    let nid = no_id.to_owned();
    let lid = login_id.to_owned();
    let res = resultado.to_owned();
    let ce = codigo_erro.to_owned();
    let det = redigir_detalhe_auditoria(detalhe);
    let em = util::agora_unix();
    let _ = srv.banco.executar_async(move || async move {
        let _ = sqlx::query(
            "INSERT INTO agentes_contas_auditoria \
             (pessoa, tipo_ator, acao, conta_id, provedor, no_id, login_id, resultado, codigo_erro, detalhe, em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&p)
        .bind(&ta)
        .bind(&ac)
        .bind(&cid)
        .bind(&pr)
        .bind(&nid)
        .bind(&lid)
        .bind(&res)
        .bind(&ce)
        .bind(&det)
        .bind(em)
        .execute(&pool_ev)
        .await;
        Ok(())
    });
}

// =========================================================================
// Sanitização pré-gravação e ingestão de eventos do nó (`canal.rs`)
// =========================================================================

/// Sanitiza eventos do nó ANTES de gravá-los em `eventos_outbox`/`eventos_consumo` (`EP10-18`, `TC10-01`, `H11`).
/// - Em `conta.estado` e `perfil.login`: remove `url_verificacao`, `url`, `endereco`,
///   `codigo_dispositivo`, `codigo`, `segredo`, `chave`, sanitiza `host_verificacao`/`host`
///   para host puro (sem URL completa) e remove e-mail/texto longo em `rotulo` ou `plano`.
/// - Em qualquer evento de agentes: descarta `conta_id` forjado pelo nó (`TC10-05`).
pub fn sanitizar_evento_antes_de_gravar(ev: &mut Value) {
    let nome = ev["nome"].as_str().unwrap_or_default().to_owned();
    let Some(dados) = ev.get_mut("dados").and_then(Value::as_object_mut) else {
        return;
    };
    // TC10-05: `conta_id` vindo do nó nunca é fonte de verdade.
    if matches!(nome.as_str(), "conta.estado" | "perfil.login" | "limite") {
        dados.remove("conta_id");
    }
    if matches!(nome.as_str(), "conta.estado" | "perfil.login") {
        // H11: nunca persiste URL completa, código ou segredo em `conta.estado` nem `perfil.login`.
        for campo in [
            "url_verificacao",
            "url",
            "endereco",
            "codigo_dispositivo",
            "codigo",
            "segredo",
            "chave",
        ] {
            dados.remove(campo);
        }
        // `host_verificacao` e `host` devem conter apenas o nome do servidor, nunca URL/caminho/query.
        for campo_host in ["host_verificacao", "host"] {
            if let Some(bruto) = dados
                .get(campo_host)
                .and_then(Value::as_str)
                .map(str::to_owned)
            {
                let host_ok = !bruto.contains("://")
                    && !bruto.contains('/')
                    && !bruto.contains('?')
                    && !bruto.contains('#')
                    && !bruto.contains('@')
                    && extrair_host_seguro(&bruto).is_some();
                if let Some(limpo) = extrair_host_seguro(&bruto)
                    && host_ok
                {
                    dados.insert(campo_host.to_owned(), json!(limpo));
                } else {
                    dados.remove(campo_host);
                }
            }
        }
        if let Some(rot) = dados
            .get("rotulo")
            .and_then(Value::as_str)
            .map(str::to_owned)
            && (parece_email(&rot) || rot.contains('@') || rot.chars().count() > 16)
        {
            dados.remove("rotulo");
        }
        if let Some(pl) = dados
            .get("plano")
            .and_then(Value::as_str)
            .map(str::to_owned)
            && (parece_email(&pl) || pl.contains('@') || pl.chars().count() > 60)
        {
            dados.remove("plano");
        }
    }
}

/// Processa eventos relevantes do nó (`conta.estado`, `perfil.login`, `sessao.aberta`,
/// `turno.inicio`, `turno.fim`, `limite`, `sessao.estado`, `no.estado`)
/// após a gravação do lote no `canal.rs` (sem segurar `srv.gravacao` nem transação de escrita).
pub async fn processar_eventos_lote_no(srv: &Arc<Srv>, no: &str, aceitos: &[Value]) {
    let sessoes_com_limite: HashSet<&str> = aceitos
        .iter()
        .filter(|ev| {
            ev["nome"].as_str() == Some("limite") && ev["dados"]["tipo"].as_str() != Some("uso")
        })
        .filter_map(|ev| ev["sessao"].as_str())
        .collect();
    for ev in aceitos {
        if matches!(ev["nome"].as_str(), Some("turno.inicio" | "turno.fim"))
            && turno_de_sessao_de_outro_no(srv, no, ev)
        {
            continue;
        }
        match ev["nome"].as_str() {
            Some("conta.estado") => processar_conta_estado(srv, no, ev).await,
            Some("perfil.login") => processar_perfil_login(srv, no, ev).await,
            Some("sessao.aberta") => processar_sessao_aberta_opcoes(srv, no, ev).await,
            Some("limite") => crate::agentes_limites::processar_evento_limite(srv, no, ev).await,
            Some("sessao.estado") => {
                crate::agentes_limites::ao_sessao_estado(srv, no, ev, &sessoes_com_limite).await;
            }
            Some("erro") => {
                crate::agentes_limites::ao_evento_erro(srv, no, ev).await;
                crate::nucleo::situacao::ao_evento_erro(srv, no, ev).await;
            }
            Some("turno.fim") => {
                processar_turno_fim(srv, no, ev).await;
                crate::troca_agente::ao_turno_fim_executar_troca_pendente(srv, no, ev).await;
                // : conclusão automática da conversa ligada à sessão.
                crate::nucleo::situacao::ao_turno_fim(srv, no, ev).await;
                // P1: auto-conclusão de filha sem pendências + entrega não-bloqueante à principal.
                crate::equipe::pos_turno_fim_filha(srv, no, ev).await;
            }
            Some("no.estado") => processar_no_estado(srv, no, ev).await,
            // : turno rodando e situação `trabalhando` da conversa ligada à sessão.
            Some("turno.inicio") => {
                crate::nucleo::situacao::ao_turno_inicio(srv, no, ev).await;
                crate::equipe::ao_avanco_turno_filha(srv, no, ev).await;
            }
            _ => {}
        }
    }
}

/// Sincroniza `agentes_contas_perfis.opcoes_json` a partir dos modelos anunciados ao vivo pelo
/// motor em `sessao.aberta` (`dados.anuncio.opcoes`). Evita que perfis medidos em versão ou
/// rollout anterior fiquem congelados sem modelos recém-liberados pelo provedor (ex.: rollout
/// server-side de `gemini-helium` mantendo a mesma CLI) e passem a ser recusados como
/// `modelo_nao_oferecido`. Só grava no banco quando a lista de modelos ou a versão da CLI mudam.
pub(crate) async fn processar_sessao_aberta_opcoes(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let dados = &ev["dados"];
    let Some(agente) = dados["agente"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && crate::agentes_catalogo::provedor_valido(s))
    else {
        return;
    };
    let Some(perfil_nome) = dados["perfil"]
        .as_str()
        .or_else(|| dados["perfil"]["nome"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let Some(anuncio) = dados.get("anuncio").filter(|v| v.is_object()) else {
        return;
    };
    let oferecidos = crate::modelos_descoberta::extrair_modelos_de_opcoes_json(anuncio);
    if oferecidos.is_empty() {
        return;
    }
    let versao_cli: String = anuncio["agente"]["versao"]
        .as_str()
        .map(str::trim)
        .unwrap_or("")
        .chars()
        .take(64)
        .collect();

    let pool = srv.banco.pool_nucleo();
    let Ok(Some((conta_id, opcoes_atual, versao_atual))) = sqlx::query_as::<
        _,
        (String, String, String),
    >(
        "SELECT f.conta_id, f.opcoes_json, f.opcoes_versao_cli \
           FROM agentes_contas_perfis f \
           JOIN agentes_contas c ON c.conta_id = f.conta_id \
          WHERE f.no_id = ?1 \
            AND f.perfil_nome = ?2 \
            AND c.provedor = ?3 \
            AND c.ciclo != 'removendo' \
            AND f.estado_local != 'removendo' \
            AND NOT (f.estado_local = 'erro' AND f.motivo_local IN ('identidade_divergente', 'isolamento_reprovado')) \
          LIMIT 1",
    )
    .bind(no_id)
    .bind(perfil_nome)
    .bind(agente)
    .fetch_optional(pool)
    .await
    else {
        return;
    };

    let modelos_mudaram = crate::modelos_descoberta::modelos_oferecidos_mudaram(
        Some(opcoes_atual.as_str()),
        &oferecidos,
    );
    let versao_mudou = !versao_cli.is_empty() && versao_cli != versao_atual.trim();
    if !modelos_mudaram && !versao_mudou {
        return;
    }

    let novo_json = if modelos_mudaram {
        crate::modelos_descoberta::mesclar_modelos_oferecidos_em_opcoes_json(
            Some(opcoes_atual.as_str()),
            &oferecidos,
        )
        .filter(|s| s.len() <= 65_536)
    } else {
        None
    };
    if novo_json.is_none() && !versao_mudou {
        return;
    }

    let agora = util::agora_unix();
    let _ = sqlx::query(
        "UPDATE agentes_contas_perfis \
            SET opcoes_json = COALESCE(?1, opcoes_json), \
                opcoes_medidas_em = CASE WHEN ?1 IS NOT NULL THEN ?2 ELSE opcoes_medidas_em END, \
                opcoes_versao_cli = CASE WHEN ?3 != '' THEN ?3 ELSE opcoes_versao_cli END, \
                atualizado_em = ?2 \
          WHERE conta_id = ?4 AND no_id = ?5 \
            AND estado_local != 'removendo' \
            AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
    )
    .bind(novo_json.as_deref())
    .bind(agora)
    .bind(&versao_cli)
    .bind(&conta_id)
    .bind(no_id)
    .execute(pool)
    .await;

    if modelos_mudaram {
        let _ =
            crate::modelos_descoberta::registrar_modelos_provedor(srv, agente, &oferecidos).await;
    }
}

/// : posse sessão↔nó no lote. `turno.inicio`/`turno.fim` de uma sessão que já é de outro
/// nó não tem efeito nenhum (retomada, situação, conta): é ignorado e auditado, a mesma regra
/// da projeção (`projecao.rs`, "sessão com o mesmo identificador vinda de outro nó").
fn turno_de_sessao_de_outro_no(srv: &Srv, no: &str, ev: &Value) -> bool {
    let Some(sessao) = ev["sessao"].as_str() else {
        return false;
    };
    let Ok(Some(s)) = srv.banco.ler::<Value>(SESSOES, sessao) else {
        return false;
    };
    if s["no"] == no {
        return false;
    }
    srv.banco.auditar(json!({
        "tipo": "no.turno_de_sessao_alheia",
        "no": no,
        "sessao": sessao,
        "evento": ev["nome"],
        "dono_no": s["no"],
    }));
    true
}

/// A2 (revisão R1) + R6 (MÉDIO / C10-07.9 / C10-16.5 / TC10-35) + Follow-up:
/// marca perfil como `erro (identidade_divergente)`, desliga o provedor naquele nó
/// (`agentes_provedores_nos.motivo = 'identidade_divergente'`), recomputa conta, audita,
/// emite aviso crítico e drena itens pendentes na fila das sessões ativas no nó (sem cancelar
/// o turno em andamento).
#[allow(clippy::too_many_arguments)]
async fn marcar_identidade_divergente(
    srv: &Arc<Srv>,
    conta_id: &str,
    no_id: &str,
    provedor: &str,
    escopo: &str,
    dono_opt: Option<&str>,
    origem: &str,
) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    // Consulta: o bloqueio que pega o perfil em `verificacao_pendente` também encerra a
    // verificação para as conversas (o cartão não fica esperando um `pronto` que não vem).
    let saiu_de_verificacao = sair_de_verificacao_pendente(
        pool,
        conta_id,
        no_id,
        "erro",
        "identidade_divergente",
        agora,
    )
    .await;
    let _ = sqlx::query(
        "UPDATE agentes_contas_perfis \
            SET estado_local = 'erro', motivo_local = 'identidade_divergente', \
                conferido_em = ?1, atualizado_em = ?1 \
          WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
    )
    .bind(agora)
    .bind(conta_id)
    .bind(no_id)
    .execute(pool)
    .await;
    // R6 (MÉDIO / C10-07.9): desliga o provedor neste nó exigindo `provar` + `liberar` (Nível 3)
    // antes de qualquer `reautenticar` ou nova conversa.
    marcar_provedor_desligado_no_no(srv, no_id, provedor, "identidade_divergente", agora).await;
    let _ = recomputar_estado_conta(srv, conta_id).await;
    if let Some(ref perfil) = saiu_de_verificacao {
        notificar_conta_estado_conversas(srv, no_id, perfil, provedor, conta_id, false, None, None)
            .await;
    }
    auditar_agentes(
        srv,
        "sistema",
        "sistema",
        "identidade_divergente",
        conta_id,
        provedor,
        no_id,
        "",
        "negado",
        "conta.identidade_divergente",
        origem,
    )
    .await;
    let dests = destinatarios_aviso_conta(pool, escopo, dono_opt).await;
    for d in dests {
        emitir_aviso_dedup(
            srv,
            &d,
            "sistema",
            conta_id,
            &format!("id_div:{conta_id}:{no_id}"),
            "critico",
            "Identidade divergente detectada na conta de agente",
            &format!(
                "O perfil de {provedor} no nó {no_id} retornou identidade diferente da registrada e foi bloqueado."
            ),
            "/config/agentes",
            JANELA_AVISO_DEDUP_S,
        )
        .await;
    }
    // Follow-up (MÉDIO / C10-07.9): drena itens pendentes na fila das sessões no nó
    // (tarefa própria, sem `sessao.parar` no turno corrente).
    agendar_dreno_filas_perfil_bloqueado(srv, no_id, conta_id, provedor, "identidade_divergente");
}

/// Follow-up: prazo de cada comando do dreno (`fila.listar` / `fila.tirar`).
const PRAZO_COMANDO_DRENO_FILA: Duration = Duration::from_secs(5);
/// Follow-up: prazo total de uma tarefa de dreno (todas as sessões somadas).
const PRAZO_TOTAL_DRENO_FILA: Duration = Duration::from_secs(30);
/// Follow-up: tetos do dreno (itens por sessão e sessões por bloqueio).
const TETO_ITENS_DRENO_FILA: usize = 128;
const TETO_SESSOES_DRENO_FILA: i64 = 64;

/// Follow-up (MÉDIO / C10-07.9): retira os itens pendentes da fila de uma sessão no nó
/// (`fila.listar` -> `fila.tirar`) sem cancelar o turno em andamento, para que o nó não puxe item
/// enfileirado no fim do turno sob perfil bloqueado ou provedor desligado. Devolve os itens
/// retirados, ou `None` quando o nó deixou de responder (quem chama para de drenar ali, sem somar
/// prazos de comando em nó que caiu).
pub async fn drenar_fila_sessao_bloqueada(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    conta_id: &str,
    provedor: &str,
    motivo_bloqueio: &str,
) -> Option<usize> {
    if !util::id_valido(sessao_id) {
        return Some(0);
    }
    if !srv.conectado(no_id) || srv.desligando.load(Ordering::SeqCst) {
        return None;
    }
    let Ok(crate::comandos::Resultado::Resposta(v)) = encaminhar_no(
        srv,
        no_id,
        "fila.listar",
        json!({ "sessao": sessao_id }),
        PRAZO_COMANDO_DRENO_FILA,
    )
    .await
    else {
        return None;
    };
    // Sessão que o nó não conhece mais (ou recusa de leitura): nada a drenar nela.
    if v["ok"] != true {
        return Some(0);
    }
    let ids: Vec<String> = v["resultado"]["fila"]["itens"]
        .as_array()
        .map(|itens| {
            itens
                .iter()
                .filter_map(|it| it["item"].as_str().filter(|s| util::id_valido(s)))
                .take(TETO_ITENS_DRENO_FILA)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut removidos = 0usize;
    let mut no_caiu = false;
    for item_id in ids {
        match encaminhar_no(
            srv,
            no_id,
            "fila.tirar",
            json!({ "sessao": sessao_id, "item": item_id }),
            PRAZO_COMANDO_DRENO_FILA,
        )
        .await
        {
            Ok(crate::comandos::Resultado::Resposta(r)) => {
                // `fila.item_nao_encontrado`: o item já saiu (andou ou foi tirado pela pessoa).
                if r["ok"] == true {
                    removidos += 1;
                }
            }
            _ => {
                no_caiu = true;
                break;
            }
        }
    }
    if removidos > 0 {
        srv.banco.auditar(json!({
            "tipo": "agente_conta.fila_bloqueada_drenada",
            "no": no_id,
            "sessao": sessao_id,
            "conta_id": conta_id,
            "provedor": provedor,
            "motivo": motivo_bloqueio,
            "itens_removidos": removidos,
        }));
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "fila_alterada",
            conta_id,
            provedor,
            no_id,
            "",
            "ok",
            "",
            &format!(
                "fila_bloqueada_drenada motivo={motivo_bloqueio} sessao={sessao_id} itens={removidos}"
            ),
        )
        .await;
    }
    if no_caiu { None } else { Some(removidos) }
}

/// Follow-up (MÉDIO / C10-07.8 / C10-07.9): drena as filas pendentes de todas as sessões não
/// fechadas daquele provedor naquele nó (com o provedor desligado nenhuma sessão dele parte nem
/// acorda ali, de nenhuma conta), mais recentes primeiro. Para na primeira falha de transporte.
pub async fn drenar_filas_perfil_bloqueado(
    srv: &Arc<Srv>,
    no_id: &str,
    conta_id: &str,
    provedor: &str,
    motivo_bloqueio: &str,
) -> usize {
    if !srv.conectado(no_id) {
        return 0;
    }
    let pool = srv.banco.pool_nucleo();
    let sessoes: Vec<(String, Option<String>)> = match sqlx::query_as(
        "SELECT sessao_id, conta_id FROM agentes_contas_conversas \
          WHERE no_id = ?1 AND (conta_id = ?2 OR provedor = ?3) \
          ORDER BY atualizado_em DESC LIMIT ?4",
    )
    .bind(no_id)
    .bind(conta_id)
    .bind(provedor)
    .bind(TETO_SESSOES_DRENO_FILA)
    .fetch_all(pool)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            util::registrar(&format!(
                "nó {no_id}: dreno de fila ({motivo_bloqueio}) sem lista de sessões: {e}"
            ));
            return 0;
        }
    };

    let mut total = 0usize;
    for (sid, conta_sessao) in sessoes {
        if let Ok(Some(s)) = srv.banco.ler::<Value>(SESSOES, &sid)
            && s["estado"].as_str() == Some("fechada")
        {
            continue;
        }
        // A auditoria fica na conta dona da sessão (a do bloqueio quando a sessão não tem conta).
        let conta_aud = conta_sessao
            .as_deref()
            .filter(|c| !c.is_empty())
            .unwrap_or(conta_id);
        match drenar_fila_sessao_bloqueada(srv, no_id, &sid, conta_aud, provedor, motivo_bloqueio)
            .await
        {
            Some(n) => total += n,
            None => break,
        }
    }
    total
}

/// Follow-up (MÉDIO / C10-07.9): agenda o dreno das filas do provedor bloqueado numa tarefa
/// própria, fora do worker FIFO de eventos do nó e fora da resposta HTTP, com prazo total curto.
pub fn agendar_dreno_filas_perfil_bloqueado(
    srv: &Arc<Srv>,
    no_id: &str,
    conta_id: &str,
    provedor: &str,
    motivo_bloqueio: &str,
) {
    if !srv.conectado(no_id) || srv.desligando.load(Ordering::SeqCst) {
        return;
    }
    let srv_d = srv.clone();
    let no = no_id.to_owned();
    let conta = conta_id.to_owned();
    let prov = provedor.to_owned();
    let motivo = motivo_bloqueio.to_owned();
    tokio::spawn(async move {
        let dreno = drenar_filas_perfil_bloqueado(&srv_d, &no, &conta, &prov, &motivo);
        if tokio::time::timeout(PRAZO_TOTAL_DRENO_FILA, dreno)
            .await
            .is_err()
        {
            util::registrar(&format!(
                "nó {no}: dreno de fila ({motivo}) passou de {}s e parou",
                PRAZO_TOTAL_DRENO_FILA.as_secs()
            ));
        }
    });
}

/// Follow-up (MÉDIO / C10-07.9): agenda o dreno da fila de uma sessão (`turno.fim` sob
/// bloqueio), na mesma tarefa própria e com o mesmo prazo total.
pub fn agendar_dreno_fila_sessao(
    srv: &Arc<Srv>,
    no_id: &str,
    sessao_id: &str,
    conta_id: &str,
    provedor: &str,
    motivo_bloqueio: &str,
) {
    if !srv.conectado(no_id) || srv.desligando.load(Ordering::SeqCst) {
        return;
    }
    let srv_d = srv.clone();
    let no = no_id.to_owned();
    let sessao = sessao_id.to_owned();
    let conta = conta_id.to_owned();
    let prov = provedor.to_owned();
    let motivo = motivo_bloqueio.to_owned();
    tokio::spawn(async move {
        let dreno = drenar_fila_sessao_bloqueada(&srv_d, &no, &sessao, &conta, &prov, &motivo);
        let _ = tokio::time::timeout(PRAZO_TOTAL_DRENO_FILA, dreno).await;
    });
}

/// Payload seguro do aviso `conta.estado` entregue à conversa (só SSE; nada no retrato da sessão).
/// Regra de segurança (`TC10-24` / `EP12-04`): NUNCA inclui `url_verificacao` — a UI usa
/// `conta_id` para chamar `POST /api/v1/config/agentes/contas/{conta_id}/verificacao` sob clique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoContaConversa {
    pub perfil: String,
    pub provedor: String,
    pub verificacao_pendente: bool,
    pub conta_id: Option<String>,
    pub host_verificacao: Option<String>,
}

/// Sanitiza `host_verificacao` para host puro (sem esquema, caminho, query, fragmento ou `@`).
pub fn sanitizar_host_verificacao(bruto: &str) -> Option<String> {
    let limpo = bruto.trim();
    if limpo.is_empty()
        || limpo.contains("://")
        || limpo.contains('/')
        || limpo.contains('?')
        || limpo.contains('#')
        || limpo.contains('@')
    {
        return None;
    }
    extrair_host_seguro(limpo)
}

/// Constrói o payload de estado da conta entregue à conversa com garantia de nunca incluir
/// `url_verificacao`, `codigo` ou segredos (`TC10-24` / `EP12-04`).
pub fn montar_conta_estado_conversa(
    perfil: &str,
    provedor: &str,
    conta_id: Option<&str>,
    verificacao_pendente: bool,
    host_verificacao: Option<&str>,
) -> EstadoContaConversa {
    let host_seguro = if verificacao_pendente {
        host_verificacao.and_then(sanitizar_host_verificacao)
    } else {
        None
    };
    EstadoContaConversa {
        perfil: perfil.to_owned(),
        provedor: provedor.to_owned(),
        verificacao_pendente,
        conta_id: conta_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        host_verificacao: host_seguro,
    }
}

/// Teto de conversas abertas avisadas por um `conta.estado` (as de atividade mais recente primeiro).
pub const TETO_SESSOES_CONTA_ESTADO: i64 = 64;

/// Dono da sessão quando ela é deste nó, está aberta e tem dono. Só leitura das colunas
/// projetadas de `servico_sessoes` (o retrato em `dados_json` não é lido nem gravado).
async fn dono_de_sessao_aberta_no_no(
    pool: &SqlitePool,
    sessao_id: &str,
    no_id: &str,
) -> Option<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT dono_sessao FROM servico_sessoes \
          WHERE sessao_id = ?1 AND no_id = ?2 AND estado != 'fechada' AND dono_sessao != ''",
    )
    .bind(sessao_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Conversas que recebem o `conta.estado` de uma conta neste nó: a sessão do evento (se houver)
/// e as conversas abertas ligadas à conta em `agentes_contas_conversas`, limitadas a
/// [`TETO_SESSOES_CONTA_ESTADO`] pela atividade mais recente. Devolve `(sessao, dono)`.
async fn sessoes_para_conta_estado(
    pool: &SqlitePool,
    no_id: &str,
    conta_id: &str,
    sessao_ev: Option<&str>,
) -> Vec<(String, String)> {
    let mut sessoes: Vec<(String, String)> = Vec::new();
    if let Some(sid) = sessao_ev.filter(|s| util::id_valido(s))
        && let Some(dono) = dono_de_sessao_aberta_no_no(pool, sid, no_id).await
    {
        sessoes.push((sid.to_owned(), dono));
    }
    let vinculadas: Vec<(String, String)> = sqlx::query_as(
        "SELECT ac.sessao_id, ss.dono_sessao \
           FROM agentes_contas_conversas ac \
           JOIN servico_sessoes ss ON ss.sessao_id = ac.sessao_id \
          WHERE ac.conta_id = ?1 AND ac.no_id = ?2 \
            AND ss.no_id = ?2 AND ss.estado != 'fechada' AND ss.dono_sessao != '' \
          ORDER BY ss.atualizado_em DESC, ac.sessao_id ASC \
          LIMIT ?3",
    )
    .bind(conta_id)
    .bind(no_id)
    .bind(TETO_SESSOES_CONTA_ESTADO)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for (sid, dono) in vinculadas {
        if util::id_valido(&sid) && !sessoes.iter().any(|(s, _)| *s == sid) {
            sessoes.push((sid, dono));
        }
    }
    sessoes
}

/// Tira o perfil de `verificacao_pendente` neste nó numa instrução só e devolve o nome do perfil
/// quando foi ESTA escrita que tirou (consulta).
///
/// Três escritas projetam o que o nó diz sobre o login: o evento `conta.estado`, o `turno.fim` e a
/// resposta do `perfil.conferir` (`/conferir`, `/verificacao-concluida`). O nó manda evento e
/// resposta por canais diferentes, sem ordem garantida entre eles: ler o estado antes e comparar
/// depois deixaria as duas avisarem o fim da verificação, ou nenhuma. Aqui a transição é do
/// próprio UPDATE (só uma escrita acha a linha em `verificacao_pendente`), e quem a fez avisa as
/// conversas com [`notificar_conta_estado_conversas`].
async fn sair_de_verificacao_pendente(
    pool: &SqlitePool,
    conta_id: &str,
    no_id: &str,
    estado: &str,
    motivo: &str,
    agora: i64,
) -> Option<String> {
    sqlx::query_scalar::<_, String>(
        "UPDATE agentes_contas_perfis \
            SET estado_local = ?1, motivo_local = ?2, conferido_em = ?3, atualizado_em = ?3 \
          WHERE conta_id = ?4 AND no_id = ?5 AND estado_local = 'verificacao_pendente' \
          RETURNING perfil_nome",
    )
    .bind(estado)
    .bind(motivo)
    .bind(agora)
    .bind(conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Emite o aviso efêmero `conta.estado` (sem `url_verificacao`, `TC10-24` / `EP12-04`) para a
/// sessão do evento e para as conversas abertas ligadas à conta neste nó.
///
/// Cada aviso leva `sessao` e `sessao_id` (a conversa), `conta_id`, `verificacao_pendente`,
/// `host_verificacao` (só o host, `null` quando não há pendência), `perfil` e `provedor`.
///
/// Não grava nada no retrato da sessão. A escrita que existia aqui (`ultimo_conta_estado`) era um
/// ler-mudar-gravar do retrato inteiro fora da transação da projeção: podia devolver um retrato
/// velho por cima do que a projeção acabara de gravar, não tinha leitor e percorria sem teto as
/// conversas da conta. O estado durável mora em `agentes_contas_perfis` / `agentes_contas`:
/// `GET /api/v1/sessoes/{sessao}/conta` devolve `conta.estado_no` (o perfil no nó da conversa, o
/// mesmo recorte deste aviso) e `conta.estado_conta` (a conta inteira, todos os nós somados).
#[allow(clippy::too_many_arguments)]
async fn notificar_conta_estado_conversas(
    srv: &Arc<Srv>,
    no_id: &str,
    perfil: &str,
    provedor: &str,
    conta_id: &str,
    verificacao_pendente: bool,
    host_verificacao: Option<&str>,
    sessao_ev: Option<&str>,
) {
    let pool = srv.banco.pool_nucleo();
    let sessoes = sessoes_para_conta_estado(pool, no_id, conta_id, sessao_ev).await;
    if sessoes.is_empty() {
        return;
    }
    let estado = montar_conta_estado_conversa(
        perfil,
        provedor,
        Some(conta_id),
        verificacao_pendente,
        host_verificacao,
    );
    let com_nucleo = srv.nucleo().is_some();
    for (sid, dono) in sessoes {
        let payload = json!({
            "perfil": estado.perfil,
            "provedor": estado.provedor,
            "verificacao_pendente": estado.verificacao_pendente,
            "conta_id": estado.conta_id,
            "host_verificacao": estado.host_verificacao,
            "sessao": sid,
            "sessao_id": sid,
        });
        let publico = if com_nucleo {
            Publico::Sessao {
                sessao: sid,
                pessoa: dono,
            }
        } else {
            Publico::Pessoa(dono)
        };
        srv.avisar("conta.estado", payload, publico);
    }
}

/// T3 da virada: grava o desfecho de um ping de conta (`perfil.conferir` com `ping: true`) pelo
/// mesmo caminho do `conta.estado` do nó: perfil, conta, avisos ao sino (1/24 h) e às conversas.
///
/// Só os campos de estado passam (`autenticado`, `falta_login`, `verificacao_pendente`,
/// `host_verificacao` saneado, `sem_licenca`): qualquer `url_verificacao` que viesse na resposta
/// fica de fora (`TC10-24`, `EP12-04`; o link mora só no cache volátil do nó).
pub async fn projetar_ping_conta(srv: &Arc<Srv>, no_id: &str, perfil: &str, res: &Value) {
    let mut dados = json!({ "perfil": perfil });
    for campo in [
        "autenticado",
        "falta_login",
        "verificacao_pendente",
        "sem_licenca",
    ] {
        if let Some(b) = res.get(campo).and_then(Value::as_bool) {
            dados[campo] = json!(b);
        }
    }
    if let Some(h) = res["host_verificacao"]
        .as_str()
        .and_then(sanitizar_host_verificacao)
    {
        dados["host_verificacao"] = json!(h);
    }
    let ev = json!({ "nome": "conta.estado", "dados": dados });
    processar_conta_estado(srv, no_id, &ev).await;
}

async fn processar_conta_estado(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let dados = &ev["dados"];
    let Some(perfil) = dados["perfil"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let pool = srv.banco.pool_nucleo();
    type ContaEstadoRow = (
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        i64,
        String,
        Option<String>,
    );
    let linha: Option<ContaEstadoRow> = sqlx::query_as(
        "SELECT f.conta_id, c.provedor, c.escopo_conta, c.dono_pessoa, f.estado_local, \
                f.motivo_local, f.suspeitas_renovacao, c.plano_rotulo, f.impressao_local \
           FROM agentes_contas_perfis f \
           JOIN agentes_contas c ON c.conta_id = f.conta_id \
          WHERE f.no_id = ?1 AND f.perfil_nome = ?2",
    )
    .bind(no_id)
    .bind(perfil)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some((
        conta_id,
        provedor,
        escopo,
        dono_opt,
        estado_local_atual,
        motivo_local_atual,
        suspeitas,
        plano_atual,
        impressao_local_atual,
    )) = linha
    else {
        // TC10-05 / TC10-11: perfil desconhecido nunca projeta e gera auditoria.
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "perfil_desconhecido",
            "",
            "",
            no_id,
            "",
            "negado",
            "perfil.nao_registrado",
            "evento conta.estado de perfil nao registrado",
        )
        .await;
        return;
    };

    if estado_local_atual == "removendo" {
        return;
    }

    // R6 (ALTO / C10-07.9): bloqueio crítico `erro (identidade_divergente | isolamento_reprovado)`
    // jamais sai via evento `conta.estado` (mesmo `autenticado: true` sem `impressao`) — só sai por
    // `reautenticar` com a identidade correta após religar o provedor, ou por remoção (`removendo`).
    if estado_local_atual == "erro"
        && matches!(
            motivo_local_atual.as_str(),
            "identidade_divergente" | "isolamento_reprovado"
        )
    {
        let cod = if motivo_local_atual == "identidade_divergente" {
            "conta.identidade_divergente"
        } else {
            "conta.isolamento_reprovado"
        };
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "conta_estado",
            &conta_id,
            &provedor,
            no_id,
            "",
            "negado",
            cod,
            "conta.estado ignorado: perfil sob bloqueio critico",
        )
        .await;
        return;
    }

    let agora = util::agora_unix();
    // A2 (revisão R1) / C10-07.9 / C10-27.4: compara `dados["impressao"]` contra `impressao_local`
    // ANTES de projetar qualquer mudança de estado.
    let imp_ev = dados["impressao"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    if let Some(ref imp) = imp_ev {
        if let Some(ref ant) = impressao_local_atual
            && ant != imp
        {
            marcar_identidade_divergente(
                srv,
                &conta_id,
                no_id,
                &provedor,
                &escopo,
                dono_opt.as_deref(),
                "conta.estado com impressao diferente da registrada",
            )
            .await;
            return;
        }
        if impressao_local_atual.is_none() {
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET impressao_local = ?1, atualizado_em = ?2 \
                  WHERE conta_id = ?3 AND no_id = ?4 AND impressao_local IS NULL",
            )
            .bind(imp)
            .bind(agora)
            .bind(&conta_id)
            .bind(no_id)
            .execute(pool)
            .await;
        }
    }
    let autenticado = dados["autenticado"].as_bool();
    let falta_login = dados["falta_login"].as_bool().unwrap_or(false);
    let verif_pendente = dados["verificacao_pendente"].as_bool().unwrap_or(false);
    let sem_licenca = dados["sem_licenca"].as_bool().unwrap_or(false);
    let sessao_ev = ev["sessao"].as_str();

    // Atualiza plano sanitizado; se plano mudar, expira restrições `credito_aparte` (EP12-05).
    if let Some(plano_novo) = dados["plano"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('@') && s.len() <= 60)
        && plano_novo != plano_atual
    {
        let _ = sqlx::query(
            "UPDATE agentes_contas SET plano_rotulo = ?1, atualizada_em = ?2 WHERE conta_id = ?3",
        )
        .bind(plano_novo)
        .bind(agora)
        .bind(&conta_id)
        .execute(pool)
        .await;
        let _ = sqlx::query(
            "DELETE FROM agentes_modelos_restricoes WHERE conta_id = ?1 AND motivo = 'credito_aparte'",
        )
        .bind(&conta_id)
        .execute(pool)
        .await;
    }

    if verif_pendente {
        let _ = sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'verificacao_pendente', motivo_local = 'verificacao_pendente', \
                    conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo' \
                AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
        )
        .bind(agora)
        .bind(&conta_id)
        .bind(no_id)
        .execute(pool)
        .await;
        let _ = recomputar_estado_conta(srv, &conta_id).await;
        let _ = sqlx::query(
            "UPDATE agentes_cotas_estado \
                SET verificacao_reteste_em = ?1, atualizado_em = ?2 \
              WHERE conta_id = ?3",
        )
        .bind(agora.saturating_add(crate::agentes_limites::TTL_CREDITO_APARTE_S))
        .bind(agora)
        .bind(&conta_id)
        .execute(pool)
        .await;
        let host_opt = dados["host_verificacao"]
            .as_str()
            .and_then(sanitizar_host_verificacao);
        let host_v = host_opt.as_deref().unwrap_or("");
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "conta_estado",
            &conta_id,
            &provedor,
            no_id,
            "",
            "ok",
            "",
            &format!("verificacao_pendente host={host_v}"),
        )
        .await;
        // Sinalização de `verificacao_pendente` na conversa (aviso SSE, sem `url_verificacao`).
        notificar_conta_estado_conversas(
            srv,
            no_id,
            perfil,
            &provedor,
            &conta_id,
            true,
            host_opt.as_deref(),
            sessao_ev,
        )
        .await;
        // Aviso 1/24h sem URL completa (TC10-24 / EP12-04).
        let detalhe_aviso = if host_v.is_empty() {
            format!("Provedor {provedor} pediu verificação. Abra Contas para conferir.")
        } else {
            format!("Provedor {provedor} pediu verificação ({host_v}). Abra Contas para conferir.")
        };
        let dests = destinatarios_aviso_conta(pool, &escopo, dono_opt.as_deref()).await;
        for d in dests {
            emitir_aviso_dedup(
                srv,
                &d,
                "sistema",
                &conta_id,
                &format!("verif:{conta_id}"),
                "atencao",
                "Conta aguardando verificação no fornecedor",
                &detalhe_aviso,
                "/config/agentes",
                JANELA_AVISO_DEDUP_S,
            )
            .await;
        }
        crate::agentes_limites::disparar_failover_conta_indisponivel(
            srv,
            no_id,
            &conta_id,
            sessao_ev,
            "verificacao_pendente",
        )
        .await;
        return;
    }

    // Orquestrador (13/12/2026): a conta respondeu sem licença do produto (Antigravity
    // , `SUBSCRIPTION_REQUIRED`). Não é login vencido nem cota: o perfil vai para
    // `erro`/`sem_licenca` e a conta fica indisponível até um turno ou uma conferência dar certo
    // (`autenticado: true` volta o perfil a `pronto`). A troca da conversa sai do `limite` que o
    // motor manda junto.
    if sem_licenca {
        let saiu_de_verificacao =
            sair_de_verificacao_pendente(pool, &conta_id, no_id, "erro", "sem_licenca", agora)
                .await;
        let _ = sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'erro', motivo_local = 'sem_licenca', \
                    conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo' \
                AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
        )
        .bind(agora)
        .bind(&conta_id)
        .bind(no_id)
        .execute(pool)
        .await;
        let _ = recomputar_estado_conta(srv, &conta_id).await;
        if saiu_de_verificacao.is_some() {
            notificar_conta_estado_conversas(
                srv, no_id, perfil, &provedor, &conta_id, false, None, sessao_ev,
            )
            .await;
        }
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "conta_estado",
            &conta_id,
            &provedor,
            no_id,
            "",
            "ok",
            "",
            "sem_licenca",
        )
        .await;
        let dests = destinatarios_aviso_conta(pool, &escopo, dono_opt.as_deref()).await;
        for d in dests {
            emitir_aviso_dedup(
                srv,
                &d,
                "sistema",
                &conta_id,
                &format!("sem_licenca:{conta_id}"),
                "atencao",
                "Conta de agente sem licença",
                &format!(
                    "O provedor {provedor} recusou a conta por falta de licença do produto. Renove a licença ou tire a conta em Contas; as conversas seguem em outra conta."
                ),
                "/config/agentes",
                JANELA_AVISO_DEDUP_S,
            )
            .await;
        }
        return;
    }

    if autenticado == Some(false) || falta_login {
        // TC10-11: com outra sessão saudável < 120s no mesmo perfil, primeira leitura só conta suspeita.
        if suspeitas == 0
            && srv
                .agentes
                .ha_outra_sessao_saudavel(no_id, perfil, sessao_ev)
        {
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET suspeitas_renovacao = suspeitas_renovacao + 1, atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3",
            )
            .bind(agora)
            .bind(&conta_id)
            .bind(no_id)
            .execute(pool)
            .await;
            auditar_agentes(
                srv,
                "sistema",
                "sistema",
                "conta_estado",
                &conta_id,
                &provedor,
                no_id,
                "",
                "ok",
                "",
                "suspeita_renovacao_concorrente=1",
            )
            .await;
            if let Some(sid) = sessao_ev.filter(|s| util::id_valido(s)) {
                crate::agentes_limites::disparar_failover_conta_indisponivel(
                    srv,
                    no_id,
                    &conta_id,
                    Some(sid),
                    "falta_login",
                )
                .await;
            }
            return;
        }

        // Consulta: login vencido em cima de uma verificação pendente também é o fim dela.
        let saiu_de_verificacao =
            sair_de_verificacao_pendente(pool, &conta_id, no_id, "sem_login", "sem_login", agora)
                .await;
        let _ = sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'sem_login', motivo_local = 'sem_login', \
                    conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo' \
                AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
        )
        .bind(agora)
        .bind(&conta_id)
        .bind(no_id)
        .execute(pool)
        .await;
        let _ = recomputar_estado_conta(srv, &conta_id).await;
        if saiu_de_verificacao.is_some() {
            notificar_conta_estado_conversas(
                srv, no_id, perfil, &provedor, &conta_id, false, None, sessao_ev,
            )
            .await;
        }
        auditar_agentes(
            srv,
            "sistema",
            "sistema",
            "conta_estado",
            &conta_id,
            &provedor,
            no_id,
            "",
            "ok",
            "",
            "sem_login",
        )
        .await;
        // Aviso 1/24h de login vencido (TC10-23).
        let dests = destinatarios_aviso_conta(pool, &escopo, dono_opt.as_deref()).await;
        for d in dests {
            emitir_aviso_dedup(
                srv,
                &d,
                "sistema",
                &conta_id,
                &format!("sem_login:{conta_id}"),
                "atencao",
                "Login de conta de agente vencido",
                &format!("A conta do provedor {provedor} precisa ser reautenticada."),
                "/config/agentes",
                JANELA_AVISO_DEDUP_S,
            )
            .await;
        }
        crate::agentes_limites::disparar_failover_conta_indisponivel(
            srv,
            no_id,
            &conta_id,
            sessao_ev,
            "falta_login",
        )
        .await;
        return;
    }

    if autenticado == Some(true) {
        // Consulta: a saída de `verificacao_pendente` se decide no UPDATE, não no estado
        // lido lá em cima: a resposta do `perfil.conferir` pode ter virado o perfil nesse meio
        // tempo (e avisado), e o fim da verificação sai uma vez só.
        let saiu_de_verificacao =
            sair_de_verificacao_pendente(pool, &conta_id, no_id, "pronto", "", agora).await;
        let upd_pronto = sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'pronto', motivo_local = '', conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo' \
                AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
        )
        .bind(agora)
        .bind(&conta_id)
        .bind(no_id)
        .execute(pool)
        .await;
        if saiu_de_verificacao.is_some() || matches!(upd_pronto, Ok(res) if res.rows_affected() > 0)
        {
            if let Some(sid) = sessao_ev {
                srv.agentes.registrar_sessao_saudavel(no_id, perfil, sid);
            }
            let _ = recomputar_estado_conta(srv, &conta_id).await;
            if estado_local_atual != "pronto" {
                srv.agentes.limpar_recuperacao_paradas();
                srv.agentes.acordar_esperas.notify_one();
            }
            if saiu_de_verificacao.is_some() {
                notificar_conta_estado_conversas(
                    srv, no_id, perfil, &provedor, &conta_id, false, None, sessao_ev,
                )
                .await;
            }
        }
    }
}

async fn destinatarios_aviso_conta(
    pool: &SqlitePool,
    escopo: &str,
    dono: Option<&str>,
) -> Vec<String> {
    if escopo == "pessoal" {
        return dono.map(|d| vec![d.to_owned()]).unwrap_or_default();
    }
    listar_admins_ativos(pool).await
}

/// Trunca `motivo_fim` ao limite de `64` caracteres de `agentes_contas_logins` (`CHECK 050:767`, `H9`).
fn truncar_motivo_fim(m: &str, padrao: &str) -> String {
    let limpo = m.trim();
    if limpo.is_empty() {
        return padrao.to_owned();
    }
    limpo.chars().take(64).collect()
}

/// H9: varredura de logins vencidos (`expira_em <= agora`) em estado não terminal.
/// Transiciona para `'expirado'` (`motivo_fim = 'prazo'`) com CAS e limpa conta/perfil associado,
/// evitando que 4 logins abandonados travem `login.teto_instalacao` ou `uq_ag_logins_no_ativo`.
pub async fn expirar_logins_vencidos(srv: &Arc<Srv>) -> usize {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    type LoginVencidoRow = (String, Option<String>, String, String, String, String);
    let vencidos: Vec<LoginVencidoRow> = sqlx::query_as(
        "SELECT login_id, conta_id, no_id, finalidade, estado, perfil_estado_antes \
           FROM agentes_contas_logins \
          WHERE estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo') \
            AND expira_em <= ?1 \
          ORDER BY expira_em ASC LIMIT 32",
    )
    .bind(agora)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let mut total = 0usize;
    for (login_id, conta_id, no_id, finalidade, estado_ant, perfil_antes) in vencidos {
        let upd = sqlx::query(
            "UPDATE agentes_contas_logins \
                SET estado = 'expirado', motivo_fim = 'prazo', \
                    concluido_em = ?1, atualizado_em = ?1 \
              WHERE login_id = ?2 AND estado = ?3",
        )
        .bind(agora)
        .bind(&login_id)
        .bind(&estado_ant)
        .execute(pool)
        .await;
        if !matches!(upd, Ok(res) if res.rows_affected() == 1) {
            continue;
        }
        total += 1;
        srv.agentes.limpar_codigo_login(&login_id);
        let enviar_cancelar = !matches!(estado_ant.as_str(), "criado" | "aguardando_administrador");
        crate::agentes_rotas::aplicar_limpeza_login_nao_concluido(
            srv,
            &login_id,
            conta_id.as_deref(),
            &no_id,
            &finalidade,
            &perfil_antes,
            enviar_cancelar,
        )
        .await;
    }
    total
}

/// Garante a sequência legal de transições de `trg_ag_logins_transicao` até `'concluido'` dentro
/// de uma transação `BEGIN IMMEDIATE` (`S5`, `H9`). Devolve `true` somente se esta chamada
/// concluiu o login; `false` se já estava terminal (ex.: cancelado concorrentemente).
async fn concluir_login_com_transicoes_legais(
    pool: &SqlitePool,
    login_id: &str,
    provedor: &str,
    forma_hint: &str,
    host_ev: &str,
    agora: i64,
) -> bool {
    let Ok(mut tx) = pool.begin_with("BEGIN IMMEDIATE").await else {
        return false;
    };
    let cur: Option<(String, String)> =
        sqlx::query_as("SELECT estado, forma FROM agentes_contas_logins WHERE login_id = ?1")
            .bind(login_id)
            .fetch_optional(&mut *tx)
            .await
            .ok()
            .flatten();
    let Some((mut estado_cur, forma_db)) = cur else {
        let _ = tx.rollback().await;
        return false;
    };
    if matches!(
        estado_cur.as_str(),
        "concluido" | "falhou" | "cancelado" | "expirado" | "aguardando_administrador"
    ) {
        let _ = tx.rollback().await;
        return false;
    }
    let forma_efetiva = if !forma_db.is_empty() {
        forma_db
    } else if !forma_hint.is_empty() {
        forma_hint.to_owned()
    } else {
        CatalogoAgentes::global()
            .entrada(provedor)
            .and_then(|e| e.forma_login())
            .unwrap_or("link_codigo_colado")
            .to_owned()
    };

    // Avança passo a passo conforme `trg_ag_logins_transicao` (`050:1589-1615`).
    let mut passos: Vec<&'static str> = Vec::new();
    match estado_cur.as_str() {
        "criado" => {
            passos.push("preparando");
            passos.push("aguardando_pessoa");
            if forma_efetiva == "link_codigo_colado" {
                passos.push("verificando");
            }
            passos.push("conferindo");
        }
        "preparando" => {
            passos.push("aguardando_pessoa");
            if forma_efetiva == "link_codigo_colado" {
                passos.push("verificando");
            }
            passos.push("conferindo");
        }
        "aguardando_pessoa" => {
            if forma_efetiva == "link_codigo_colado" {
                passos.push("verificando");
            }
            passos.push("conferindo");
        }
        "verificando" => {
            passos.push("conferindo");
        }
        "conferindo" => {}
        _ => {
            let _ = tx.rollback().await;
            return false;
        }
    }

    for prox in passos {
        let r = sqlx::query(
            "UPDATE agentes_contas_logins \
                SET estado = ?1, forma = CASE WHEN forma = '' THEN ?2 ELSE forma END, \
                    atualizado_em = ?3 \
              WHERE login_id = ?4 AND estado = ?5",
        )
        .bind(prox)
        .bind(&forma_efetiva)
        .bind(agora)
        .bind(login_id)
        .bind(&estado_cur)
        .execute(&mut *tx)
        .await;
        if !matches!(r, Ok(res) if res.rows_affected() == 1) {
            let _ = tx.rollback().await;
            return false;
        }
        estado_cur = prox.to_owned();
    }

    let fim = sqlx::query(
        "UPDATE agentes_contas_logins \
            SET estado = 'concluido', forma = CASE WHEN forma = '' THEN ?1 ELSE forma END, \
                host_endereco = CASE WHEN ?2 != '' THEN ?2 ELSE host_endereco END, \
                motivo_fim = '', concluido_em = ?3, atualizado_em = ?3 \
          WHERE login_id = ?4 AND estado = 'conferindo'",
    )
    .bind(&forma_efetiva)
    .bind(host_ev)
    .bind(agora)
    .bind(login_id)
    .execute(&mut *tx)
    .await;
    if !matches!(fim, Ok(res) if res.rows_affected() == 1) {
        let _ = tx.rollback().await;
        return false;
    }
    tx.commit().await.is_ok()
}

async fn processar_perfil_login(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let dados = &ev["dados"];
    let Some(login_id) = dados["login"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let Some(ev_estado) = dados["estado"].as_str() else {
        return;
    };

    let pool = srv.banco.pool_nucleo();
    let linha = sqlx::query(
        "SELECT l.conta_id, l.provedor, l.finalidade, l.forma, l.estado, l.iniciado_por, \
                l.conduzido_por, l.perfil_estado_antes, c.escopo_conta, c.dono_pessoa, c.ciclo \
           FROM agentes_contas_logins l \
           LEFT JOIN agentes_contas c ON c.conta_id = l.conta_id \
          WHERE l.login_id = ?1 AND l.no_id = ?2",
    )
    .bind(login_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let Some(r) = linha else {
        return;
    };
    let conta_id: Option<String> = r.try_get("conta_id").ok().flatten();
    let provedor: String = r.try_get("provedor").unwrap_or_default();
    let finalidade: String = r.try_get("finalidade").unwrap_or_default();
    let forma_atual: String = r.try_get("forma").unwrap_or_default();
    let estado_atual: String = r.try_get("estado").unwrap_or_default();
    let iniciado_por: String = r.try_get("iniciado_por").unwrap_or_default();
    let conduzido_por: Option<String> = r.try_get("conduzido_por").ok().flatten();
    let perfil_antes: String = r.try_get("perfil_estado_antes").unwrap_or_default();
    let escopo_conta: Option<String> = r.try_get("escopo_conta").ok().flatten();
    let dono_pessoa: Option<String> = r.try_get("dono_pessoa").ok().flatten();

    if matches!(
        estado_atual.as_str(),
        "concluido" | "falhou" | "cancelado" | "expirado"
    ) {
        return;
    }

    let agora = util::agora_unix();
    let forma_nova = if !forma_atual.is_empty() {
        forma_atual.clone()
    } else {
        dados["forma"]
            .as_str()
            .filter(|f| {
                matches!(
                    *f,
                    "link_codigo_colado" | "codigo_dispositivo" | "terminal_da_pessoa"
                )
            })
            .unwrap_or("")
            .to_owned()
    };
    let host_ev = dados["host"]
        .as_str()
        .and_then(extrair_host_seguro)
        .unwrap_or_default();
    let motivo_ev = dados["motivo"].as_str().unwrap_or("");

    let (novo_estado, motivo_fim, terminal) = match ev_estado {
        "preparando" => ("preparando", "", false),
        "aguardando_pessoa" => ("aguardando_pessoa", "", false),
        "verificando" => ("verificando", "", false),
        "conferindo" => ("conferindo", "", false),
        "terminou_ok" => ("concluido", "", true),
        "terminou_cancelado" => (
            "cancelado",
            if motivo_ev.is_empty() {
                "cancelado"
            } else {
                motivo_ev
            },
            true,
        ),
        "terminou_erro" => {
            if motivo_ev == "prazo" {
                ("expirado", "prazo", true)
            } else {
                (
                    "falhou",
                    if motivo_ev.is_empty() {
                        "falha_login"
                    } else {
                        motivo_ev
                    },
                    true,
                )
            }
        }
        _ => return,
    };

    // Transição intermediária criada -> preparando se vier evento direto em aguardando_pessoa.
    if estado_atual == "criado" && novo_estado == "aguardando_pessoa" {
        let _ = sqlx::query(
            "UPDATE agentes_contas_logins SET estado = 'preparando', forma = ?1, atualizado_em = ?2 WHERE login_id = ?3",
        )
        .bind(&forma_nova)
        .bind(agora)
        .bind(login_id)
        .execute(pool)
        .await;
    }

    // A1-R2 / R2-1: para `terminou_ok` com conta associada, obtém e valida identidade ANTES de
    // gravar qualquer estado terminal em `agentes_contas_logins` (evitando aborto silencioso de
    // `trg_ag_logins_transicao` ao tentar `concluido -> falhou`), mantendo separação estrita entre
    // HMAC do servidor (`agentes_contas.impressao_identidade`, derivado de `rotulo`) e HMAC local
    // do nó (`agentes_contas_perfis.impressao_local`, comparável apenas dentro do mesmo `no_id`).
    if novo_estado == "concluido"
        && let Some(ref cid) = conta_id
    {
        srv.agentes.limpar_codigo_login(login_id);
        let perfil_nome: String = sqlx::query_scalar(
            "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(cid)
        .bind(no_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .or_else(|| {
            dados["perfil"]
                .as_str()
                .filter(|s| util::id_valido(s))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| nome_perfil_para_conta(cid));

        let mut rotulo_opt: Option<String> = None;
        let mut imp_local_opt: Option<String> = None;
        let mut plano_opt: Option<String> = None;
        let mut iso_reprovado = false;
        let mut falha_id: Option<&'static str> = None;

        // S5 + S7: `terminou_ok` é fail-closed — exige nó conectado, `perfil.conferir` bem-sucedido
        // (serializado por `trava_perfil`), `autenticado == true`, isolamento não reprovado e
        // identidade coerente antes de promover conta/perfil.
        if !srv.conectado(no_id) {
            falha_id = Some("conferencia_indisponivel");
        } else {
            let trava_p = srv.agentes.trava_perfil(no_id, &perfil_nome);
            let _guarda_perfil = trava_p.lock().await;
            let _guarda_conf =
                GuardaConferenciaEmVoo::entrar(srv.agentes.clone(), no_id, &perfil_nome);
            let r_conf = encaminhar_no(
                srv,
                no_id,
                "perfil.conferir",
                json!({ "perfil": perfil_nome, "prova_isolamento": false }),
                Duration::from_secs(15),
            )
            .await;
            drop(_guarda_conf);
            drop(_guarda_perfil);
            match r_conf {
                Ok(crate::comandos::Resultado::Resposta(ref v)) if v["ok"] == true => {
                    let res = &v["resultado"];
                    if avaliar_isolamento_conferencia(res) == ResultadoIsolamento::Reprovado {
                        iso_reprovado = true;
                        falha_id = Some("isolamento_reprovado");
                    } else if res["autenticado"].as_bool() != Some(true) {
                        falha_id = Some("nao_autenticado");
                    } else {
                        if let Some(rot) = res["rotulo"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            rotulo_opt = Some(rot.to_owned());
                        }
                        if let Some(il) = res["impressao"]
                            .as_str()
                            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        {
                            imp_local_opt = Some(il.to_ascii_lowercase());
                        }
                        if let Some(pl) = res["plano"]
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty() && !s.contains('@') && s.len() <= 60)
                        {
                            plano_opt = Some(pl.to_owned());
                        }
                    }
                }
                _ => {
                    falha_id = Some("conferencia_falhou");
                }
            }
        }

        let imp_srv_opt: Option<String> = rotulo_opt
            .as_deref()
            .map(|rot| impressao_identidade(srv.agentes.chave_identidade(), &provedor, rot));
        let mascarada_nova = rotulo_opt
            .as_deref()
            .map(mascarar_identificacao)
            .unwrap_or_default();

        if iso_reprovado {
            marcar_provedor_desligado_no_no(srv, no_id, &provedor, "isolamento_reprovado", agora)
                .await;
            falha_id = Some("isolamento_reprovado");
        } else if falha_id.is_none()
            && matches!(finalidade.as_str(), "reautenticar" | "materializar")
        {
            let meta: Option<(Option<String>, Option<String>)> = sqlx::query_as(
                "SELECT c.impressao_identidade, f.impressao_local \
                   FROM agentes_contas c \
                   LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?2 \
                  WHERE c.conta_id = ?1",
            )
            .bind(cid)
            .bind(no_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            if let Some((imp_conta_ant, imp_local_ant)) = meta {
                // S5: se a conta/perfil já tem identidade registrada, omitir identidade na
                // reautenticação/materialização falha fechado (nunca ativa sem provar identidade).
                let omitiu_srv = imp_conta_ant.is_some() && imp_srv_opt.is_none();
                let omitiu_local = imp_local_ant.is_some() && imp_local_opt.is_none();
                let div_srv = imp_srv_opt
                    .as_ref()
                    .is_some_and(|n| imp_conta_ant.as_ref().is_some_and(|a| a != n));
                let div_local = imp_local_opt
                    .as_ref()
                    .is_some_and(|n| imp_local_ant.as_ref().is_some_and(|a| a != n));
                if div_srv || div_local {
                    falha_id = Some("identidade_divergente");
                } else if omitiu_srv || omitiu_local {
                    falha_id = Some("identidade_ausente");
                }
            }
        } else if falha_id.is_none() && finalidade == "conectar" {
            let ident_conhecida = CatalogoAgentes::global()
                .entrada(&provedor)
                .map(|e| e.capacidades.identidade_conhecida)
                .unwrap_or(true);
            if ident_conhecida && imp_srv_opt.is_none() && imp_local_opt.is_none() {
                falha_id = Some("identidade_ausente");
            }
            if falha_id.is_none()
                && let Some(ref imp_srv) = imp_srv_opt
            {
                let colisao: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT escopo_conta, dono_pessoa \
                       FROM agentes_contas \
                      WHERE provedor = ?1 AND conta_id != ?2 AND impressao_identidade = ?3 \
                      LIMIT 1",
                )
                .bind(&provedor)
                .bind(cid)
                .bind(imp_srv)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
                if let Some((esc_ex, dono_ex)) = colisao {
                    if escopo_conta.as_deref() == Some(esc_ex.as_str()) && dono_pessoa == dono_ex {
                        falha_id = Some("conta_ja_conectada");
                    } else {
                        falha_id = Some("identidade_em_outro_escopo");
                    }
                }
            }
            if falha_id.is_none()
                && let Some(ref imp_loc) = imp_local_opt
            {
                // Comparação de `impressao_local` restrita estritamente ao mesmo `no_id`.
                let colisao_local: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT c.escopo_conta, c.dono_pessoa \
                       FROM agentes_contas_perfis f \
                       JOIN agentes_contas c ON c.conta_id = f.conta_id \
                      WHERE c.provedor = ?1 AND c.conta_id != ?2 \
                        AND f.no_id = ?3 AND f.impressao_local = ?4 \
                      LIMIT 1",
                )
                .bind(&provedor)
                .bind(cid)
                .bind(no_id)
                .bind(imp_loc)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
                if let Some((esc_ex, dono_ex)) = colisao_local {
                    if escopo_conta.as_deref() == Some(esc_ex.as_str()) && dono_pessoa == dono_ex {
                        falha_id = Some("conta_ja_conectada");
                    } else {
                        falha_id = Some("identidade_em_outro_escopo");
                    }
                }
            }
        }

        if let Some(mot_id) = falha_id {
            // S5: só executa limpeza se esta transição venceu o CAS (não estava cancelado/terminal).
            let upd_falha = sqlx::query(
                "UPDATE agentes_contas_logins \
                    SET estado = 'falhou', forma = CASE WHEN forma = '' THEN ?1 ELSE forma END, \
                        host_endereco = CASE WHEN ?2 != '' THEN ?2 ELSE host_endereco END, \
                        motivo_fim = ?3, concluido_em = ?4, atualizado_em = ?4 \
                  WHERE login_id = ?5 \
                    AND estado IN ('criado', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')",
            )
            .bind(&forma_nova)
            .bind(&host_ev)
            .bind(mot_id)
            .bind(agora)
            .bind(login_id)
            .execute(pool)
            .await;
            if !matches!(upd_falha, Ok(res) if res.rows_affected() == 1) {
                return;
            }

            if finalidade == "materializar" {
                if srv.conectado(no_id) {
                    let _ = encaminhar_no(
                        srv,
                        no_id,
                        "perfil.remover",
                        json!({ "perfil": perfil_nome }),
                        Duration::from_secs(10),
                    )
                    .await;
                }
                let _ = sqlx::query(
                    "DELETE FROM agentes_contas_perfis \
                      WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'conectando'",
                )
                .bind(cid)
                .bind(no_id)
                .execute(pool)
                .await;
            } else if finalidade == "reautenticar" {
                if mot_id == "identidade_divergente" {
                    marcar_identidade_divergente(
                        srv,
                        cid,
                        no_id,
                        &provedor,
                        escopo_conta.as_deref().unwrap_or("pessoal"),
                        dono_pessoa.as_deref(),
                        "perfil.login terminou_ok com identidade divergente",
                    )
                    .await;
                } else {
                    let restaurar = if perfil_antes.is_empty() {
                        "sem_login"
                    } else {
                        perfil_antes.as_str()
                    };
                    let _ = sqlx::query(
                        "UPDATE agentes_contas_perfis \
                            SET estado_local = ?1, atualizado_em = ?2 \
                          WHERE conta_id = ?3 AND no_id = ?4 AND estado_local = 'em_manutencao'",
                    )
                    .bind(restaurar)
                    .bind(agora)
                    .bind(cid)
                    .bind(no_id)
                    .execute(pool)
                    .await;
                    let _ = recomputar_estado_conta(srv, cid).await;
                }
            } else if finalidade == "conectar" {
                let ciclo_c: Option<String> =
                    sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = ?1")
                        .bind(cid)
                        .fetch_optional(pool)
                        .await
                        .ok()
                        .flatten();
                if ciclo_c.as_deref() == Some("conectando") {
                    if srv.conectado(no_id) {
                        let _ = encaminhar_no(
                            srv,
                            no_id,
                            "perfil.remover",
                            json!({ "perfil": perfil_nome }),
                            Duration::from_secs(10),
                        )
                        .await;
                    }
                    let _ = sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1")
                        .bind(cid)
                        .execute(pool)
                        .await;
                    let _ = sqlx::query(
                        "UPDATE agentes_contas SET ciclo = 'removendo', pausada = 0, atualizada_em = ?1 \
                          WHERE conta_id = ?2 AND ciclo = 'conectando'",
                    )
                    .bind(agora)
                    .bind(cid)
                    .execute(pool)
                    .await;
                    let _ = sqlx::query(
                        "DELETE FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'removendo'",
                    )
                    .bind(cid)
                    .execute(pool)
                    .await;
                }
            }
            auditar_agentes(
                srv,
                conduzido_por.as_deref().unwrap_or(&iniciado_por),
                "pessoa",
                if matches!(
                    mot_id,
                    "identidade_divergente" | "conta_ja_conectada" | "identidade_em_outro_escopo"
                ) {
                    "identidade_divergente"
                } else {
                    "login_falhou"
                },
                cid,
                &provedor,
                no_id,
                login_id,
                "negado",
                mot_id,
                &format!("finalidade={finalidade}"),
            )
            .await;
            emitir_evento_login(
                srv,
                login_id,
                Some(cid.as_str()),
                &provedor,
                no_id,
                &finalidade,
                &forma_nova,
                "falhou",
                mot_id,
                &iniciado_por,
                conduzido_por.as_deref(),
                escopo_conta.as_deref() == Some("time"),
            )
            .await;
            return;
        }

        // S5 + H9: transiciona legalmente até `'concluido'` via CAS dentro de `BEGIN IMMEDIATE`.
        // Se o login foi cancelado ou expirou durante o `.await` de `perfil.conferir`, devolve
        // `false` e ABORTA sem promover `agentes_contas` nem `agentes_contas_perfis`!
        if !concluir_login_com_transicoes_legais(
            pool,
            login_id,
            &provedor,
            &forma_nova,
            &host_ev,
            agora,
        )
        .await
        {
            return;
        }

        let plano_novo = plano_opt.as_deref().unwrap_or("");
        let _ = sqlx::query(
            "UPDATE agentes_contas \
                SET ciclo = 'vigente', estado_tecnico = 'ativa', \
                    estado_conta = CASE WHEN pausada = 1 THEN 'pausada' ELSE 'ativa' END, \
                    motivo_estado = '', conectada_em = COALESCE(conectada_em, ?1), \
                    impressao_identidade = COALESCE(impressao_identidade, ?3), \
                    identificacao_mascarada = CASE WHEN identificacao_mascarada = '' AND ?4 != '' THEN ?4 ELSE identificacao_mascarada END, \
                    identificacao = COALESCE(NULLIF(?6, ''), identificacao), \
                    plano_rotulo = CASE WHEN ?5 != '' THEN ?5 ELSE plano_rotulo END, \
                    atualizada_em = ?1 \
              WHERE conta_id = ?2 AND ciclo != 'removendo'",
        )
        .bind(agora)
        .bind(cid)
        .bind(imp_srv_opt.as_deref())
        .bind(&mascarada_nova)
        .bind(plano_novo)
        .bind(rotulo_opt.as_deref().and_then(identificacao_guardavel))
        .execute(pool)
        .await;
        let _ = sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'pronto', motivo_local = '', \
                    impressao_local = COALESCE(impressao_local, ?4), \
                    conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
        )
        .bind(agora)
        .bind(cid)
        .bind(no_id)
        .bind(imp_local_opt.as_deref())
        .execute(pool)
        .await;
        let _ = garantir_linhas_cota_da_conta(pool, cid).await;
        let _ = recomputar_estado_conta(srv, cid).await;
        auditar_agentes(
            srv,
            conduzido_por.as_deref().unwrap_or(&iniciado_por),
            "pessoa",
            "login_concluido",
            cid,
            &provedor,
            no_id,
            login_id,
            "ok",
            "",
            &format!("finalidade={finalidade}"),
        )
        .await;
        emitir_evento_login(
            srv,
            login_id,
            Some(cid.as_str()),
            &provedor,
            no_id,
            &finalidade,
            &forma_nova,
            "concluido",
            "",
            &iniciado_por,
            conduzido_por.as_deref(),
            escopo_conta.as_deref() == Some("time"),
        )
        .await;
        return;
    }

    // H9: trunca `motivo_fim` a <= 64 chars (evita violação de `CHECK 050:767` travando `uq_ag_logins_no_ativo`)
    // e exige `rows_affected() == 1` antes de rodar limpeza/eventos.
    let motivo_fim_seguro = if terminal {
        truncar_motivo_fim(
            motivo_fim,
            match novo_estado {
                "expirado" => "prazo",
                "cancelado" => "cancelado",
                _ => "falha_login",
            },
        )
    } else {
        String::new()
    };
    let concluido_em = if terminal { Some(agora) } else { None };
    let upd_ev = sqlx::query(
        "UPDATE agentes_contas_logins \
            SET estado = ?1, forma = CASE WHEN forma = '' THEN ?2 ELSE forma END, \
                host_endereco = CASE WHEN ?3 != '' THEN ?3 ELSE host_endereco END, \
                motivo_fim = ?4, concluido_em = ?5, atualizado_em = ?6 \
          WHERE login_id = ?7 \
            AND estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')",
    )
    .bind(novo_estado)
    .bind(&forma_nova)
    .bind(&host_ev)
    .bind(&motivo_fim_seguro)
    .bind(concluido_em)
    .bind(agora)
    .bind(login_id)
    .execute(pool)
    .await;
    if !matches!(upd_ev, Ok(res) if res.rows_affected() == 1) {
        return;
    }

    if terminal {
        srv.agentes.limpar_codigo_login(login_id);
        if let Some(ref cid) = conta_id {
            let perfil_nome = nome_perfil_para_conta(cid);
            // Isolamento reprovado desliga o provedor no nó e notifica admins (`TC10-05`, `C10-07.8`).
            if motivo_fim == "isolamento_reprovado" {
                marcar_provedor_desligado_no_no(
                    srv,
                    no_id,
                    &provedor,
                    "isolamento_reprovado",
                    agora,
                )
                .await;
            }
            // Reautenticação que falha/expira/cancela devolve perfil ao estado anterior (`TC10-23`).
            if finalidade == "reautenticar" {
                let restaurar = if perfil_antes.is_empty() {
                    "sem_login"
                } else {
                    perfil_antes.as_str()
                };
                let _ = sqlx::query(
                    "UPDATE agentes_contas_perfis \
                        SET estado_local = ?1, atualizado_em = ?2 \
                      WHERE conta_id = ?3 AND no_id = ?4 AND estado_local = 'em_manutencao'",
                )
                .bind(restaurar)
                .bind(agora)
                .bind(cid)
                .bind(no_id)
                .execute(pool)
                .await;
                let _ = recomputar_estado_conta(srv, cid).await;
            } else if finalidade == "conectar" {
                let ciclo_c: Option<String> =
                    sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = ?1")
                        .bind(cid)
                        .fetch_optional(pool)
                        .await
                        .ok()
                        .flatten();
                if ciclo_c.as_deref() == Some("conectando") {
                    // Remove perfil no nó antes de limpar conta `conectando` para não deixar credencial órfã.
                    if srv.conectado(no_id) {
                        let _ = encaminhar_no(
                            srv,
                            no_id,
                            "perfil.remover",
                            json!({ "perfil": perfil_nome }),
                            Duration::from_secs(10),
                        )
                        .await;
                    }
                    let _ = sqlx::query(
                        "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                    )
                    .bind(cid)
                    .bind(no_id)
                    .execute(pool)
                    .await;
                    let _ = sqlx::query(
                        "UPDATE agentes_contas SET ciclo = 'removendo', pausada = 0, atualizada_em = ?1 WHERE conta_id = ?2 AND ciclo = 'conectando'",
                    )
                    .bind(agora)
                    .bind(cid)
                    .execute(pool)
                    .await;
                    let _ = sqlx::query(
                        "DELETE FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'removendo'",
                    )
                    .bind(cid)
                    .execute(pool)
                    .await;
                }
            } else if finalidade == "materializar" {
                if srv.conectado(no_id) {
                    let _ = encaminhar_no(
                        srv,
                        no_id,
                        "perfil.remover",
                        json!({ "perfil": perfil_nome }),
                        Duration::from_secs(10),
                    )
                    .await;
                }
                let _ = sqlx::query(
                    "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2 AND estado_local = 'conectando'",
                )
                .bind(cid)
                .bind(no_id)
                .execute(pool)
                .await;
            }
            let acao_aud = match novo_estado {
                "expirado" => "login_expirado",
                "cancelado" => "login_cancelado",
                _ => "login_falhou",
            };
            auditar_agentes(
                srv,
                conduzido_por.as_deref().unwrap_or(&iniciado_por),
                "pessoa",
                acao_aud,
                cid,
                &provedor,
                no_id,
                login_id,
                novo_estado,
                motivo_fim,
                &format!("finalidade={finalidade}"),
            )
            .await;
        }
    }

    let _ = dono_pessoa;
    emitir_evento_login(
        srv,
        login_id,
        conta_id.as_deref(),
        &provedor,
        no_id,
        &finalidade,
        &forma_nova,
        novo_estado,
        motivo_fim,
        &iniciado_por,
        conduzido_por.as_deref(),
        escopo_conta.as_deref() == Some("time"),
    )
    .await;
}

pub async fn marcar_provedor_desligado_no_no(
    srv: &Srv,
    no_id: &str,
    provedor: &str,
    motivo: &str,
    agora: i64,
) {
    let pool = srv.banco.pool_nucleo();
    let _ = sqlx::query(
        "INSERT INTO agentes_provedores_nos (no_id, provedor, estado, motivo, desligado_em, atualizado_em) \
         VALUES (?1, ?2, 'desligado', ?3, ?4, ?4) \
         ON CONFLICT(no_id, provedor) DO UPDATE SET \
             estado = 'desligado', \
             motivo = excluded.motivo, \
             desligado_em = MAX(COALESCE(agentes_provedores_nos.desligado_em, 0), COALESCE(agentes_provedores_nos.liberado_em, 0), COALESCE(agentes_provedores_nos.prova_ok_em, 0), excluded.desligado_em), \
             atualizado_em = excluded.atualizado_em",
    )
    .bind(no_id)
    .bind(provedor)
    .bind(motivo)
    .bind(agora)
    .execute(pool)
    .await;

    auditar_agentes(
        srv,
        "sistema",
        "sistema",
        "provedor_desligado",
        "",
        provedor,
        no_id,
        "",
        "ok",
        motivo,
        "provedor desligado no no",
    )
    .await;
    emitir_evento_provedor(srv, no_id, provedor, "desligado", motivo, None).await;

    for adm in listar_admins_ativos(pool).await {
        emitir_aviso_dedup(
            srv,
            &adm,
            "seguranca",
            no_id,
            &format!("prov_desl:{no_id}:{provedor}"),
            "critico",
            "Provedor desligado em nó por segurança",
            &format!("Provedor {provedor} desligado no nó {no_id} ({motivo})."),
            "/config/agentes",
            3600,
        )
        .await;
    }
}

async fn processar_turno_fim(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    let Some(sessao_id) = ev["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return;
    };
    let dados = &ev["dados"];
    let motivo = dados["motivo"].as_str().unwrap_or("");
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // Descobre conta e pessoa da conversa (ou projeção de sessão).
    let conv: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT pessoa, provedor, conta_id FROM agentes_contas_conversas WHERE sessao_id = ?1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let (pessoa, provedor, conta_id_opt) = match conv {
        Some(c) => c,
        None => {
            let Ok(Some(s)) = srv.banco.ler::<Value>(SESSOES, sessao_id) else {
                return;
            };
            let p = s["dono_sessao"].as_str().unwrap_or_default().to_owned();
            let ag = s["agente"].as_str().unwrap_or_default().to_owned();
            if p.is_empty() || !provedor_valido(&ag) {
                return;
            }
            (p, ag, None)
        }
    };

    // 1. Contabiliza consumo diário em `agentes_consumo_diario` + `agentes_consumo_sessoes` (`C10-23`, `TC10-29`).
    let dia = dia_utc_de_unix(agora);
    let uso = &dados["uso"];
    let tokens = dados
        .get("tokens")
        .and_then(crate::gasto::normalizar_tokens_turno)
        .or_else(|| {
            dados
                .get("uso")
                .and_then(crate::gasto::normalizar_tokens_turno)
        })
        .unwrap_or_default();
    let tok_in = i64::try_from(tokens.entrada).unwrap_or(i64::MAX);
    let tok_out = i64::try_from(tokens.saida).unwrap_or(i64::MAX);
    let tok_cl = i64::try_from(tokens.cache_lida).unwrap_or(i64::MAX);
    let tok_cg = i64::try_from(tokens.cache_gravada).unwrap_or(i64::MAX);

    let sess_val = srv.banco.ler::<Value>(SESSOES, sessao_id).ok().flatten();
    let turno_id_ev = dados["turno"]
        .as_str()
        .or_else(|| ev["turno"].as_str())
        .unwrap_or("")
        .trim();
    let turno_sess = sess_val
        .as_ref()
        .and_then(|s| s.get("gasto_estado"))
        .and_then(|g| g.get("turnos_recentes"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            if !turno_id_ev.is_empty() {
                arr.iter()
                    .rev()
                    .find(|t| t["turno"].as_str().unwrap_or("") == turno_id_ev)
            } else {
                arr.last()
            }
        });
    let custo_micros = uso["custo_usd"]
        .as_f64()
        .filter(|u| u.is_finite() && *u > 0.0)
        .map(|u| (u * 1_000_000.0).round() as i64)
        .or_else(|| {
            crate::gasto::ler_custo_usd_micros(&dados["custo"])
                .map(|m| m.min(i64::MAX as u64) as i64)
        })
        .or_else(|| {
            turno_sess
                .and_then(|t| t["custo_micros"].as_i64())
                .filter(|&c| c > 0)
        })
        .unwrap_or(0);
    let moeda = if custo_micros > 0 { "USD" } else { "" };
    let modelo = uso["modelo"]
        .as_str()
        .or_else(|| dados["modelo"].as_str())
        .or_else(|| turno_sess.and_then(|t| t["modelo"].as_str()))
        .or_else(|| {
            sess_val
                .as_ref()
                .and_then(|s| s.get("gasto_estado"))
                .and_then(|g| g.get("modelo_turno_atual"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            sess_val
                .as_ref()
                .and_then(|s| s.get("modelo").and_then(Value::as_str))
        })
        .unwrap_or("")
        .trim()
        .chars()
        .take(96)
        .collect::<String>();
    let conta_chave = conta_id_opt.as_deref().unwrap_or("");
    let funcionario = sess_val
        .as_ref()
        .and_then(|s| {
            s["delegacao"]["para"]
                .as_str()
                .or_else(|| s["delegacao"]["funcionario"].as_str())
                .or_else(|| s["funcionario"].as_str())
                .map(|x| x.trim().chars().take(64).collect::<String>())
        })
        .unwrap_or_default();
    let origem_consumo = classificar_origem_consumo(sess_val.as_ref(), dados);

    let pessoa_existe: Option<String> =
        sqlx::query_scalar("SELECT pessoa FROM auth_contas WHERE pessoa = ?1")
            .bind(&pessoa)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    if pessoa_existe.is_some() {
        let sessao_nova_hoje = sqlx::query(
            "INSERT INTO agentes_consumo_sessoes (dia, sessao_id, pessoa) VALUES (?1, ?2, ?3) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&dia)
        .bind(sessao_id)
        .bind(&pessoa)
        .execute(pool)
        .await
        .map(|r| if r.rows_affected() > 0 { 1i64 } else { 0i64 })
        .unwrap_or(0);

        let _ = sqlx::query(
            "INSERT INTO agentes_consumo_diario \
             (dia, pessoa, provedor, conta_id, modelo, funcionario, moeda, \
              turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
              tokens_cache_gravada, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?14, ?6, 1, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT(dia, pessoa, provedor, conta_id, modelo, funcionario, moeda) DO UPDATE SET \
                 turnos = agentes_consumo_diario.turnos + 1, \
                 sessoes = agentes_consumo_diario.sessoes + excluded.sessoes, \
                 tokens_entrada = agentes_consumo_diario.tokens_entrada + excluded.tokens_entrada, \
                 tokens_saida = agentes_consumo_diario.tokens_saida + excluded.tokens_saida, \
                 tokens_cache_lida = agentes_consumo_diario.tokens_cache_lida + excluded.tokens_cache_lida, \
                 tokens_cache_gravada = agentes_consumo_diario.tokens_cache_gravada + excluded.tokens_cache_gravada, \
                 custo_micros = agentes_consumo_diario.custo_micros + excluded.custo_micros, \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(&dia)
        .bind(&pessoa)
        .bind(&provedor)
        .bind(conta_chave)
        .bind(&modelo)
        .bind(moeda)
        .bind(sessao_nova_hoje)
        .bind(tok_in)
        .bind(tok_out)
        .bind(tok_cl)
        .bind(tok_cg)
        .bind(custo_micros)
        .bind(agora)
        .bind(&funcionario)
        .execute(pool)
        .await;

        // Fatia 2: contabiliza também por origem (`chat`, `rotina`, `script`, `subchat`).
        let _ = sqlx::query(
            "INSERT INTO agentes_consumo_origem_diario \
             (dia, pessoa, origem, provedor, modelo, \
              turnos, sessoes, tokens_entrada, tokens_saida, tokens_cache_lida, \
              tokens_cache_gravada, custo_micros, atualizado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT(dia, pessoa, origem, provedor, modelo) DO UPDATE SET \
                 turnos = agentes_consumo_origem_diario.turnos + 1, \
                 sessoes = agentes_consumo_origem_diario.sessoes + excluded.sessoes, \
                 tokens_entrada = agentes_consumo_origem_diario.tokens_entrada + excluded.tokens_entrada, \
                 tokens_saida = agentes_consumo_origem_diario.tokens_saida + excluded.tokens_saida, \
                 tokens_cache_lida = agentes_consumo_origem_diario.tokens_cache_lida + excluded.tokens_cache_lida, \
                 tokens_cache_gravada = agentes_consumo_origem_diario.tokens_cache_gravada + excluded.tokens_cache_gravada, \
                 custo_micros = agentes_consumo_origem_diario.custo_micros + excluded.custo_micros, \
                 atualizado_em = excluded.atualizado_em",
        )
        .bind(&dia)
        .bind(&pessoa)
        .bind(origem_consumo)
        .bind(&provedor)
        .bind(&modelo)
        .bind(sessao_nova_hoje)
        .bind(tok_in)
        .bind(tok_out)
        .bind(tok_cl)
        .bind(tok_cg)
        .bind(custo_micros)
        .bind(agora)
        .execute(pool)
        .await;

        srv.agentes.invalidar_cache_consumo();
    }

    // 2. Se `motivo == "fim"`, limpa `sem_login` (TC10-23), registra saúde e expira `credito_aparte` do modelo (EP12-05).
    // Follow-up (MÉDIO / C10-07.8 / C10-07.9): sessão de perfil sob bloqueio crítico ou de
    // provedor desligado neste nó não vale como prova de login nem de cota (com o isolamento ou a
    // identidade em dúvida, não se sabe qual credencial o turno usou): não marca saúde, não limpa
    // `sem_login` nem restrição de modelo, e agenda o dreno dos itens pendentes na fila do nó.
    let bloqueio_sess =
        verificar_sessao_bloqueada_por_conta(srv, sessao_id, no_id, Some(&provedor))
            .await
            .err();
    if motivo == "fim" {
        srv.agentes.limpar_tentadas_parada(sessao_id);
    }
    if let Some(ref cid) = conta_id_opt {
        if motivo == "fim" && bloqueio_sess.is_none() {
            let perfil_nome: Option<String> = sqlx::query_scalar::<_, String>(
                "SELECT perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
            )
            .bind(cid)
            .bind(no_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
            if let Some(ref pnome) = perfil_nome {
                srv.agentes
                    .registrar_sessao_saudavel(no_id, pnome, sessao_id);
            }

            // Revisão (#4): o motor grava o `turno.fim` ANTES do `conta.estado` de
            // desbloqueio, no mesmo lote. É este UPDATE que tira o perfil de
            // `verificacao_pendente`; quando o `conta.estado` chega, o perfil já está `pronto` e
            // a conversa nunca saberia que a verificação acabou. A transição se detecta aqui, pelo
            // próprio UPDATE (uma instrução, sem ler antes), e a conversa é avisada na hora.
            let saiu_de_verificacao = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET estado_local = 'pronto', motivo_local = '', conferido_em = ?1, atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3 AND estado_local = 'verificacao_pendente'",
            )
            .bind(agora)
            .bind(cid)
            .bind(no_id)
            .execute(pool)
            .await
            .map(|r| r.rows_affected() > 0)
            .unwrap_or(false);
            let saiu_de_sem_login = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET estado_local = 'pronto', motivo_local = '', conferido_em = ?1, atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3 AND estado_local = 'sem_login'",
            )
            .bind(agora)
            .bind(cid)
            .bind(no_id)
            .execute(pool)
            .await
            .map(|r| r.rows_affected() > 0)
            .unwrap_or(false);
            if saiu_de_verificacao || saiu_de_sem_login {
                let _ = recomputar_estado_conta(srv, cid).await;
            }
            if saiu_de_verificacao && let Some(ref pnome) = perfil_nome {
                notificar_conta_estado_conversas(
                    srv,
                    no_id,
                    pnome,
                    &provedor,
                    cid,
                    false,
                    None,
                    Some(sessao_id),
                )
                .await;
            }

            if !modelo.is_empty() {
                let _ = sqlx::query(
                    "DELETE FROM agentes_modelos_restricoes \
                      WHERE conta_id = ?1 AND modelo = ?2",
                )
                .bind(cid)
                .bind(&modelo)
                .execute(pool)
                .await;
            }
        }

        // 3. Fase 2 de remoção (`TC10-22`): se a conta está em `removendo`, tenta concluir remoção dos perfis.
        let ciclo_opt: Option<String> =
            sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = ?1")
                .bind(cid)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten();
        if ciclo_opt.as_deref() == Some("removendo") {
            let srv_rm = srv.clone();
            let cid_rm = cid.clone();
            tokio::spawn(async move {
                let _ = tentar_concluir_remocao_conta(&srv_rm, &cid_rm, "sistema").await;
            });
        }
    }
    if let Some(bloq) = bloqueio_sess {
        agendar_dreno_fila_sessao(srv, no_id, sessao_id, conta_chave, &provedor, &bloq.codigo);
    }
}

async fn processar_no_estado(srv: &Arc<Srv>, no_id: &str, ev: &Value) {
    // Fatia 3: grava telemetria (CPU, RAM, disco, rede) do sinal de vida de 30 s.
    crate::nos_metricas::registrar_de_no_estado(srv, no_id, &ev["dados"]).await;
    // Onboarding automático: liga áreas padrão quando um nó novo anuncia `politica.pastas_permitidas`.
    crate::distribuicao_rotas::vincular_areas_padrao_do_no(srv, no_id, &ev["dados"]).await;
    let Some(perfis_arr) = ev["dados"]["perfis"].as_array() else {
        return;
    };
    let presentes: HashSet<&str> = perfis_arr
        .iter()
        .filter_map(|p| p["perfil"].as_str().or_else(|| p["nome"].as_str()))
        .collect();
    let pool = srv.banco.pool_nucleo();
    let registrados: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT conta_id, perfil_nome, estado_local FROM agentes_contas_perfis WHERE no_id = ?1",
    )
    .bind(no_id)
    .fetch_all(pool)
    .await
    .unwrap_or_default();

    let agora = util::agora_unix();
    let mut tocadas: HashSet<String> = HashSet::new();
    let mut removidos_ciclo: HashSet<String> = HashSet::new();
    for (cid, pnome, est) in registrados {
        if est == "removendo" {
            if !presentes.contains(pnome.as_str()) {
                let _ = sqlx::query(
                    "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                )
                .bind(&cid)
                .bind(no_id)
                .execute(pool)
                .await;
                tocadas.insert(cid.clone());
                removidos_ciclo.insert(cid);
            }
        } else if !presentes.contains(pnome.as_str()) && est == "pronto" {
            let _ = sqlx::query(
                "UPDATE agentes_contas_perfis \
                    SET estado_local = 'ausente', motivo_local = 'ausente_no_no', atualizado_em = ?1 \
                  WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
            )
            .bind(agora)
            .bind(&cid)
            .bind(no_id)
            .execute(pool)
            .await;
            tocadas.insert(cid);
        }
    }
    for cid in tocadas {
        let _ = recomputar_estado_conta(srv, &cid).await;
    }
    // B1 (revisão R1): quando o último perfil de uma conta em `ciclo = 'removendo'` some do
    // `no.estado`, dispara `tentar_concluir_remocao_conta` em task separada para finalizar o ciclo.
    for cid in removidos_ciclo {
        let srv_c = srv.clone();
        tokio::spawn(async move {
            let _ = tentar_concluir_remocao_conta(&srv_c, &cid, "sistema").await;
        });
    }
}

/// Conta sessões com turno ativo vinculadas a `conta_id` (em `servico_sessoes`).
pub async fn contar_turnos_ativos_da_conta(srv: &Srv, conta_id: &str) -> Result<usize, ErroApi> {
    let sessoes_ids: Vec<String> =
        sqlx::query_scalar("SELECT sessao_id FROM agentes_contas_conversas WHERE conta_id = ?1")
            .bind(conta_id)
            .fetch_all(srv.banco.pool_nucleo())
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut ativos = 0usize;
    for sid in sessoes_ids {
        if let Ok(Some(s)) = srv.banco.ler::<Value>(SESSOES, &sid)
            && matches!(
                s["estado"].as_str(),
                Some("rodando" | "esperando_permissao")
            )
        {
            ativos += 1;
        }
    }
    Ok(ativos)
}

/// Fase 2 da remoção de conta (`C10-19`, `TC10-22`): tenta apagar cada perfil no nó via `perfil.remover`,
/// e quando 0 perfis e 0 logins ativos restam, apaga a linha em `agentes_contas` (que aciona
/// `trg_ag_contas_limpa_cotas` e `ON DELETE CASCADE` em `agentes_modelos_restricoes`).
pub async fn tentar_concluir_remocao_conta(
    srv: &Arc<Srv>,
    conta_id: &str,
    por: &str,
) -> Result<(String, String), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    type ContaRemocaoRow = (String, String, Option<String>, String, Option<String>);
    let conta_opt: Option<ContaRemocaoRow> = sqlx::query_as(
        "SELECT provedor, escopo_conta, dono_pessoa, tipo, chave_cofre_id \
           FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'removendo'",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((provedor, escopo, dono_opt, tipo, chave_cofre_id)) = conta_opt else {
        return Ok(("removida".to_owned(), "nao_feita".to_owned()));
    };

    let turnos = contar_turnos_ativos_da_conta(srv, conta_id).await?;
    if turnos > 0 {
        return Ok(("aguardando_turnos".to_owned(), "pendente".to_owned()));
    }

    // Cancela qualquer login vivo da conta antes de apagar (`C10-12.5`: motivo_fim fechado `'conta_removida'`).
    let agora = util::agora_unix();
    let _ = sqlx::query(
        "UPDATE agentes_contas_logins \
            SET estado = 'cancelado', motivo_fim = 'conta_removida', \
                concluido_em = ?1, atualizado_em = ?1 \
          WHERE conta_id = ?2 \
            AND estado IN ('criado', 'aguardando_administrador', 'preparando', 'aguardando_pessoa', 'verificando', 'conferindo')",
    )
    .bind(agora)
    .bind(conta_id)
    .execute(pool)
    .await;

    let perfis: Vec<(String, String)> =
        sqlx::query_as("SELECT no_id, perfil_nome FROM agentes_contas_perfis WHERE conta_id = ?1")
            .bind(conta_id)
            .fetch_all(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let mut revogacao = "nao_feita".to_owned();
    let mut todos_removidos = true;

    for (nid, pnome) in perfis {
        if srv.conectado(&nid) {
            let cmd = encaminhar_no(
                srv,
                &nid,
                "perfil.remover",
                json!({ "perfil": pnome }),
                Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
            )
            .await;
            match cmd {
                Ok(crate::comandos::Resultado::Resposta(v)) if v["ok"] == true => {
                    if let Some(rev) = v["resultado"]["revogacao_no_fornecedor"].as_str()
                        && rev == "feita"
                    {
                        revogacao = "feita".to_owned();
                    }
                    let _ = sqlx::query(
                        "DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
                    )
                    .bind(conta_id)
                    .bind(&nid)
                    .execute(pool)
                    .await;
                    auditar_agentes(
                        srv,
                        por,
                        if por == "sistema" {
                            "sistema"
                        } else {
                            "pessoa"
                        },
                        "perfil_removido",
                        conta_id,
                        &provedor,
                        &nid,
                        "",
                        "ok",
                        "",
                        &format!("revogacao={revogacao}"),
                    )
                    .await;
                }
                _ => {
                    todos_removidos = false;
                    revogacao = "pendente".to_owned();
                }
            }
        } else {
            todos_removidos = false;
            revogacao = "pendente".to_owned();
        }
    }

    if !todos_removidos {
        return Ok(("removendo_perfis".to_owned(), revogacao));
    }

    // Cancela esperas de limite ativas ligadas a esta conta.
    let _ = sqlx::query(
        "UPDATE agenda_esperas_limite \
            SET estado = 'cancelada_manual', cancelado_em = ?1, atualizado_em = ?1 \
          WHERE conta_id = ?2 AND estado IN ('aguardando', 'retomando')",
    )
    .bind(agora)
    .bind(conta_id)
    .execute(pool)
    .await;

    sqlx::query("DELETE FROM agentes_contas WHERE conta_id = ?1")
        .bind(conta_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;

    // Se era chave_api, remove também a chave do cofre (ON DELETE RESTRICT liberado após apagar a conta).
    if let Some(kid) = chave_cofre_id {
        let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
            .bind(&kid)
            .execute(pool)
            .await;
    }

    auditar_agentes(
        srv,
        por,
        if por == "sistema" {
            "sistema"
        } else {
            "pessoa"
        },
        "conta_removida",
        conta_id,
        &provedor,
        "",
        "",
        "ok",
        "",
        &format!("escopo={escopo} tipo={tipo} revogacao={revogacao}"),
    )
    .await;

    // C10-19.3 / TC10-22: conta do time removida sem revogação no fornecedor avisa administradores.
    if escopo == "time" && tipo == "login_assinatura" && revogacao != "feita" {
        for adm in listar_admins_ativos(pool).await {
            emitir_aviso_dedup(
                srv,
                &adm,
                "seguranca",
                conta_id,
                &format!("revog_pendente:{conta_id}"),
                "atencao",
                "Conta do time removida sem logout no fornecedor",
                &format!("Encerre as sessões ativas da conta {provedor} diretamente no painel do fornecedor."),
                "/config/agentes",
                3600,
            )
            .await;
        }
    }

    emitir_evento_conta_alterada(
        srv,
        conta_id,
        &provedor,
        &escopo,
        dono_opt.as_deref(),
        "indisponivel",
        "",
        "removendo",
        "removida",
    )
    .await;

    Ok(("removida".to_owned(), revogacao))
}

/// Valida e transforma URL de verificação vinda do nó (`EP12-04`, `C10-14`, `TC12-03`).
/// Nunca grava a URL em banco, log ou auditoria; em caso de reprovação audita apenas o host.
pub async fn validar_url_verificacao_servidor(
    srv: &Srv,
    pessoa: &str,
    conta_id: &str,
    provedor: &str,
    no_id: &str,
    url_crua: &str,
) -> Result<(String, UrlVolatil), ErroApi> {
    let (doms, rets) = CatalogoAgentes::global().dominios_login(provedor);
    match validar_url_login(url_crua, doms, rets) {
        Ok(val) => Ok((val.host, val.url)),
        Err(err) => {
            let host_diag = err.host.unwrap_or_default();
            let det_aud = match err.host_retorno.as_deref() {
                Some(hr) => format!("host={host_diag} host_retorno={hr}"),
                None => format!("host={host_diag}"),
            };
            auditar_agentes(
                srv,
                pessoa,
                "pessoa",
                "login_endereco_recusado",
                conta_id,
                provedor,
                no_id,
                "",
                "negado",
                err.motivo,
                &det_aud,
            )
            .await;
            let mut det_err = json!({ "motivo": err.motivo, "host": host_diag });
            if let Some(hr) = err.host_retorno {
                det_err["host_retorno"] = json!(hr);
            }
            Err(erro_com_detalhes(
                422,
                "login.endereco_fora_da_lista",
                "O endereço de verificação devolvido pelo nó foi recusado pela lista de domínios permitidos.",
                false,
                det_err,
            ))
        }
    }
}

/// Converte timestamp Unix em data UTC `AAAA-MM-DD`.
pub fn dia_utc_de_unix(unix: i64) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp(unix)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day()
    )
}

/// R6 (ALTO + BAIXO / C10-07.9) + Follow-up (BAIXO 2): resultado tipado de
/// `aplicar_resultado_conferencia_no_banco`, distinguindo nova detecção de perfil já bloqueado
/// anteriormente para evitar mensagens enganosas após religar o provedor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultadoConferenciaBanco {
    Ok,
    IsolamentoReprovado,
    IsolamentoReprovadoJaBloqueado,
    IdentidadeDivergente,
    IdentidadeDivergenteJaBloqueada,
}

/// R6 (ALTO / C10-07.9): recusa novo turno (`sessao.enviar`) em conversa cujo perfil de agente
/// esteja bloqueado em `erro (identidade_divergente | isolamento_reprovado)` ou cujo provedor
/// esteja `desligado` naquele nó (`409`).
pub async fn verificar_sessao_bloqueada_por_conta(
    srv: &Srv,
    sessao_id: &str,
    no_id: &str,
    agente_sess: Option<&str>,
) -> Result<(), ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let vinc: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT provedor, conta_id FROM agentes_contas_conversas WHERE sessao_id = ?1",
    )
    .bind(sessao_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let provedor_alvo = if let Some((prov, conta_opt)) = vinc {
        if let Some(cid) = conta_opt.as_deref().filter(|s| !s.is_empty()) {
            let perf_st: Option<(String, String)> = sqlx::query_as(
                "SELECT estado_local, motivo_local FROM agentes_contas_perfis \
                  WHERE conta_id = ?1 AND no_id = ?2",
            )
            .bind(cid)
            .bind(no_id)
            .fetch_optional(pool)
            .await
            .map_err(|e| ErroApi::interno(&e.to_string()))?;
            if let Some((est, mot)) = perf_st
                && est == "erro"
                && matches!(
                    mot.as_str(),
                    "identidade_divergente" | "isolamento_reprovado"
                )
            {
                let (cod, msg) = if mot == "identidade_divergente" {
                    (
                        "conta.identidade_divergente",
                        "Sessão bloqueada: o perfil desta conta acusou identidade divergente e precisa ser reautenticado após religar o provedor.",
                    )
                } else {
                    (
                        "conta.isolamento_reprovado",
                        "Sessão bloqueada: o perfil desta conta acusou isolamento reprovado neste nó.",
                    )
                };
                return Err(ErroApi::novo(409, cod, msg, false));
            }
        }
        Some(prov)
    } else {
        agente_sess.map(str::to_owned)
    };

    if let Some(prov) = provedor_alvo {
        let est_prov: Option<(String, String)> = sqlx::query_as(
            "SELECT estado, motivo FROM agentes_provedores_nos WHERE no_id = ?1 AND provedor = ?2",
        )
        .bind(no_id)
        .bind(&prov)
        .fetch_optional(pool)
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
        if let Some((est, mot)) = est_prov
            && est == "desligado"
        {
            // Follow-up (BAIXO 1 / C10-07.8): alinha o código 409 ao de abertura de conversa.
            return Err(erro_com_detalhes(
                409,
                "provedor.desligado_no_no",
                "Sessão bloqueada: o provedor está desligado neste nó.",
                false,
                json!({ "motivo": mot }),
            ));
        }
    }

    Ok(())
}

/// Prazo do servidor para esperar `perfil.conferir` no nó (alinhado a `prazo_abrir_s`,
/// pois a conferência sobe o agente ACP e executa `initialize` + `session/new`, como
/// `sessao.abrir`). Em produção (`prazo_abrir_s = 60`) dá 60 s; nos testes (`prazo_abrir_s = 30`)
/// dá 30 s.
pub fn prazo_conferencia_no(srv: &Srv) -> Duration {
    Duration::from_secs(
        srv.cfg
            .prazo_abrir_s
            .max(srv.cfg.prazo_comando_s)
            .clamp(5, 60),
    )
}

/// `prazo_s` enviado no comando `perfil.conferir` ao nó: fica 5 s abaixo do prazo de espera
/// do servidor para o motor encerrar e responder com `motivo` estruturado antes do timeout do canal.
pub fn prazo_conferencia_no_comando_s(srv: &Srv) -> u64 {
    prazo_conferencia_no(srv)
        .as_secs()
        .saturating_sub(5)
        .clamp(1, 55)
}

/// Valida e persiste metadados de identidade (`identificacao`, `identificacao_mascarada`,
/// `impressao_identidade` e `impressao_local`) vindos de `perfil.conferir` (`EP10-18` / `#104672`),
/// aplicando as travas fail-closed de bloqueio crítico e divergência (`A2`/`R6`/`C10-07.9`).
pub async fn aplicar_identidade_conferencia(
    srv: &Arc<Srv>,
    conta_id: &str,
    no_id: &str,
    provedor: &str,
    res: &Value,
) -> Result<ResultadoConferenciaBanco, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    let rotulo_opt = res["rotulo"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let imp_local_opt = res["impressao"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);

    // A2 (revisão R1) + R6 (ALTO / C10-07.9 / TC10-35): verifica primeiro se o perfil já está sob
    // bloqueio crítico (`erro` por `identidade_divergente` ou `isolamento_reprovado`) — jamais
    // libera via `perfil.conferir`, só via `reautenticar` após religar o provedor ou remoção.
    type MetaIdentRow = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let meta_ident: Option<MetaIdentRow> = sqlx::query_as(
        "SELECT c.escopo_conta, c.dono_pessoa, c.impressao_identidade, f.impressao_local, \
                f.estado_local, f.motivo_local \
           FROM agentes_contas c \
           LEFT JOIN agentes_contas_perfis f ON f.conta_id = c.conta_id AND f.no_id = ?2 \
          WHERE c.conta_id = ?1",
    )
    .bind(conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let imp_srv_opt =
        rotulo_opt.map(|rot| impressao_identidade(srv.agentes.chave_identidade(), provedor, rot));
    if let Some((
        ref escopo,
        ref dono_opt,
        ref imp_conta_ant,
        ref imp_local_ant,
        ref est_local_ant,
        ref mot_local_ant,
    )) = meta_ident
    {
        if est_local_ant.as_deref() == Some("erro") {
            if mot_local_ant.as_deref() == Some("isolamento_reprovado") {
                return Ok(ResultadoConferenciaBanco::IsolamentoReprovadoJaBloqueado);
            }
            if mot_local_ant.as_deref() == Some("identidade_divergente") {
                return Ok(ResultadoConferenciaBanco::IdentidadeDivergenteJaBloqueada);
            }
        }
        let divergiu_conta = imp_srv_opt
            .as_ref()
            .is_some_and(|nova| imp_conta_ant.as_ref().is_some_and(|ant| ant != nova));
        let divergiu_local = imp_local_opt
            .as_ref()
            .is_some_and(|nova| imp_local_ant.as_ref().is_some_and(|ant| ant != nova));
        if divergiu_conta || divergiu_local {
            marcar_identidade_divergente(
                srv,
                conta_id,
                no_id,
                provedor,
                escopo,
                dono_opt.as_deref(),
                "perfil.conferir retornou identidade diferente da registrada",
            )
            .await;
            return Ok(ResultadoConferenciaBanco::IdentidadeDivergente);
        }
    }

    if let (Some(rot), Some(imp)) = (rotulo_opt, &imp_srv_opt) {
        let masc = mascarar_identificacao(rot);
        sqlx::query(
            "UPDATE agentes_contas \
                SET identificacao_mascarada = CASE WHEN identificacao_mascarada = '' THEN ?1 ELSE identificacao_mascarada END, \
                    impressao_identidade = COALESCE(impressao_identidade, ?2), \
                    identificacao = COALESCE(NULLIF(?5, ''), identificacao), \
                    atualizada_em = ?3 \
              WHERE conta_id = ?4",
        )
        .bind(&masc)
        .bind(imp)
        .bind(agora)
        .bind(conta_id)
        .bind(identificacao_guardavel(rot))
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    if let Some(ref imp_local) = imp_local_opt {
        sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET impressao_local = COALESCE(impressao_local, ?1), atualizado_em = ?2 \
              WHERE conta_id = ?3 AND no_id = ?4 AND impressao_local IS NULL \
                AND estado_local != 'removendo'",
        )
        .bind(imp_local)
        .bind(agora)
        .bind(conta_id)
        .bind(no_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    Ok(ResultadoConferenciaBanco::Ok)
}

/// Atualiza metadados de identidade mascarada, impressão e plano obtidos de `perfil.conferir` (`EP10-18`).
pub async fn aplicar_resultado_conferencia_no_banco(
    srv: &Arc<Srv>,
    conta_id: &str,
    no_id: &str,
    provedor: &str,
    res: &Value,
) -> Result<ResultadoConferenciaBanco, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // C2 (revisão R1) + H4 + Follow-up: se a conferência acusar isolamento `"reprovado"`,
    // desliga o provedor no nó, marca o perfil como `'erro'` (`isolamento_reprovado`), recomputa
    // a conta, drena filas pendentes no nó e INTERROMPE imediatamente — jamais grava `'pronto'`.
    if avaliar_isolamento_conferencia(res) == ResultadoIsolamento::Reprovado {
        marcar_provedor_desligado_no_no(srv, no_id, provedor, "isolamento_reprovado", agora).await;
        // Consulta: o bloqueio também encerra a verificação pendente para as conversas.
        let saiu_de_verificacao = sair_de_verificacao_pendente(
            pool,
            conta_id,
            no_id,
            "erro",
            "isolamento_reprovado",
            agora,
        )
        .await;
        let _ = sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = 'erro', motivo_local = 'isolamento_reprovado', \
                    conferido_em = ?1, atualizado_em = ?1 \
              WHERE conta_id = ?2 AND no_id = ?3 AND estado_local != 'removendo'",
        )
        .bind(agora)
        .bind(conta_id)
        .bind(no_id)
        .execute(pool)
        .await;
        let _ = recomputar_estado_conta(srv, conta_id).await;
        if let Some(ref perfil) = saiu_de_verificacao {
            notificar_conta_estado_conversas(
                srv, no_id, perfil, provedor, conta_id, false, None, None,
            )
            .await;
        }
        agendar_dreno_filas_perfil_bloqueado(
            srv,
            no_id,
            conta_id,
            provedor,
            "isolamento_reprovado",
        );
        return Ok(ResultadoConferenciaBanco::IsolamentoReprovado);
    }

    let res_ident = aplicar_identidade_conferencia(srv, conta_id, no_id, provedor, res).await?;
    if res_ident != ResultadoConferenciaBanco::Ok {
        return Ok(res_ident);
    }

    let plano_opt = res["plano"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('@') && s.len() <= 60);
    let imp_local_opt = res["impressao"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);

    // DeepSeek 1214 #17: o plano anterior não pode virar "" por erro de leitura (o DELETE das
    // restrições `credito_aparte` rodaria sem troca de plano), e plano e restrições mudam juntos
    // numa transação: falha no meio não deixa o plano novo com a restrição do antigo.
    if let Some(plano) = plano_opt {
        let plano_ant: String =
            sqlx::query_scalar("SELECT plano_rotulo FROM agentes_contas WHERE conta_id = ?1")
                .bind(conta_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| traduzir_erro_sql(&e))?
                .unwrap_or_default();
        if plano != plano_ant {
            let mut tx = pool.begin().await.map_err(|e| traduzir_erro_sql(&e))?;
            sqlx::query(
                "UPDATE agentes_contas SET plano_rotulo = ?1, atualizada_em = ?2 WHERE conta_id = ?3",
            )
            .bind(plano)
            .bind(agora)
            .bind(conta_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
            sqlx::query(
                "DELETE FROM agentes_modelos_restricoes WHERE conta_id = ?1 AND motivo = 'credito_aparte'",
            )
            .bind(conta_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| traduzir_erro_sql(&e))?;
            tx.commit().await.map_err(|e| traduzir_erro_sql(&e))?;
        }
    }

    let opcoes_str = res
        .get("opcoes")
        .filter(|v| v.is_object())
        .map(|v| v.to_string())
        .filter(|s| s.len() <= 65_536);
    let versao_cli = res["versao_agente"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(64)
        .collect::<String>();

    let verif_pend = res["verificacao_pendente"].as_bool().unwrap_or(false);
    let auth = res["autenticado"].as_bool();
    let novo_est_local = if verif_pend {
        Some(("verificacao_pendente", "verificacao_pendente"))
    } else if auth == Some(true) {
        Some(("pronto", ""))
    } else if auth == Some(false) {
        Some(("sem_login", "sem_login"))
    } else {
        None
    };

    // Consulta: `/conferir` e `/verificacao-concluida` gravam por aqui. Se esta resposta
    // tira o perfil de `verificacao_pendente`, as conversas abertas da conta têm que saber: o
    // `conta.estado` do nó que vem junto pode ser projetado depois e achar o perfil já fora da
    // pendência, sem transição para avisar. O aviso sai antes da gravação completa logo abaixo,
    // para não se perder se ela falhar (o perfil já saiu da pendência nesta instrução).
    if let Some((est_l, mot_l)) = novo_est_local
        && est_l != "verificacao_pendente"
        && let Some(perfil) =
            sair_de_verificacao_pendente(pool, conta_id, no_id, est_l, mot_l, agora).await
    {
        let _ = recomputar_estado_conta(srv, conta_id).await;
        notificar_conta_estado_conversas(
            srv, no_id, &perfil, provedor, conta_id, false, None, None,
        )
        .await;
    }

    if let Some((est_l, mot_l)) = novo_est_local {
        sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET estado_local = ?1, motivo_local = ?2, \
                    impressao_local = COALESCE(impressao_local, ?3), \
                    opcoes_json = COALESCE(?4, opcoes_json), \
                    opcoes_medidas_em = CASE WHEN ?4 IS NOT NULL THEN ?5 ELSE opcoes_medidas_em END, \
                    opcoes_versao_cli = CASE WHEN ?6 != '' THEN ?6 ELSE opcoes_versao_cli END, \
                    conferido_em = ?5, atualizado_em = ?5 \
              WHERE conta_id = ?7 AND no_id = ?8 AND estado_local != 'removendo' \
                AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
        )
        .bind(est_l)
        .bind(mot_l)
        .bind(imp_local_opt)
        .bind(opcoes_str.as_deref())
        .bind(agora)
        .bind(&versao_cli)
        .bind(conta_id)
        .bind(no_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
        // Se uma conta `chave_api` ficou retida em `ciclo = 'conectando'` (ex.: cliente caiu no
        // meio da criação antes da efetivação), uma conferência bem-sucedida (`autenticado: true`)
        // promove o ciclo para `vigente` antes de `recomputar_estado_conta`, evitando conta presa
        // em `indisponivel (conectando)` mesmo com perfil `pronto`.
        if auth == Some(true) && !verif_pend {
            let promoted = sqlx::query(
                "UPDATE agentes_contas \
                    SET ciclo = 'vigente', conectada_em = COALESCE(conectada_em, ?1), atualizada_em = ?1 \
                  WHERE conta_id = ?2 AND tipo = 'chave_api' AND ciclo = 'conectando'",
            )
            .bind(agora)
            .bind(conta_id)
            .execute(pool)
            .await;
            if promoted.is_ok_and(|r| r.rows_affected() > 0) {
                let _ = garantir_linhas_cota_da_conta(pool, conta_id).await;
            }
        }
    } else if opcoes_str.is_some() || imp_local_opt.is_some() {
        sqlx::query(
            "UPDATE agentes_contas_perfis \
                SET impressao_local = COALESCE(impressao_local, ?1), \
                    opcoes_json = COALESCE(?2, opcoes_json), \
                    opcoes_medidas_em = CASE WHEN ?2 IS NOT NULL THEN ?3 ELSE opcoes_medidas_em END, \
                    opcoes_versao_cli = CASE WHEN ?4 != '' THEN ?4 ELSE opcoes_versao_cli END, \
                    conferido_em = ?3, atualizado_em = ?3 \
              WHERE conta_id = ?5 AND no_id = ?6 \
                AND NOT (estado_local = 'erro' AND motivo_local IN ('identidade_divergente', 'isolamento_reprovado'))",
        )
        .bind(imp_local_opt)
        .bind(opcoes_str.as_deref())
        .bind(agora)
        .bind(&versao_cli)
        .bind(conta_id)
        .bind(no_id)
        .execute(pool)
        .await
        .map_err(|e| traduzir_erro_sql(&e))?;
    }

    let _ = recomputar_estado_conta(srv, conta_id).await?;
    if let Some(opcoes_val) = res.get("opcoes").filter(|v| v.is_object()) {
        let ids = crate::modelos_descoberta::extrair_modelos_de_opcoes_json(opcoes_val);
        if !ids.is_empty() {
            let _ =
                crate::modelos_descoberta::registrar_modelos_provedor(srv, provedor, &ids).await;
        }
    }
    Ok(ResultadoConferenciaBanco::Ok)
}

/// Classifica a origem do consumo de IA de um turno/sessão em uma das quatro categorias
/// fechadas do Consumo integrado (`chat`, `rotina`, `script`, `subchat`).
pub fn classificar_origem_consumo(sessao: Option<&Value>, dados_turno: &Value) -> &'static str {
    if let Some(s) = sessao
        && s.get("sessao_mae")
            .and_then(Value::as_str)
            .is_some_and(|m| !m.trim().is_empty())
    {
        return "subchat";
    }
    let bruto = dados_turno
        .get("origem")
        .and_then(Value::as_str)
        .or_else(|| {
            sessao.and_then(|s| {
                s.get("ultima_origem_turno")
                    .and_then(Value::as_str)
                    .or_else(|| s.get("origem").and_then(Value::as_str))
            })
        })
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match bruto.as_str() {
        "rotina" | "agendado" => "rotina",
        "script" | "aplicativo" => "script",
        "subchat" => "subchat",
        "colega" => {
            if sessao.is_some_and(|s| s.get("delegacao").is_some_and(Value::is_object)) {
                "subchat"
            } else {
                "chat"
            }
        }
        _ => {
            if sessao.is_some_and(|s| {
                s.get("delegacao")
                    .and_then(|d| d.get("de"))
                    .and_then(Value::as_str)
                    .is_some_and(|x| !x.trim().is_empty())
            }) {
                "subchat"
            } else {
                "chat"
            }
        }
    }
}

#[cfg(test)]
mod testes_origem_consumo {
    use super::classificar_origem_consumo;
    use serde_json::json;

    #[test]
    fn classifica_chat_rotina_script_e_subchat() {
        assert_eq!(classificar_origem_consumo(None, &json!({})), "chat");
        assert_eq!(
            classificar_origem_consumo(
                Some(&json!({"sessao_mae": "s-1"})),
                &json!({"origem": "rotina"})
            ),
            "subchat"
        );
        assert_eq!(
            classificar_origem_consumo(Some(&json!({"ultima_origem_turno": "rotina"})), &json!({})),
            "rotina"
        );
        assert_eq!(
            classificar_origem_consumo(
                Some(&json!({"ultima_origem_turno": "aplicativo"})),
                &json!({})
            ),
            "script"
        );
        assert_eq!(
            classificar_origem_consumo(Some(&json!({})), &json!({"origem": "script"})),
            "script"
        );
        assert_eq!(
            classificar_origem_consumo(
                Some(&json!({"delegacao": {"de": "a coordenação"}})),
                &json!({})
            ),
            "subchat"
        );
    }
}

#[cfg(test)]
mod testes_variante_de_chave {
    use super::variante_de_chave_do_grupo;
    use crate::agentes_catalogo::CatalogoAgentes;

    /// Leo #104667: modelo `lyber/…` exige a conta `chave_api` da variante `lyber`; nenhum outro
    /// grupo de cota muda a regra de que chave de API só entra escolhida na mão.
    #[test]
    fn so_o_grupo_lyber_do_opencode_exige_variante() {
        let cat = CatalogoAgentes::global();
        let grupo = cat.resolver_grupo_cota(
            "opencode",
            Some("lyber/deepseek-v4.1-flash-1214-abliterated"),
        );
        assert_eq!(
            variante_de_chave_do_grupo("opencode", &grupo),
            Some("lyber")
        );

        let generico = cat.resolver_grupo_cota("opencode", Some("opencode/big-pickle"));
        assert_eq!(variante_de_chave_do_grupo("opencode", &generico), None);
        assert_eq!(variante_de_chave_do_grupo("opencode", "google_api"), None);
        assert_eq!(
            variante_de_chave_do_grupo("opencode", "google_ai_plan"),
            None
        );
        assert_eq!(variante_de_chave_do_grupo("opencode", ""), None);
        assert_eq!(variante_de_chave_do_grupo("antigravity", "gemini"), None);
        assert_eq!(variante_de_chave_do_grupo("claude", "lyber"), None);
    }

    /// DeepSeek Harness: modelo `lyber:...` só abre sozinho com a conta de chave da variante `lyber`;
    /// o modelo da rota oficial da DeepSeek (grupo `deepseek`, o do próprio agente) segue só por
    /// conta escolhida (custo, C10-10).
    #[test]
    fn deepseek_so_o_grupo_lyber_exige_variante() {
        let cat = CatalogoAgentes::global();
        let lyber = cat.resolver_grupo_cota("deepseek", Some("lyber:kimi-k31-pro-abliterated"));
        assert_eq!(lyber, "lyber");
        assert_eq!(
            variante_de_chave_do_grupo("deepseek", &lyber),
            Some("lyber")
        );
        let oficial =
            cat.resolver_grupo_cota("deepseek", Some("deepseek-official:deepseek-v4-flash"));
        assert_eq!(oficial, "deepseek");
        assert_eq!(variante_de_chave_do_grupo("deepseek", &oficial), None);
        // Sem modelo informado vale o grupo padrão do agente, também sem variante exigida.
        let padrao = cat.resolver_grupo_cota("deepseek", None);
        assert_eq!(variante_de_chave_do_grupo("deepseek", &padrao), None);
    }
}
