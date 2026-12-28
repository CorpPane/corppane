#![forbid(unsafe_code)]

//! Domínio puro do Caderno 4 — Ciclo de Vida de Apps, Ponte `/_nucleo/*`, `postMessage`,
//! Cartões 2 Passos, Avisos Assinados (`60/h`) e Matriz de Papéis (`C4-14..C4-22`,
//! `C4-25..C4-26`, `C4-37`):
//! - [`validar_handshake_websocket`]: handshake WebSocket autenticado (`C4-14`, `APP-22`);
//! - [`MaquinaPublicacaoApp`]: publicação atômica, saúde `/saude` e rollback automático (`C4-15`);
//! - [`preparar_exclusao_app`] / [`confirmar_exclusao_app`]: despublicação e remoção em 2 passos (`C4-16`);
//! - [`cifrar_chave_app`]: gestão de chaves no cofre HKDF-R13 `app:<slug>` (`C4-17`);
//! - [`planejar_sincronizacao_timers_app`]: timers periódicos delegados ao `CADERNO-6` (`C4-18`);
//! - [`validar_atalho_app`], [`validar_app_manual`], [`validar_arquivo_pasta_estatica`],
//!   [`validar_fixados_pessoa`]: modos auxiliares (`C4-19`);
//! - [`validar_requisicao_ponte`], [`criar_rascunho_ponte`], [`consumir_rascunho_ponte`]:
//!   ponte `/_nucleo/*` (`C4-21`);
//! - [`validar_post_message`]: protocolo fechado `postMessage` (`C4-22`);
//! - [`validar_cartao_app`] / [`RegistroCartoesConfirmacao`]: cartões 2 passos (`C4-25`);
//! - [`ControladorAvisosAppLru`]: avisos assinados HMAC + anti-replay + teto `60/h` delegados ao `C6-16` (`C4-26`);
//! - [`avaliar_autorizacao_c4`]: matriz consolidada de papéis e autorização (`C4-37`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::hint::black_box;
use std::net::IpAddr;

use nucleo_agenda::c6::avisos::{GravidadeAviso, gerar_ref_push, validar_rota_destino};
use nucleo_agenda::c6::execucao::{
    EntradaScriptC6, ModoExecScript, hash_exec_sha256_c6, selo_hmac_c6,
};
use nucleo_agenda::c6::redacao::{RedatorSegredos, remover_controles_e_ansi, truncar_utf8_chars};
use nucleo_agenda::rotina_aprovacao::ChaveAprovacao;
use nucleo_arquivos_eventos::c5::versoes::{ClassificacaoCaminho, classificar_caminho_relativo};
use nucleo_equipe::c3::ajudante::{
    AcaoAjudante, ModoAppUnidade, OrigemAutorizacaoAjudante, RequisicaoAjudante,
    VERSAO_PROTOCOLO_AJUDANTE, nome_unidade_app_permitida, validar_pacotes_allowlist,
};
use nucleo_fundacao::cofre::{Cofre, EscopoCofre};
use nucleo_fundacao::cron_valido;
use nucleo_fundacao::ssrf::{EsquemaHttp, host_interno, validar_url_sintaxe};
use serde::{Deserialize, Serialize};

use crate::c4::dominios_e_proxy::{
    DominiosHospedagemValidados, SANDBOX_IFRAME_CARTAO, TipoHostIsolado, caminho_casa_prefixo,
    dominios_colidem_ou_mesmo_etld, validar_caminho_relativo, verificar_upgrade_websocket,
};
use crate::c4::manifesto_e_acesso::{
    AcessoPadraoApp, CABECALHO_IDENTIDADE, CABECALHO_IP_CLIENTE, CABECALHO_TEMA, ChaveDeclaradaApp,
    ContaAcessoApp, DadosIdentidadeApp, EscopoAcesso, EscopoAparelho, EstadoConta,
    MAX_TAREFAS_PERIODICAS_APP, MIN_SEGREDO_HMAC_BYTES, ManifestoApp, ModoEntradaProxyApp,
    PapelBaseApp, PapelConta, PoliticaAppAcesso, TAREFA_INTERVALO_MAX, TAREFA_INTERVALO_MIN,
    TAREFA_TIMEOUT_MAX_MIN, TAREFA_TIMEOUT_MIN, TarefaPeriodicaApp, TemaNucleo,
    construir_payload_identidade, emitir_identidade_assinada, filtrar_cabecalhos_entrada_app,
    resolver_papel_app, validar_manifesto_app, verificar_guarda_so_apps,
};
use crate::c4::publicados::{
    eh_caminho_proibido_publicado, eh_dominio_local_ou_especial, ip_proibido_dominio_proprio,
};
use crate::c4::{
    ERRO_ACESSO_NAO_AUTENTICADO, ERRO_ACESSO_SOMENTE_APPS, ERRO_APP_ACESSO_NEGADO,
    ERRO_APP_LIMITE_TAREFAS, ERRO_APP_MANIFESTO_INVALIDO, ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
    ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA, ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO, ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
    ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA, ErroC4, codificar_hex, contem_segmento_ponto,
    detectar_sinais_m73_completo, eh_hex_minusculo_exato, hmac_sha256, igual_tempo_constante,
    igual_tempo_constante_32, remover_invisiveis_m73_extras, sha256_hex, tem_controle_c0_c1,
    tem_controle_ou_m73, validar_slug_com_max,
};

// ── Códigos canônicos de erro (`C4-14..C4-26`, `C4-37`) ─────────────────────────────────────

pub const ERRO_APP_WS_HANDSHAKE_INVALIDO: &str = "app.websocket_handshake_invalido";
pub const ERRO_APP_WS_LIMITE_CONEXOES: &str = "app.websocket_limite_conexoes";
pub const ERRO_APP_WS_QUADRO_GRANDE: &str = "app.websocket_quadro_grande";

pub const ERRO_APP_PUBLICACAO_EM_CURSO: &str = "app.publicacao_em_curso";
pub const ERRO_APP_CHAVES_OBRIGATORIAS_FALTANTES: &str = "app.chaves_obrigatorias_faltantes";
pub const ERRO_AJUDANTE_PACOTE_NAO_PERMITIDO: &str = "ajudante.pacote_nao_permitido";
pub const ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA: &str = "app.publicacao_transicao_invalida";
pub const ERRO_APP_STAGING_PROIBIDO: &str = "app.staging_proibido";
pub const ERRO_APP_SAUDE_FALHOU: &str = "app.saude_falhou";

pub const ERRO_APP_CONFIRMACAO_INVALIDA: &str = "app.confirmacao_invalida";
pub const ERRO_APP_CONFIRMACAO_EXPIRADA: &str = "app.confirmacao_expirada";
pub const ERRO_APP_CONFIRMACAO_REUTILIZADA: &str = "app.confirmacao_reutilizada";
pub const ERRO_ACESSO_NIVEL3_OBRIGATORIO: &str = "acesso.nivel3_obrigatorio";
pub const ERRO_ACESSO_TELA_SEGURA_OBRIGATORIA: &str = "acesso.tela_segura_obrigatoria";
pub const ERRO_ACESSO_PROIBIDO: &str = "acesso.proibido";

pub const ERRO_APP_CHAVE_NAO_DECLARADA: &str = "app.chave_nao_declarada";
pub const ERRO_APP_CHAVE_VALOR_INVALIDO: &str = "app.chave_valor_invalido";

pub const ERRO_APP_LIMITE_ATALHOS: &str = "app.limite_atalhos";
pub const ERRO_APP_ATALHO_INVALIDO: &str = "app.atalho_invalido";
pub const ERRO_APP_MANUAL_IMUTAVEL: &str = "app.manual_imutavel";
pub const ERRO_APP_MANUAL_INVALIDO: &str = "app.manual_invalido";
pub const ERRO_APP_ESTATICO_PROIBIDO: &str = "app.estatico_proibido";
pub const ERRO_APP_ESTATICO_TAMANHO: &str = "app.estatico_tamanho_excedido";
pub const ERRO_APP_FIXADOS_NAO_AUTORIZADO: &str = "app.fixados_nao_autorizado";

pub const ERRO_APP_PONTE_INDISPONIVEL: &str = "app.ponte_indisponivel";
pub const ERRO_APP_LIMITE_RASCUNHOS: &str = "app.limite_rascunhos";
pub const ERRO_APP_LIMITE_TELA: &str = "app.limite_tela";
pub const ERRO_APP_RASCUNHO_NAO_ENCONTRADO: &str = "app.rascunho_nao_encontrado";
pub const ERRO_APP_POSTMESSAGE_INVALIDO: &str = "app.postmessage_invalido";

pub const ERRO_APP_CARTAO_INVALIDO: &str = "app.cartao_invalido";
pub const ERRO_APP_CARTAO_EXPIRADO: &str = "app.cartao_expirado";
pub const ERRO_APP_CARTAO_CONFLITO: &str = "app.cartao_conflito";

pub const ERRO_APP_AVISO_ASSINATURA_INVALIDA: &str = "app.aviso_assinatura_invalida";
pub const ERRO_APP_AVISO_REPETIDO: &str = "app.aviso_repetido";
pub const ERRO_APP_LIMITE_AVISOS: &str = "app.limite_avisos";
pub const ERRO_APP_AVISO_DESTINO_INVALIDO: &str = "app.aviso_destino_invalido";
pub const ERRO_APP_AVISO_PAYLOAD_INVALIDO: &str = "app.aviso_payload_invalido";

// ── Constantes normativas (`C4-14..C4-26`, `C4-37`) ─────────────────────────────────────────

/// Tamanho máximo de quadro WebSocket (`1 MiB`, `C4-14.3`).
pub const WS_MAX_QUADRO_BYTES: usize = 1024 * 1024;
/// Intervalo padrão de ping/pong WebSocket (`< 30 s`, `C4-14.3`).
pub const WS_PING_INTERVALO_PADRAO_S: u16 = 25;
/// Intervalo máximo permitido de ping/pong (`< 30 s`, `C4-14.3`).
pub const WS_PING_INTERVALO_MAX_S: u16 = 29;
/// Código de fechamento WebSocket em revogação (`C4-07.3`, `TC4-07`).
pub const WS_CODIGO_FECHAMENTO_REVOGADO: u16 = 4401;
/// Prazo máximo de encerramento ativo de WebSocket após revogação (`<= 2 s`, `C4-14.3`).
pub const WS_PRAZO_REVOGACAO_MAX_MS: u64 = 2_000;
/// Tetos padrão de conexões WebSocket simultâneas (`C4-14`).
pub const WS_MAX_CONEXOES_PESSOA_APP_PADRAO: usize = 16;
pub const WS_MAX_CONEXOES_APP_PADRAO: usize = 256;

/// Versões mantidas em disco após publicação bem-sucedida (`C4-15.2.7`).
pub const VERSOES_MANTIDAS_DISCO: usize = 3;
/// Teto da cauda sanitizada de logs de publicação (`16 KiB`, `C4-15.2.7`).
pub const MAX_CAUDA_LOG_PUBLICACAO_BYTES: usize = 16 * 1024;
/// Timeout máximo da sonda `/saude` na publicação (`60 s`, `C4-15.2.6`).
pub const SAUDE_TIMEOUT_MAX_PUBLICACAO_S: u16 = 60;

/// Entropia do código de confirmação de exclusão em 2 passos (`128 bits`, `C4-16.2`).
pub const DESPUBLICACAO_CODIGO_BYTES: usize = 16;
/// TTL máximo do código de confirmação em 2 passos (`15 min = 900 s`, `C4-16.2`).
pub const DESPUBLICACAO_CONFIRMACAO_TTL_S: i64 = 900;
/// Retenção da pasta de dados quando `apagar_dados == false` (`30 dias`, `C4-16.2`).
pub const RETENCAO_DADOS_DESPUBLICADO_S: i64 = 2_592_000;

/// Tamanho máximo do valor de uma chave de app (`8 KiB`, `C4-17.3`).
pub const CHAVE_VALOR_MAX_BYTES: usize = 8 * 1024;

/// Teto de atalhos externos por instalação (`100`, `C4-19.1`).
pub const MAX_ATALHOS_INSTALACAO: usize = 100;
/// Teto de arquivo em pasta estática (`10 MiB`, `C4-19.3`).
pub const MAX_ARQUIVO_ESTATICO_BYTES: u64 = 10 * 1024 * 1024;
/// Quantidade máxima de apps pré-fixados automaticamente (`7`, `C4-19.4`).
pub const MAX_PRE_FIXADOS_INICIAIS: usize = 7;

/// Extensões seguras permitidas em pasta estática (`C4-19.3`).
pub const EXTENSOES_PASTA_ESTATICA: &[&str] = &[
    "html", "htm", "css", "js", "txt", "md", "json", "png", "jpg", "jpeg", "webp", "gif", "svg",
    "woff2", "pdf",
];

/// Constantes da ponte `/_nucleo/*` (`C4-21`).
pub const MAX_RASCUNHO_BYTES: usize = 16 * 1024;
pub const RASCUNHO_ID_BYTES: usize = 16; // 128 bits = 32 hex
pub const RASCUNHO_TTL_S: i64 = 600; // 10 minutos
pub const LIMITE_RASCUNHOS_HORA: usize = 30;
pub const JANELA_HORA_S: i64 = 3_600;
pub const TELA_TITULO_MAX_CHARS: usize = 120;
pub const TELA_DETALHE_MAX_CHARS: usize = 140;
pub const LIMITE_TELA_MINUTO: usize = 60;
pub const JANELA_MINUTO_S: i64 = 60;
pub const TELA_TTL_S: i64 = 1_800; // 30 minutos

/// Constantes de `postMessage` e cartões (`C4-22`, `C4-25`).
pub const POSTMESSAGE_VERSAO_ATUAL: u8 = 1;
pub const POSTMESSAGE_MAX_PAYLOAD_BYTES: usize = 8 * 1024;
pub const CARTAO_ALTURA_MIN_PX: u16 = 80;
pub const CARTAO_ALTURA_PADRAO_PX: u16 = 320;
pub const CARTAO_ALTURA_MAX_PX: u16 = 1_200;
pub const CARTAO_CONFIRMACAO_TTL_PADRAO_S: i64 = 600;
pub const CARTAO_CONFIRMACAO_TTL_MAX_S: i64 = 900;

/// Constantes de avisos assinados de app (`C4-26`).
pub const CABECALHO_APP_ASSINATURA: &str = "x-nucleo-app-assinatura";
pub const AVISO_APP_JANELA_ASSINATURA_S: i64 = 300; // 5 minutos
pub const AVISO_APP_RETENCAO_NONCE_MIN_S: i64 = 3_600; // 1 hora
pub const AVISO_APP_LIMITE_HORA: usize = 60;
pub const AVISO_APP_MAX_DESTINATARIOS: usize = 50;
pub const AVISO_APP_TITULO_MAX_CHARS: usize = 140;
pub const AVISO_APP_DETALHE_MAX_CHARS: usize = 300;
pub const AVISO_APP_ASSUNTO_MAX_LEN: usize = 64;

/// Capacidades padrão de estruturas LRU em memória.
pub const CAPACIDADE_LRU_PADRAO: usize = 4_096;

// ── Primitivas de segredo com zeragem anti-DSE (`black_box` + `spare_capacity_mut`) ─────────

/// Zera todos os bytes inicializados e a capacidade livre (`spare_capacity_mut`) de um `Vec<u8>`
/// com barreiras anti-DSE via `std::hint::black_box`, sem `unsafe` (`C4-39.5`).
pub(crate) fn zerar_vec_anti_dse(bytes: &mut Vec<u8>) {
    bytes.fill(0);
    let _ = black_box(bytes.as_mut_slice());
    for slot in bytes.spare_capacity_mut() {
        slot.write(0);
    }
    let _ = black_box(bytes.spare_capacity_mut());
}

/// Zera um arranjo fixo na pilha com barreira anti-DSE (`C4-39.5`).
pub(crate) fn zerar_array_anti_dse<const N: usize>(buf: &mut [u8; N]) {
    buf.fill(0);
    let _ = black_box(buf);
}

/// Buffer sensível com `Debug` `[REDACTED]` e zeragem anti-DSE (`black_box` + `spare_capacity_mut`)
/// na queda (`Drop`) e na limpeza explícita (`C4-39.5`).
#[derive(Clone, PartialEq, Eq)]
pub struct SegredoZeroizado {
    bytes: Vec<u8>,
}

impl SegredoZeroizado {
    pub fn novo(valor: String) -> Self {
        Self {
            bytes: valor.into_bytes(),
        }
    }

    pub fn de_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Expõe o segredo apenas no ponto controlado de serialização ou assinatura.
    pub fn expor(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub fn expor_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Zera imediatamente os bytes e a capacidade livre sem aguardar o `Drop`.
    pub fn zerar_agora(&mut self) {
        zerar_vec_anti_dse(&mut self.bytes);
        self.bytes.clear();
        zerar_vec_anti_dse(&mut self.bytes);
    }
}

impl fmt::Debug for SegredoZeroizado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SegredoZeroizado {
    fn drop(&mut self) {
        zerar_vec_anti_dse(&mut self.bytes);
    }
}

// ── Estruturas LRU `O(1)` amortizado (zero alocação `HashSet`/`O(N)` por requisição) ────────

#[derive(Debug, Clone)]
struct NoJanelaLru<K> {
    chave: K,
    eventos_s: VecDeque<i64>,
    ant: Option<usize>,
    prox: Option<usize>,
}

/// Resultado de avaliação de uma requisição em [`LimitadorJanelaLru`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoJanelaLru {
    Permitido { restantes: usize },
    Bloqueado { retry_after_s: i64 },
}

/// Limitador de taxa por janela deslizante em memória com:
/// - **evicção LRU `O(1)` amortizado** via lista duplamente encadeada em arena indexada;
/// - **poda de chaves vazias** automática (na consulta e incremental na cauda);
/// - **relógio estritamente fail-closed**: recuo de relógio ou timestamp futuro (`ts > agora_s`)
///   conta como `ts.min(agora_s)` (nunca esvazia a janela nem produz `Retry-After` fora de `1..=janela_s`).
#[derive(Debug, Clone)]
pub struct LimitadorJanelaLru<K: Eq + Hash + Clone> {
    capacidade_max: usize,
    limite_eventos: usize,
    janela_s: i64,
    indice: HashMap<K, usize>,
    nos: Vec<Option<NoJanelaLru<K>>>,
    livres: Vec<usize>,
    cabeca: Option<usize>,
    cauda: Option<usize>,
}

impl<K: Eq + Hash + Clone> LimitadorJanelaLru<K> {
    pub fn novo(capacidade_max: usize, limite_eventos: usize, janela_s: i64) -> Self {
        Self {
            capacidade_max: capacidade_max.max(1),
            limite_eventos: limite_eventos.max(1),
            janela_s: janela_s.max(1),
            indice: HashMap::new(),
            nos: Vec::new(),
            livres: Vec::new(),
            cabeca: None,
            cauda: None,
        }
    }

    pub fn chaves_ativas(&self) -> usize {
        self.indice.len()
    }

    pub fn capacidade_max(&self) -> usize {
        self.capacidade_max
    }

    /// Avalia e, se permitido, registra 1 evento para `chave` no instante `agora_s` em `O(1)` amortizado.
    pub fn tentar_registrar(&mut self, chave: K, agora_s: i64) -> DecisaoJanelaLru {
        self.podar_cauda_vazias(agora_s, 2);

        let idx = if let Some(&existente) = self.indice.get(&chave) {
            self.promover_para_cabeca(existente);
            existente
        } else {
            if self.indice.len() >= self.capacidade_max {
                self.evictar_cauda();
            }
            self.inserir_cabeca(chave)
        };

        let Some(no) = self.nos.get_mut(idx).and_then(Option::as_mut) else {
            return DecisaoJanelaLru::Bloqueado {
                retry_after_s: self.janela_s,
            };
        };

        podar_deque_fail_closed(&mut no.eventos_s, agora_s, self.janela_s);

        if no.eventos_s.len() >= self.limite_eventos {
            let idx_limiar = no.eventos_s.len() - self.limite_eventos;
            let ts_limiar = no.eventos_s.get(idx_limiar).copied().unwrap_or(agora_s);
            let efetivo = ts_limiar.min(agora_s);
            let libera_em = efetivo.saturating_add(self.janela_s);
            let retry_after_s = libera_em.saturating_sub(agora_s).clamp(1, self.janela_s);
            return DecisaoJanelaLru::Bloqueado { retry_after_s };
        }

        // Mantém ordem monotônica não decrescente sob recuo de relógio (fail-closed).
        let ultimo = no.eventos_s.back().copied().unwrap_or(agora_s);
        let marca = agora_s.max(ultimo);
        no.eventos_s.push_back(marca);
        let restantes = self.limite_eventos.saturating_sub(no.eventos_s.len());
        DecisaoJanelaLru::Permitido { restantes }
    }

    /// Consulta e poda a chave específica em `O(1)`; remove a chave imediatamente se ficou vazia.
    pub fn podar_chave_se_vazia(&mut self, chave: &K, agora_s: i64) -> bool {
        let Some(&idx) = self.indice.get(chave) else {
            return false;
        };
        let ficou_vazia = match self.nos.get_mut(idx).and_then(Option::as_mut) {
            Some(no) => {
                podar_deque_fail_closed(&mut no.eventos_s, agora_s, self.janela_s);
                no.eventos_s.is_empty()
            }
            None => false,
        };
        if ficou_vazia {
            self.remover_indice(idx);
            true
        } else {
            false
        }
    }

    /// Poda incrementalmente até `max_passos` chaves vazias a partir da cauda LRU (`O(max_passos)`).
    pub fn podar_cauda_vazias(&mut self, agora_s: i64, max_passos: usize) -> usize {
        let mut removidas = 0usize;
        let mut cursor = self.cauda;
        let mut passos = 0usize;
        while passos < max_passos {
            let Some(idx) = cursor else {
                break;
            };
            passos += 1;
            let (anterior, vazia) = match self.nos.get_mut(idx).and_then(Option::as_mut) {
                Some(no) => {
                    podar_deque_fail_closed(&mut no.eventos_s, agora_s, self.janela_s);
                    (no.ant, no.eventos_s.is_empty())
                }
                None => (None, false),
            };
            cursor = anterior;
            if vazia {
                self.remover_indice(idx);
                removidas += 1;
            }
        }
        removidas
    }

    fn inserir_cabeca(&mut self, chave: K) -> usize {
        let antiga_cabeca = self.cabeca;
        let no = NoJanelaLru {
            chave: chave.clone(),
            eventos_s: VecDeque::new(),
            ant: None,
            prox: antiga_cabeca,
        };
        let idx = if let Some(slot_livre) = self.livres.pop() {
            if let Some(celula) = self.nos.get_mut(slot_livre) {
                *celula = Some(no);
                slot_livre
            } else {
                let novo_idx = self.nos.len();
                self.nos.push(Some(no));
                novo_idx
            }
        } else {
            let novo_idx = self.nos.len();
            self.nos.push(Some(no));
            novo_idx
        };

        if let Some(cab) = antiga_cabeca
            && let Some(no_cab) = self.nos.get_mut(cab).and_then(Option::as_mut)
        {
            no_cab.ant = Some(idx);
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
        self.indice.insert(chave, idx);
        idx
    }

    fn promover_para_cabeca(&mut self, idx: usize) {
        if self.cabeca == Some(idx) {
            return;
        }
        let (ant, prox) = match self.nos.get(idx).and_then(Option::as_ref) {
            Some(no) => (no.ant, no.prox),
            None => return,
        };
        if let Some(a) = ant
            && let Some(no_a) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            no_a.prox = prox;
        }
        if let Some(p) = prox
            && let Some(no_p) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            no_p.ant = ant;
        } else {
            self.cauda = ant;
        }
        let antiga_cabeca = self.cabeca;
        if let Some(cab) = antiga_cabeca
            && let Some(no_cab) = self.nos.get_mut(cab).and_then(Option::as_mut)
        {
            no_cab.ant = Some(idx);
        }
        if let Some(no) = self.nos.get_mut(idx).and_then(Option::as_mut) {
            no.ant = None;
            no.prox = antiga_cabeca;
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
    }

    fn evictar_cauda(&mut self) {
        if let Some(idx) = self.cauda {
            self.remover_indice(idx);
        }
    }

    fn remover_indice(&mut self, idx: usize) {
        let Some(no) = self.nos.get_mut(idx).and_then(Option::take) else {
            return;
        };
        self.indice.remove(&no.chave);
        if let Some(a) = no.ant
            && let Some(no_a) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            no_a.prox = no.prox;
        } else {
            self.cabeca = no.prox;
        }
        if let Some(p) = no.prox
            && let Some(no_p) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            no_p.ant = no.ant;
        } else {
            self.cauda = no.ant;
        }
        self.livres.push(idx);
    }
}

fn podar_deque_fail_closed(eventos: &mut VecDeque<i64>, agora_s: i64, janela_s: i64) {
    while let Some(&frente) = eventos.front() {
        // Fail-closed: `frente > agora_s` tem `efetivo = agora_s`, portanto nunca é podado.
        if frente > agora_s {
            break;
        }
        if agora_s.saturating_sub(frente) >= janela_s {
            eventos.pop_front();
        } else {
            break;
        }
    }
}

#[derive(Debug, Clone)]
struct NoExpiravelLru<K, V> {
    chave: K,
    valor: V,
    criado_em: i64,
    expira_em: i64,
    ant: Option<usize>,
    prox: Option<usize>,
}

/// Mapa LRU `O(1)` amortizado com expiração fail-closed (recuo de relógio mantém entrada ativa
/// para impedir replay) e poda incremental de chaves expiradas na cauda.
#[derive(Debug, Clone)]
pub(crate) struct MapaExpiravelLru<K: Eq + Hash + Clone, V> {
    capacidade_max: usize,
    indice: HashMap<K, usize>,
    nos: Vec<Option<NoExpiravelLru<K, V>>>,
    livres: Vec<usize>,
    cabeca: Option<usize>,
    cauda: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> MapaExpiravelLru<K, V> {
    pub(crate) fn novo(capacidade_max: usize) -> Self {
        Self {
            capacidade_max: capacidade_max.max(1),
            indice: HashMap::new(),
            nos: Vec::new(),
            livres: Vec::new(),
            cabeca: None,
            cauda: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.indice.len()
    }

    /// Retorna `true` se `chave` existe e continua ativa em `agora_s` (fail-closed se `agora_s < criado_em`).
    /// Se estiver legitimamente expirada (`agora_s >= expira_em && agora_s >= criado_em`), poda em `O(1)`.
    pub(crate) fn contem_ativo(&mut self, chave: &K, agora_s: i64) -> bool {
        let Some(&idx) = self.indice.get(chave) else {
            return false;
        };
        let expirado = match self.nos.get(idx).and_then(Option::as_ref) {
            Some(no) => agora_s >= no.criado_em && agora_s >= no.expira_em,
            None => false,
        };
        if expirado {
            self.remover_indice(idx);
            return false;
        }
        self.promover_para_cabeca(idx);
        true
    }

    /// Consulta referência mutável para entrada existente promovendo-a na LRU (não remove em expiração;
    /// o chamador decide transição fail-closed).
    pub(crate) fn obter_mut(&mut self, chave: &K) -> Option<&mut V> {
        let idx = *self.indice.get(chave)?;
        self.promover_para_cabeca(idx);
        self.nos
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|n| &mut n.valor)
    }

    /// Insere ou atualiza `(chave, valor)` com `[criado_em, expira_em)` em `O(1)` amortizado.
    pub(crate) fn inserir(
        &mut self,
        chave: K,
        valor: V,
        criado_em: i64,
        expira_em: i64,
        agora_s: i64,
    ) {
        self.podar_cauda_expiradas(agora_s, 4);

        if let Some(&idx) = self.indice.get(&chave) {
            if let Some(no) = self.nos.get_mut(idx).and_then(Option::as_mut) {
                no.valor = valor;
                no.criado_em = criado_em;
                no.expira_em = expira_em;
            }
            self.promover_para_cabeca(idx);
            return;
        }

        if self.indice.len() >= self.capacidade_max {
            self.evictar_cauda();
        }
        let antiga_cabeca = self.cabeca;
        let no = NoExpiravelLru {
            chave: chave.clone(),
            valor,
            criado_em,
            expira_em,
            ant: None,
            prox: antiga_cabeca,
        };
        let idx = if let Some(slot_livre) = self.livres.pop() {
            if let Some(celula) = self.nos.get_mut(slot_livre) {
                *celula = Some(no);
                slot_livre
            } else {
                let novo_idx = self.nos.len();
                self.nos.push(Some(no));
                novo_idx
            }
        } else {
            let novo_idx = self.nos.len();
            self.nos.push(Some(no));
            novo_idx
        };

        if let Some(cab) = antiga_cabeca
            && let Some(no_cab) = self.nos.get_mut(cab).and_then(Option::as_mut)
        {
            no_cab.ant = Some(idx);
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
        self.indice.insert(chave, idx);
    }

    pub(crate) fn podar_cauda_expiradas(&mut self, agora_s: i64, max_passos: usize) -> usize {
        let mut removidas = 0usize;
        let mut cursor = self.cauda;
        let mut passos = 0usize;
        while passos < max_passos {
            let Some(idx) = cursor else {
                break;
            };
            passos += 1;
            let (anterior, expirado) = match self.nos.get(idx).and_then(Option::as_ref) {
                Some(no) => (no.ant, agora_s >= no.criado_em && agora_s >= no.expira_em),
                None => (None, false),
            };
            cursor = anterior;
            if expirado {
                self.remover_indice(idx);
                removidas += 1;
            }
        }
        removidas
    }

    fn promover_para_cabeca(&mut self, idx: usize) {
        if self.cabeca == Some(idx) {
            return;
        }
        let (ant, prox) = match self.nos.get(idx).and_then(Option::as_ref) {
            Some(no) => (no.ant, no.prox),
            None => return,
        };
        if let Some(a) = ant
            && let Some(no_a) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            no_a.prox = prox;
        }
        if let Some(p) = prox
            && let Some(no_p) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            no_p.ant = ant;
        } else {
            self.cauda = ant;
        }
        let antiga_cabeca = self.cabeca;
        if let Some(cab) = antiga_cabeca
            && let Some(no_cab) = self.nos.get_mut(cab).and_then(Option::as_mut)
        {
            no_cab.ant = Some(idx);
        }
        if let Some(no) = self.nos.get_mut(idx).and_then(Option::as_mut) {
            no.ant = None;
            no.prox = antiga_cabeca;
        }
        self.cabeca = Some(idx);
        if self.cauda.is_none() {
            self.cauda = Some(idx);
        }
    }

    fn evictar_cauda(&mut self) {
        if let Some(idx) = self.cauda {
            self.remover_indice(idx);
        }
    }

    fn remover_indice(&mut self, idx: usize) {
        let Some(no) = self.nos.get_mut(idx).and_then(Option::take) else {
            return;
        };
        self.indice.remove(&no.chave);
        if let Some(a) = no.ant
            && let Some(no_a) = self.nos.get_mut(a).and_then(Option::as_mut)
        {
            no_a.prox = no.prox;
        } else {
            self.cabeca = no.prox;
        }
        if let Some(p) = no.prox
            && let Some(no_p) = self.nos.get_mut(p).and_then(Option::as_mut)
        {
            no_p.ant = no.ant;
        } else {
            self.cauda = no.ant;
        }
        self.livres.push(idx);
    }
}

// ── C4-14: WebSocket autenticado de app (`APP-22`, `CM-20.4`) ───────────────────────────────

/// Entrada completa de validação do handshake `Upgrade: websocket` no proxy de app (`C4-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RequisicaoHandshakeWebSocket {
    pub app_slug: String,
    pub websocket_habilitado: bool,
    pub origem_esperada_app: String,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub cabecalho_upgrade: Option<String>,
    #[serde(default)]
    pub cabecalho_connection: Option<String>,
    #[serde(default)]
    pub sec_websocket_key: Option<String>,
    #[serde(default)]
    pub sec_websocket_version: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    pub sessao_app_valida: bool,
    pub inscrito_derrubar_antes_bd: bool,
    pub conta: ContaAcessoApp,
    pub politica: PoliticaAppAcesso,
    #[serde(default)]
    pub acesso_base: Option<PapelBaseApp>,
    #[serde(default)]
    pub papel_custom: Option<String>,
    pub dados_identidade: DadosIdentidadeApp,
    pub tema: TemaNucleo,
    pub ip_cliente: String,
    #[serde(default)]
    pub cabecalhos_cliente: Vec<(String, String)>,
    #[serde(default)]
    pub cookies_proprios: Vec<String>,
    #[serde(default)]
    pub conexoes_ativas_pessoa_app: usize,
    #[serde(default)]
    pub conexoes_ativas_app: usize,
    #[serde(default)]
    pub limite_conexoes_pessoa_app: Option<usize>,
    #[serde(default)]
    pub limite_conexoes_app: Option<usize>,
}

/// Limites operacionais e de revogação impostos ao túnel WebSocket aprovado (`C4-14.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PoliticaLimitesWebSocket {
    pub max_quadro_bytes: usize,
    pub ping_intervalo_s: u16,
    pub prazo_revogacao_max_ms: u64,
    pub codigo_fechamento_revogacao: u16,
}

/// Resultado de handshake WebSocket validado, pronto para encaminhamento ao upstream (`C4-14`).
#[derive(Clone, PartialEq, Eq)]
pub struct HandshakeWebSocketAprovado {
    pub app_slug: String,
    pub papel_app_efetivo: String,
    pub canais_derrubar: Vec<String>,
    pub cabecalhos_upstream: Vec<(String, String)>,
    pub identidade_assinada: SegredoZeroizado,
    pub limites: PoliticaLimitesWebSocket,
}

impl fmt::Debug for HandshakeWebSocketAprovado {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeWebSocketAprovado")
            .field("app_slug", &self.app_slug)
            .field("papel_app_efetivo", &self.papel_app_efetivo)
            .field("canais_derrubar", &self.canais_derrubar)
            .field("cabecalhos_upstream_qtd", &self.cabecalhos_upstream.len())
            .field("identidade_assinada", &"[REDACTED]")
            .field("limites", &self.limites)
            .finish()
    }
}

/// Lista determinística de canais do barramento `derrubar` nos quais o WebSocket deve se inscrever
/// **antes** de consultar o SQLite (`C4-07.1/.2`, `C4-14.2`).
pub fn canais_derrubar_app(
    app_slug: &str,
    pessoa: &str,
    area_id_app: Option<&str>,
    canal_sessao_origem: &str,
) -> Vec<String> {
    let mut canais = Vec::with_capacity(6);
    if !canal_sessao_origem.trim().is_empty() {
        canais.push(canal_sessao_origem.trim().to_owned());
    }
    canais.push(format!("pessoa:{pessoa}"));
    canais.push(format!("pessoa:{pessoa}:aparelhos"));
    canais.push(format!("app:{app_slug}"));
    canais.push(format!("app:{app_slug}:pessoa:{pessoa}"));
    if let Some(area) = area_id_app.filter(|a| !a.trim().is_empty()) {
        canais.push(format!("area:{area}"));
        canais.push(format!("area:{area}:pessoa:{pessoa}"));
    }
    canais
}

fn cabecalho_connection_tem_upgrade(valor: &str) -> bool {
    valor
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
}

fn valor_base64_padrao(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn eh_sec_websocket_key_valida(chave: &str) -> bool {
    let b = chave.trim().as_bytes();
    // RFC 6455 §4.1: base64 padrão canônica de exatamente 16 bytes:
    // 22 caracteres em [A-Za-z0-9+/] + "==", com os 4 bits baixos do 22º caractere zerados.
    if b.len() != 24 || b[22] != b'=' || b[23] != b'=' {
        return false;
    }
    for &ch in &b[..22] {
        if valor_base64_padrao(ch).is_none() {
            return false;
        }
    }
    valor_base64_padrao(b[21]).is_some_and(|v| (v & 0x0f) == 0)
}

/// Valida integralmente o handshake `Upgrade: websocket` para um app hospedado (`C4-14`):
/// 1. confere `websocket_habilitado`, `Origin` exato do app, ausência de credencial em query e
///    sessão `__Host-app_<slug>` válida (reutilizando `verificar_upgrade_websocket`);
/// 2. exige `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Version: 13`,
///    `Sec-WebSocket-Key` válida e inscrição prévia no barramento `derrubar` (`C4-07.2`);
/// 3. aplica resolução determinística `C4-12` (bloqueando `so_apps` sem concessão com
///    `403 acesso.somente_apps` e contas suspensas com `401`);
/// 4. impõe limites de conexões simultâneas por `(pessoa, app)` e por `app`;
/// 5. descarta `Cookie` reservados/`Authorization: Bearer`/`DPoP`/`x-nucleo-*` do cliente e
///    injeta `x-nucleo-identidade` HMAC-SHA256, `x-nucleo-tema` e `x-nucleo-ip-cliente`.
pub fn validar_handshake_websocket(
    req: &RequisicaoHandshakeWebSocket,
    segredo_hmac: &[u8],
    agora_unix_s: i64,
    canal_sessao_origem: &str,
    area_id_app: Option<&str>,
) -> Result<HandshakeWebSocketAprovado, ErroC4> {
    if !validar_slug_com_max(&req.app_slug, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_WS_HANDSHAKE_INVALIDO,
            "Slug de app inválido no handshake WebSocket.",
        )
        .com_regra("C4-14.1"));
    }
    if !(req.origem_esperada_app.starts_with("https://")
        || req.origem_esperada_app.starts_with("http://127.0.0.1:"))
        || tem_controle_ou_m73(&req.origem_esperada_app)
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_WS_HANDSHAKE_INVALIDO,
            "origem_esperada_app inválida para handshake WebSocket.",
        )
        .com_regra("C4-14.2"));
    }

    // 1. Trava base C4-05.2 / C4-14.1..2 (Origin exata, query sem segredo, sessão válida).
    verificar_upgrade_websocket(
        req.websocket_habilitado,
        &req.origem_esperada_app,
        req.origin.as_deref(),
        req.sessao_app_valida,
        req.query.as_deref(),
    )?;

    // 2. Validação estrita dos cabeçalhos RFC 6455 e da ordem de inscrição em `derrubar`.
    let upgrade_ok = req
        .cabecalho_upgrade
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let connection_ok = req
        .cabecalho_connection
        .as_deref()
        .is_some_and(cabecalho_connection_tem_upgrade);
    let version_ok = req
        .sec_websocket_version
        .as_deref()
        .is_some_and(|v| v.trim() == "13");
    let key_ok = req
        .sec_websocket_key
        .as_deref()
        .is_some_and(eh_sec_websocket_key_valida);

    if !upgrade_ok || !connection_ok || !version_ok || !key_ok {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_WS_HANDSHAKE_INVALIDO,
            "Cabeçalhos RFC 6455 obrigatórios ausentes ou inválidos (Upgrade/Connection/Key/Version=13).",
        )
        .com_regra("C4-14.1"));
    }

    if !req.inscrito_derrubar_antes_bd {
        return Err(ErroC4::erro_interno(
            ERRO_APP_WS_HANDSHAKE_INVALIDO,
            "Handshake WebSocket exige inscrição prévia no barramento derrubar antes da consulta ao SQLite.",
        )
        .com_regra("C4-14.2"));
    }

    // 3. Resolução de papel e bloqueio de `so_apps` sem permissão (`C4-12.2`).
    let papel_app_efetivo = resolver_papel_app(
        &req.conta,
        &req.politica,
        req.acesso_base,
        req.papel_custom.as_deref(),
    )?;

    if req.dados_identidade.app != req.app_slug {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_WS_HANDSHAKE_INVALIDO,
            "Slug da identidade diverge do app alvo do WebSocket.",
        )
        .com_regra("C4-14.3"));
    }

    // 4. Limites de conexões concorrentes.
    let teto_pessoa = req
        .limite_conexoes_pessoa_app
        .unwrap_or(WS_MAX_CONEXOES_PESSOA_APP_PADRAO)
        .max(1);
    let teto_app = req
        .limite_conexoes_app
        .unwrap_or(WS_MAX_CONEXOES_APP_PADRAO)
        .max(1);
    if req.conexoes_ativas_pessoa_app >= teto_pessoa || req.conexoes_ativas_app >= teto_app {
        return Err(ErroC4::muitas_requisicoes(
            ERRO_APP_WS_LIMITE_CONEXOES,
            "Limite de conexões WebSocket simultâneas atingido para este app.",
        )
        .com_regra("C4-14.3"));
    }

    if req.ip_cliente.trim().is_empty() || tem_controle_c0_c1(&req.ip_cliente) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_WS_HANDSHAKE_INVALIDO,
            "IP real do cliente inválido para encaminhamento WebSocket.",
        )
        .com_regra("C4-14.3"));
    }

    // 5. Remoção de Cookie/Authorization/DPoP/x-nucleo-* e injeção HMAC-SHA256.
    let mut dados_id = req.dados_identidade.clone();
    dados_id.papel_app = papel_app_efetivo.clone();
    if req.conta.escopo_acesso == EscopoAcesso::SoApps && dados_id.areas.is_some() {
        dados_id.areas = Some(Vec::new());
    }
    let payload_id = construir_payload_identidade(dados_id, agora_unix_s, None)?;
    let assinatura = emitir_identidade_assinada(&payload_id, segredo_hmac)?;

    let mut cabecalhos_upstream = filtrar_cabecalhos_entrada_app(
        &req.cabecalhos_cliente,
        &req.cookies_proprios,
        ModoEntradaProxyApp::Autenticada,
    );
    cabecalhos_upstream.push((CABECALHO_IDENTIDADE.to_owned(), assinatura.clone()));
    cabecalhos_upstream.push((CABECALHO_TEMA.to_owned(), req.tema.as_str().to_owned()));
    cabecalhos_upstream.push((
        CABECALHO_IP_CLIENTE.to_owned(),
        req.ip_cliente.trim().to_owned(),
    ));

    let canais = canais_derrubar_app(
        &req.app_slug,
        &req.dados_identidade.pessoa,
        area_id_app,
        canal_sessao_origem,
    );

    Ok(HandshakeWebSocketAprovado {
        app_slug: req.app_slug.clone(),
        papel_app_efetivo,
        canais_derrubar: canais,
        cabecalhos_upstream,
        identidade_assinada: SegredoZeroizado::novo(assinatura),
        limites: PoliticaLimitesWebSocket {
            max_quadro_bytes: WS_MAX_QUADRO_BYTES,
            ping_intervalo_s: WS_PING_INTERVALO_PADRAO_S,
            prazo_revogacao_max_ms: WS_PRAZO_REVOGACAO_MAX_MS,
            codigo_fechamento_revogacao: WS_CODIGO_FECHAMENTO_REVOGADO,
        },
    })
}

/// Valida o teto de tamanho de quadro WebSocket (`<= 1 MiB`, `C4-14.3`).
pub fn validar_tamanho_quadro_websocket(tamanho_bytes: usize) -> Result<(), ErroC4> {
    if tamanho_bytes > WS_MAX_QUADRO_BYTES {
        return Err(ErroC4::payload_grande(
            ERRO_APP_WS_QUADRO_GRANDE,
            format!("Quadro WebSocket excede o teto de {WS_MAX_QUADRO_BYTES} bytes (1 MiB)."),
        )
        .com_regra("C4-14.3"));
    }
    Ok(())
}

// ── C4-15: Publicação atômica, saúde e rollback automático (`APP-24`, `APP-43..45`) ─────────

/// Estados puros da máquina de publicação atômica de app (`C4-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoPublicacaoApp {
    Preparando,
    VerificandoSaude,
    Alternando,
    Publicado,
    Revertido,
    Erro,
}

impl EstadoPublicacaoApp {
    /// Projeção para a coluna `apps_publicacoes.estado` (`C4-36.1`).
    pub const fn estado_sql(self) -> &'static str {
        match self {
            Self::Preparando | Self::VerificandoSaude | Self::Alternando => "publicando",
            Self::Publicado => "ok",
            Self::Revertido => "rollback",
            Self::Erro => "erro",
        }
    }
}

/// Item de arquivo candidato à cópia imutável de staging (`v<N>`, `C4-15.2.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct EntradaArquivoStaging {
    pub caminho_rel: String,
    #[serde(default)]
    pub eh_symlink: bool,
    #[serde(default)]
    pub symlink_escapa_pasta: bool,
}

/// Resultado da sonda `/saude` contra o upstream local durante a publicação (`C4-15.2.6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ResultadoSondaSaude {
    #[serde(default)]
    pub http_status: Option<u16>,
    pub latencia_ms: u64,
    #[serde(default)]
    pub timeout_atingido: bool,
    #[serde(default)]
    pub processo_caiu: bool,
    #[serde(default)]
    pub cauda_log_bruta: String,
}

/// Decisão emitida após a avaliação de `/saude` (`C4-15.2.7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decisao", rename_all = "snake_case")]
pub enum DecisaoPosSaude {
    ProntoAlternar,
    Revertido {
        versao_restaurada: u64,
        pedido_ajudante_rollback: Box<RequisicaoAjudante>,
    },
    ErroPrimeiroDeploy,
}

/// Resultado final da publicação concluída (`C4-15.2.7`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResultadoPublicacaoOk {
    pub app_slug: String,
    pub versao_ativa: u64,
    pub versoes_mantidas: Vec<u64>,
    pub versoes_remover: Vec<u64>,
    pub regenerar_instrucoes_fixas: bool,
}

/// Constrói o pedido tipado e estrito ao `ajudante` (`app_unidade_gerir`, `C3-29.3.5`, zero shell).
pub fn emitir_pedido_ajudante_app(
    id_operacao: &str,
    app_slug: &str,
    modo: ModoAppUnidade,
    memoria_max_mb: Option<u32>,
    cpu_quota_pct: Option<u16>,
    solicitante_pessoa: &str,
    desafio_n3_hash: &str,
) -> Result<RequisicaoAjudante, ErroC4> {
    nome_unidade_app_permitida(app_slug).map_err(|e| {
        ErroC4::proibido(ERRO_APP_MANIFESTO_INVALIDO, e.mensagem).com_regra("C4-15.2.5")
    })?;
    if id_operacao.trim().is_empty() || id_operacao.len() > 128 || tem_controle_c0_c1(id_operacao) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            "id_operacao inválido para pedido ao ajudante.",
        )
        .com_regra("C4-15.2.5"));
    }
    if solicitante_pessoa.trim().is_empty() || !eh_hex_minusculo_exato(desafio_n3_hash, 64) {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Operação privilegiada no ajudante exige solicitante e desafio Nível 3 SHA-256.",
        )
        .com_regra("C4-15.1"));
    }

    Ok(RequisicaoAjudante {
        v: VERSAO_PROTOCOLO_AJUDANTE,
        id_operacao: id_operacao.to_owned(),
        origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
        convite_id: None,
        solicitante_pessoa: Some(solicitante_pessoa.to_owned()),
        desafio_n3_hash: Some(desafio_n3_hash.to_owned()),
        acao: AcaoAjudante::AppUnidadeGerir {
            app_slug: app_slug.to_owned(),
            modo,
            memoria_max_mb,
            cpu_quota_pct,
        },
    })
}

/// Máquina pura de estados de publicação atômica de app hospedado (`C4-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MaquinaPublicacaoApp {
    pub app_slug: String,
    pub versao_alvo: u64,
    pub versao_anterior_saudavel: Option<u64>,
    pub estado: EstadoPublicacaoApp,
    pub saude_caminho: String,
    pub timeout_saude_s: u16,
    pub memoria_max_mb: u32,
    pub cpu_quota_pct: u16,
    pub pedido_pacotes: Option<RequisicaoAjudante>,
    pub pedido_publicar: RequisicaoAjudante,
    pub motivo_sanitizado: String,
    pub cauda_log_sanitizada: String,
}

impl MaquinaPublicacaoApp {
    /// Inicia publicação validando concorrência, manifesto, chaves obrigatórias, allowlist de
    /// pacotes do `ajudante` e montando os pedidos tipados `C3-29.3.5` / `C3-29.3.6`.
    #[allow(clippy::too_many_arguments)]
    pub fn iniciar(
        slug: &str,
        manifesto: &ManifestoApp,
        versao_alvo: u64,
        versao_anterior_saudavel: Option<u64>,
        publicacao_em_curso: bool,
        chaves_presentes_cofre: &[String],
        allowlist_pacotes_ajudante: &[String],
        id_op_publicar: &str,
        id_op_pacotes: Option<&str>,
        solicitante_pessoa: &str,
        desafio_n3_hash: &str,
    ) -> Result<Self, ErroC4> {
        if publicacao_em_curso {
            return Err(ErroC4::conflito(
                ERRO_APP_PUBLICACAO_EM_CURSO,
                format!("Já existe publicação em andamento para o app \"{slug}\"."),
            )
            .com_regra("C4-15.1"));
        }
        if versao_alvo == 0
            || versao_anterior_saudavel.is_some_and(|ant| ant == 0 || ant >= versao_alvo)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                "versao_alvo deve ser >= 1 e estritamente maior que versao_anterior_saudavel.",
            )
            .com_regra("C4-15.2.4"));
        }

        // Etapa 1: validação completa do manifesto.
        validar_manifesto_app(manifesto)?;
        if manifesto.nome != slug {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                format!(
                    "manifesto.nome (\"{}\") diverge do slug da rota (\"{slug}\").",
                    manifesto.nome
                ),
            )
            .com_regra("C4-15.2.1"));
        }

        // Etapa 2: chaves obrigatórias presentes no cofre (lista somente nomes, nunca valores).
        let faltantes: Vec<String> = manifesto
            .chaves
            .iter()
            .filter(|c| c.obrigatoria && !chaves_presentes_cofre.iter().any(|p| p == &c.nome))
            .map(|c| c.nome.clone())
            .collect();
        if !faltantes.is_empty() {
            return Err(ErroC4::entidade_improcesavel(
                ERRO_APP_CHAVES_OBRIGATORIAS_FALTANTES,
                format!(
                    "Chaves obrigatórias ausentes no cofre: {}.",
                    faltantes.join(", ")
                ),
            )
            .com_regra("C4-15.2.2")
            .com_campo("chaves"));
        }

        // Etapa 3: pacotes de sistema via allowlist estática do ajudante (`C3-29.3.6`).
        let pedido_pacotes = if !manifesto.pacotes_sistema.is_empty() {
            validar_pacotes_allowlist(&manifesto.pacotes_sistema, allowlist_pacotes_ajudante)
                .map_err(|e| {
                    ErroC4::proibido(ERRO_AJUDANTE_PACOTE_NAO_PERMITIDO, e.mensagem)
                        .com_regra("C4-15.2.3")
                })?;
            let id_pkg = id_op_pacotes.unwrap_or("pkg-op").trim();
            if id_pkg.is_empty() || tem_controle_c0_c1(id_pkg) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_MANIFESTO_INVALIDO,
                    "id_op_pacotes inválido.",
                )
                .com_regra("C4-15.2.3"));
            }
            if solicitante_pessoa.trim().is_empty() || !eh_hex_minusculo_exato(desafio_n3_hash, 64)
            {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_NIVEL3_OBRIGATORIO,
                    "Instalação de pacotes exige solicitante e desafio Nível 3.",
                )
                .com_regra("C4-15.1"));
            }
            Some(RequisicaoAjudante {
                v: VERSAO_PROTOCOLO_AJUDANTE,
                id_operacao: id_pkg.to_owned(),
                origem_autorizacao: OrigemAutorizacaoAjudante::Nivel3Direto,
                convite_id: None,
                solicitante_pessoa: Some(solicitante_pessoa.to_owned()),
                desafio_n3_hash: Some(desafio_n3_hash.to_owned()),
                acao: AcaoAjudante::PacoteInstalarAllowlist {
                    pacotes: manifesto.pacotes_sistema.clone(),
                },
            })
        } else {
            None
        };

        // Etapa 5: pedido tipado `app_unidade_gerir` (zero shell, zero `.timer` paralela).
        let pedido_publicar = emitir_pedido_ajudante_app(
            id_op_publicar,
            slug,
            ModoAppUnidade::Publicar,
            Some(manifesto.recursos.memoria_max_mb),
            Some(manifesto.recursos.cpu_quota_pct),
            solicitante_pessoa,
            desafio_n3_hash,
        )?;

        Ok(Self {
            app_slug: slug.to_owned(),
            versao_alvo,
            versao_anterior_saudavel,
            estado: EstadoPublicacaoApp::Preparando,
            saude_caminho: manifesto.saude.caminho.clone(),
            timeout_saude_s: manifesto
                .saude
                .timeout_inicial_s
                .min(SAUDE_TIMEOUT_MAX_PUBLICACAO_S),
            memoria_max_mb: manifesto.recursos.memoria_max_mb,
            cpu_quota_pct: manifesto.recursos.cpu_quota_pct,
            pedido_pacotes,
            pedido_publicar,
            motivo_sanitizado: String::new(),
            cauda_log_sanitizada: String::new(),
        })
    }

    /// Valida o plano de staging para `v<N>` (`C4-15.2.4`): exclui `.git` e trancados `C5-07.3`
    /// e recusa symlinks que escapem da pasta do app ou travessias `..`.
    pub fn validar_plano_staging(
        &self,
        arquivos: &[EntradaArquivoStaging],
    ) -> Result<Vec<String>, ErroC4> {
        if self.estado != EstadoPublicacaoApp::Preparando {
            return Err(ErroC4::conflito(
                ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                "Staging só pode ser validado no estado preparando.",
            )
            .com_regra("C4-15.2.4"));
        }
        let mut aprovados = Vec::with_capacity(arquivos.len());
        for ent in arquivos {
            if ent.eh_symlink && ent.symlink_escapa_pasta {
                return Err(ErroC4::proibido(
                    ERRO_APP_STAGING_PROIBIDO,
                    format!(
                        "Symlink escapando da pasta do app recusado: \"{}\".",
                        ent.caminho_rel
                    ),
                )
                .com_regra("C4-15.2.4"));
            }
            if ent.caminho_rel.is_empty()
                || ent.caminho_rel.starts_with('/')
                || ent.caminho_rel.contains("..")
                || ent.caminho_rel.contains('\\')
                || ent.caminho_rel.contains("//")
                || ent.caminho_rel.contains('%')
                || contem_segmento_ponto(&ent.caminho_rel)
                || tem_controle_ou_m73(&ent.caminho_rel)
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_STAGING_PROIBIDO,
                    format!(
                        "Caminho inválido no staging do app: \"{}\".",
                        ent.caminho_rel
                    ),
                )
                .com_regra("C4-15.2.4"));
            }
            match classificar_caminho_relativo(&ent.caminho_rel) {
                Ok(ClassificacaoCaminho::OcultoGit | ClassificacaoCaminho::Trancado) => {
                    // Excluído automaticamente do staging imutável (`C4-15.2.4`).
                    continue;
                }
                Ok(ClassificacaoCaminho::Comum | ClassificacaoCaminho::ExecucaoAutomatica) => {
                    if !eh_caminho_proibido_publicado(&ent.caminho_rel) {
                        aprovados.push(ent.caminho_rel.clone());
                    }
                }
                Err(_) => {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_APP_STAGING_PROIBIDO,
                        format!(
                            "Caminho rejeitado pela classificação C5-07: \"{}\".",
                            ent.caminho_rel
                        ),
                    )
                    .com_regra("C4-15.2.4"));
                }
            }
        }
        Ok(aprovados)
    }

    /// Transita `preparando -> verificando_saude`.
    pub fn iniciar_verificacao_saude(&mut self) -> Result<(), ErroC4> {
        if self.estado != EstadoPublicacaoApp::Preparando {
            return Err(ErroC4::conflito(
                ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                "Transição para verificando_saude só é válida a partir de preparando.",
            )
            .com_regra("C4-15.2.6"));
        }
        self.estado = EstadoPublicacaoApp::VerificandoSaude;
        Ok(())
    }

    /// Avalia a sonda `/saude` com timeout rígido e executa transição para `alternando` (sucesso)
    /// ou rollback automático para a versão anterior saudável (`revertido` / `erro`, `C4-15.2.6/.7`).
    pub fn registrar_sonda_saude(
        &mut self,
        sonda: &ResultadoSondaSaude,
        redator: &RedatorSegredos,
        id_op_rollback: &str,
        solicitante_pessoa: &str,
        desafio_n3_hash: &str,
    ) -> Result<DecisaoPosSaude, ErroC4> {
        if self.estado != EstadoPublicacaoApp::VerificandoSaude {
            return Err(ErroC4::conflito(
                ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                "Sonda de saúde só pode ser registrada no estado verificando_saude.",
            )
            .com_regra("C4-15.2.6"));
        }

        let limite_ms = u64::from(self.timeout_saude_s).saturating_mul(1_000);
        let saudavel = !sonda.timeout_atingido
            && !sonda.processo_caiu
            && sonda.latencia_ms <= limite_ms
            && sonda.http_status == Some(200);

        if saudavel {
            self.estado = EstadoPublicacaoApp::Alternando;
            return Ok(DecisaoPosSaude::ProntoAlternar);
        }

        let motivo = if sonda.processo_caiu {
            "Processo do app encerrou inesperadamente durante a verificação de saúde."
        } else if sonda.timeout_atingido || sonda.latencia_ms > limite_ms {
            "Sonda /saude excedeu o timeout rígido de inicialização."
        } else {
            "Sonda /saude respondeu status HTTP diferente de 200."
        };
        self.aplicar_falha_ou_rollback(
            motivo,
            &sonda.cauda_log_bruta,
            redator,
            id_op_rollback,
            solicitante_pessoa,
            desafio_n3_hash,
        )
    }

    /// Aciona rollback automático diante de queda imediata durante `alternando` (`C4-15.2.7`).
    pub fn registrar_crash_imediato(
        &mut self,
        cauda_log_bruta: &str,
        redator: &RedatorSegredos,
        id_op_rollback: &str,
        solicitante_pessoa: &str,
        desafio_n3_hash: &str,
    ) -> Result<DecisaoPosSaude, ErroC4> {
        if !matches!(
            self.estado,
            EstadoPublicacaoApp::VerificandoSaude | EstadoPublicacaoApp::Alternando
        ) {
            return Err(ErroC4::conflito(
                ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                "Crash imediato só dispara rollback em verificando_saude ou alternando.",
            )
            .com_regra("C4-15.2.7"));
        }
        self.aplicar_falha_ou_rollback(
            "Queda imediata do processo após alternância; rollback automático acionado.",
            cauda_log_bruta,
            redator,
            id_op_rollback,
            solicitante_pessoa,
            desafio_n3_hash,
        )
    }

    /// Conclui a alternância atômica `atual -> v<N>` (`alternando -> publicado`) e calcula as até
    /// `3` versões mantidas em disco (`C4-15.2.7`).
    pub fn concluir_publicacao(
        &mut self,
        versoes_existentes: &[u64],
    ) -> Result<ResultadoPublicacaoOk, ErroC4> {
        if self.estado != EstadoPublicacaoApp::Alternando {
            return Err(ErroC4::conflito(
                ERRO_APP_PUBLICACAO_TRANSICAO_INVALIDA,
                "Publicação só pode concluir a partir do estado alternando.",
            )
            .com_regra("C4-15.2.7"));
        }
        self.estado = EstadoPublicacaoApp::Publicado;

        let mut todas: Vec<u64> = versoes_existentes.to_vec();
        if !todas.contains(&self.versao_alvo) {
            todas.push(self.versao_alvo);
        }
        todas.sort_unstable();
        todas.dedup();
        todas.reverse(); // mais novas primeiro

        let versoes_mantidas: Vec<u64> =
            todas.iter().copied().take(VERSOES_MANTIDAS_DISCO).collect();
        let versoes_remover: Vec<u64> =
            todas.iter().copied().skip(VERSOES_MANTIDAS_DISCO).collect();

        Ok(ResultadoPublicacaoOk {
            app_slug: self.app_slug.clone(),
            versao_ativa: self.versao_alvo,
            versoes_mantidas,
            versoes_remover,
            regenerar_instrucoes_fixas: true,
        })
    }

    fn aplicar_falha_ou_rollback(
        &mut self,
        motivo: &str,
        cauda_log_bruta: &str,
        redator: &RedatorSegredos,
        id_op_rollback: &str,
        solicitante_pessoa: &str,
        desafio_n3_hash: &str,
    ) -> Result<DecisaoPosSaude, ErroC4> {
        let redigida = redator.redigir(cauda_log_bruta);
        let cauda_cortada = cauda_utf8_bytes(&redigida.texto, MAX_CAUDA_LOG_PUBLICACAO_BYTES);
        self.motivo_sanitizado = motivo.to_owned();
        self.cauda_log_sanitizada = cauda_cortada.to_owned();

        if let Some(versao_ant) = self.versao_anterior_saudavel {
            let pedido_rollback = emitir_pedido_ajudante_app(
                id_op_rollback,
                &self.app_slug,
                ModoAppUnidade::Reiniciar,
                Some(self.memoria_max_mb),
                Some(self.cpu_quota_pct),
                solicitante_pessoa,
                desafio_n3_hash,
            )?;
            self.estado = EstadoPublicacaoApp::Revertido;
            Ok(DecisaoPosSaude::Revertido {
                versao_restaurada: versao_ant,
                pedido_ajudante_rollback: Box::new(pedido_rollback),
            })
        } else {
            self.estado = EstadoPublicacaoApp::Erro;
            Ok(DecisaoPosSaude::ErroPrimeiroDeploy)
        }
    }
}

/// Retorna a cauda UTF-8 de `texto` com no máximo `max_bytes` bytes (preservando os últimos
/// bytes sem quebrar fronteira de caractere UTF-8, zero fatiamento cru `&str[..N]`).
fn cauda_utf8_bytes(texto: &str, max_bytes: usize) -> &str {
    if texto.len() <= max_bytes {
        return texto;
    }
    let mut ini = texto.len() - max_bytes;
    while ini < texto.len() && !texto.is_char_boundary(ini) {
        ini += 1;
    }
    texto.get(ini..).unwrap_or("")
}

// ── C4-16: Despublicação (`parar`) e exclusão em 2 passos (`APP-46`, `W-62`) ────────────────

/// Plano seguro de parada do app (`POST /api/v1/apps/{slug}/parar`, `C4-16.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PlanoPararApp {
    pub app_slug: String,
    pub pedido_ajudante: RequisicaoAjudante,
    pub timers_suspender_c6: Vec<String>,
    pub canais_derrubar: Vec<String>,
    pub preserva_codigo_area: bool,
    pub preserva_pasta_dados: bool,
    pub preserva_chaves_cofre: bool,
}

/// Prepara o plano de despublicação temporária (`parar`), preservando integralmente código,
/// dados e chaves (`C4-16.1`).
pub fn preparar_parar_app(
    slug: &str,
    timers_c6_ids: &[String],
    id_operacao: &str,
    solicitante_pessoa: &str,
    desafio_n3_hash: &str,
    nivel3_validado: bool,
) -> Result<PlanoPararApp, ErroC4> {
    if !nivel3_validado {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Parar app exige confirmação Nível 3 administrativa.",
        )
        .com_regra("C4-16.1"));
    }
    let pedido = emitir_pedido_ajudante_app(
        id_operacao,
        slug,
        ModoAppUnidade::Parar,
        None,
        None,
        solicitante_pessoa,
        desafio_n3_hash,
    )?;
    Ok(PlanoPararApp {
        app_slug: slug.to_owned(),
        pedido_ajudante: pedido,
        timers_suspender_c6: timers_c6_ids.to_vec(),
        canais_derrubar: vec![format!("app:{slug}")],
        preserva_codigo_area: true,
        preserva_pasta_dados: true,
        preserva_chaves_cofre: true,
    })
}

/// Resumo de impacto apresentado ao administrador no passo 1 da exclusão (`C4-16.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ResumoImpactoExclusao {
    pub app_slug: String,
    pub desativa_servico: bool,
    pub timers_remover_c6_qtd: usize,
    pub desativa_rotas: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retencao_dados_dias: Option<u32>,
    pub remove_dados_e_chaves: bool,
    pub codigo_area_preservado: bool,
}

/// Registro persistível da confirmação do passo 1 — guarda **exclusivamente** `SHA-256` do código
/// e o `SHA-256` do desafio Nível 3 usado no passo 1 para impedir reuso no passo 2
/// (`apps_despublicacao_confirmacoes`, `C4-16.2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroConfirmacaoDespublicacao {
    pub codigo_hash_sha256: String,
    pub app_slug: String,
    pub ator_pessoa: String,
    pub apagar_dados: bool,
    pub resumo_impacto: ResumoImpactoExclusao,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(default)]
    pub consumido_em: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desafio_n3_hash_passo1: Option<String>,
}

impl RegistroConfirmacaoDespublicacao {
    /// Vincula o hash SHA-256 do desafio Nível 3 validado no passo 1 para impedir seu reuso
    /// no passo 2 (`C4-16.2`).
    pub fn vincular_desafio_n3_passo1(
        &mut self,
        desafio_n3_hash_passo1: &str,
    ) -> Result<(), ErroC4> {
        if !eh_hex_minusculo_exato(desafio_n3_hash_passo1, 64) {
            return Err(ErroC4::proibido(
                ERRO_ACESSO_NIVEL3_OBRIGATORIO,
                "desafio_n3_hash_passo1 deve conter 64 caracteres hexadecimais minúsculos.",
            )
            .com_regra("C4-16.2"));
        }
        self.desafio_n3_hash_passo1 = Some(desafio_n3_hash_passo1.to_owned());
        Ok(())
    }
}

impl fmt::Debug for RegistroConfirmacaoDespublicacao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistroConfirmacaoDespublicacao")
            .field("codigo_hash_sha256", &self.codigo_hash_sha256)
            .field("app_slug", &self.app_slug)
            .field("ator_pessoa", &self.ator_pessoa)
            .field("apagar_dados", &self.apagar_dados)
            .field("resumo_impacto", &self.resumo_impacto)
            .field("criado_em", &self.criado_em)
            .field("expira_em", &self.expira_em)
            .field("consumido_em", &self.consumido_em)
            .field(
                "desafio_n3_hash_passo1",
                &self.desafio_n3_hash_passo1.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Retorno do passo 1 (`POST /api/v1/apps/{slug}/apagar/preparar`), mantendo o código claro em
/// [`SegredoZeroizado`] com `Debug` `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmacaoDespublicacaoEmitida {
    pub codigo_claro: SegredoZeroizado,
    pub registro: RegistroConfirmacaoDespublicacao,
}

impl fmt::Debug for ConfirmacaoDespublicacaoEmitida {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmacaoDespublicacaoEmitida")
            .field("codigo_claro", &"[REDACTED]")
            .field("registro", &self.registro)
            .finish()
    }
}

/// Entrada do passo 2 (`DELETE /api/v1/apps/{slug}`, `C4-16.2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RequisicaoConfirmarExclusao {
    pub confirmacao_codigo: String,
    pub confirmar_slug: String,
    pub apagar_dados: bool,
    #[serde(default)]
    pub confirmar_apagar_dados: bool,
    pub nivel3_validado: bool,
    pub desafio_n3_hash: String,
}

impl fmt::Debug for RequisicaoConfirmarExclusao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequisicaoConfirmarExclusao")
            .field("confirmacao_codigo", &"[REDACTED]")
            .field("confirmar_slug", &self.confirmar_slug)
            .field("apagar_dados", &self.apagar_dados)
            .field("confirmar_apagar_dados", &self.confirmar_apagar_dados)
            .field("nivel3_validado", &self.nivel3_validado)
            .field("desafio_n3_hash", &"[REDACTED]")
            .finish()
    }
}

/// Etapas ordenadas da execução segura de exclusão: desativa serviço + timers + rotas **antes**
/// de arquivar ou remover dados (`C4-16.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtapaExclusaoApp {
    DesativarRotasEDerrubarSessoes,
    DesativarServicoAjudante,
    RemoverTimersCaderno6,
    ArquivarOuRemoverDadosEChaves,
}

/// Plano determinístico retornado pelo passo 2 após validação atômica da confirmação (`C4-16.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PlanoExclusaoApp {
    pub app_slug: String,
    pub ordem_etapas: Vec<EtapaExclusaoApp>,
    pub pedido_ajudante: RequisicaoAjudante,
    pub canais_derrubar: Vec<String>,
    pub remover_timers_c6: bool,
    pub remover_dados_e_chaves: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dados_retidos_ate: Option<i64>,
    pub codigo_area_preservado: bool,
}

/// Passo 1 da exclusão em 2 passos (`C4-16.2`): gera código descartável CSPRNG (`128 bits`) com
/// TTL de `15 min` armazenado exclusivamente como `SHA-256` e vinculado a `(slug, apagar_dados, ator)`.
pub fn preparar_exclusao_app(
    slug: &str,
    ator_pessoa: &str,
    apagar_dados: bool,
    timers_ativos_qtd: usize,
    nivel3_validado: bool,
    agora_unix_s: i64,
) -> Result<ConfirmacaoDespublicacaoEmitida, ErroC4> {
    if !nivel3_validado {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Preparar exclusão de app exige Nível 3 administrativo.",
        )
        .com_regra("C4-16.2"));
    }
    if !validar_slug_com_max(slug, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Slug de app inválido.",
        )
        .com_regra("C4-16.2"));
    }
    if ator_pessoa.trim().is_empty() || tem_controle_ou_m73(ator_pessoa) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Identificador do ator inválido.",
        )
        .com_regra("C4-16.2"));
    }

    let mut entropia = [0u8; DESPUBLICACAO_CODIGO_BYTES];
    getrandom::fill(&mut entropia).map_err(|_| {
        ErroC4::erro_interno(
            ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
            "Falha ao obter entropia CSPRNG para código de confirmação.",
        )
        .com_regra("C4-16.2")
    })?;
    let codigo_str = codificar_hex(&entropia);
    zerar_array_anti_dse(&mut entropia);

    let codigo_hash_sha256 = sha256_hex(codigo_str.as_bytes());
    let expira_em = agora_unix_s.saturating_add(DESPUBLICACAO_CONFIRMACAO_TTL_S);

    let resumo_impacto = ResumoImpactoExclusao {
        app_slug: slug.to_owned(),
        desativa_servico: true,
        timers_remover_c6_qtd: timers_ativos_qtd,
        desativa_rotas: true,
        retencao_dados_dias: if apagar_dados { None } else { Some(30) },
        remove_dados_e_chaves: apagar_dados,
        codigo_area_preservado: true,
    };

    Ok(ConfirmacaoDespublicacaoEmitida {
        codigo_claro: SegredoZeroizado::novo(codigo_str),
        registro: RegistroConfirmacaoDespublicacao {
            codigo_hash_sha256,
            app_slug: slug.to_owned(),
            ator_pessoa: ator_pessoa.to_owned(),
            apagar_dados,
            resumo_impacto,
            criado_em: agora_unix_s,
            expira_em,
            consumido_em: None,
            desafio_n3_hash_passo1: None,
        },
    })
}

/// Passo 1 da exclusão em 2 passos vinculando explicitamente o hash SHA-256 do desafio Nível 3
/// do passo 1 para rejeitar seu reuso no passo 2 (`C4-16.2`).
pub fn preparar_exclusao_app_com_desafio_n3(
    slug: &str,
    ator_pessoa: &str,
    apagar_dados: bool,
    timers_ativos_qtd: usize,
    nivel3_validado: bool,
    desafio_n3_hash_passo1: &str,
    agora_unix_s: i64,
) -> Result<ConfirmacaoDespublicacaoEmitida, ErroC4> {
    if !eh_hex_minusculo_exato(desafio_n3_hash_passo1, 64) {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Preparar exclusão exige hash SHA-256 válido do desafio Nível 3 do passo 1.",
        )
        .com_regra("C4-16.2"));
    }
    let mut emitida = preparar_exclusao_app(
        slug,
        ator_pessoa,
        apagar_dados,
        timers_ativos_qtd,
        nivel3_validado,
        agora_unix_s,
    )?;
    emitida
        .registro
        .vincular_desafio_n3_passo1(desafio_n3_hash_passo1)?;
    Ok(emitida)
}

/// Passo 2 da exclusão em 2 passos (`C4-16.2`): exige novo Nível 3, código exato em tempo constante,
/// relógio fail-closed (TTL `<= 900 s`), correspondência exata de `(slug, ator, apagar_dados)` e
/// `confirmar_apagar_dados == true` quando destrutivo; desativa serviço + timers + rotas antes
/// de remover ou arquivar dados e preserva o código na área.
pub fn confirmar_exclusao_app(
    registro: &mut RegistroConfirmacaoDespublicacao,
    slug_rota: &str,
    ator_pessoa: &str,
    req: &RequisicaoConfirmarExclusao,
    id_operacao: &str,
    agora_unix_s: i64,
) -> Result<PlanoExclusaoApp, ErroC4> {
    if !req.nivel3_validado || !eh_hex_minusculo_exato(&req.desafio_n3_hash, 64) {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Confirmação de exclusão exige novo desafio Nível 3 administrativo.",
        )
        .com_regra("C4-16.2"));
    }
    if let Some(ref hash_passo1) = registro.desafio_n3_hash_passo1
        && (!eh_hex_minusculo_exato(hash_passo1, 64)
            || igual_tempo_constante(req.desafio_n3_hash.as_bytes(), hash_passo1.as_bytes()))
    {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "desafio_n3_hash do passo 2 não pode reutilizar o desafio Nível 3 do passo 1.",
        )
        .com_regra("C4-16.2"));
    }
    let hash_fornecido_n3_check = sha256_hex(req.confirmacao_codigo.as_bytes());
    if igual_tempo_constante(
        req.desafio_n3_hash.as_bytes(),
        registro.codigo_hash_sha256.as_bytes(),
    ) || igual_tempo_constante(
        req.desafio_n3_hash.as_bytes(),
        hash_fornecido_n3_check.as_bytes(),
    ) {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "desafio_n3_hash deve ser um desafio Nível 3 independente e distinto do código do passo 1.",
        )
        .com_regra("C4-16.2"));
    }
    if registro.consumido_em.is_some() {
        return Err(ErroC4::conflito(
            ERRO_APP_CONFIRMACAO_REUTILIZADA,
            "Código de confirmação já foi consumido.",
        )
        .com_regra("C4-16.2"));
    }

    // Relógio fail-closed: recuo de relógio ou janela inválida expira/recusa.
    let ttl_reg = registro.expira_em.saturating_sub(registro.criado_em);
    if registro.expira_em <= registro.criado_em
        || ttl_reg > DESPUBLICACAO_CONFIRMACAO_TTL_S
        || agora_unix_s < registro.criado_em
        || agora_unix_s >= registro.expira_em
    {
        return Err(ErroC4::nova(
            410,
            ERRO_APP_CONFIRMACAO_EXPIRADA,
            "Código de confirmação expirado ou fora da janela temporal válida.",
            false,
            Some("C4-16.2"),
        ));
    }

    if registro.app_slug != slug_rota || req.confirmar_slug != slug_rota {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Slug de confirmação não corresponde ao app solicitado.",
        )
        .com_regra("C4-16.2"));
    }
    if registro.ator_pessoa != ator_pessoa {
        return Err(ErroC4::proibido(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Código de confirmação pertence a outro administrador.",
        )
        .com_regra("C4-16.2"));
    }
    if registro.apagar_dados != req.apagar_dados {
        return Err(ErroC4::conflito(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Flag apagar_dados diverge do preparado no passo 1.",
        )
        .com_regra("C4-16.2"));
    }
    if req.apagar_dados && !req.confirmar_apagar_dados {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Exclusão destrutiva exige confirmar_apagar_dados: true.",
        )
        .com_regra("C4-16.2"));
    }

    let hash_fornecido = sha256_hex(req.confirmacao_codigo.as_bytes());
    if !eh_hex_minusculo_exato(&registro.codigo_hash_sha256, 64)
        || !igual_tempo_constante(
            hash_fornecido.as_bytes(),
            registro.codigo_hash_sha256.as_bytes(),
        )
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CONFIRMACAO_INVALIDA,
            "Código de confirmação incorreto.",
        )
        .com_regra("C4-16.2"));
    }

    let modo_ajudante = if req.apagar_dados {
        ModoAppUnidade::Remover
    } else {
        ModoAppUnidade::Parar
    };
    let pedido_ajudante = emitir_pedido_ajudante_app(
        id_operacao,
        slug_rota,
        modo_ajudante,
        None,
        None,
        ator_pessoa,
        &req.desafio_n3_hash,
    )?;

    // Consumo atômico (uso único).
    registro.consumido_em = Some(agora_unix_s);

    Ok(PlanoExclusaoApp {
        app_slug: slug_rota.to_owned(),
        ordem_etapas: vec![
            EtapaExclusaoApp::DesativarRotasEDerrubarSessoes,
            EtapaExclusaoApp::DesativarServicoAjudante,
            EtapaExclusaoApp::RemoverTimersCaderno6,
            EtapaExclusaoApp::ArquivarOuRemoverDadosEChaves,
        ],
        pedido_ajudante,
        canais_derrubar: vec![format!("app:{slug_rota}")],
        remover_timers_c6: true,
        remover_dados_e_chaves: req.apagar_dados,
        dados_retidos_ate: if req.apagar_dados {
            None
        } else {
            Some(agora_unix_s.saturating_add(RETENCAO_DADOS_DESPUBLICADO_S))
        },
        codigo_area_preservado: true,
    })
}

// ── C4-17: Chaves de app no cofre HKDF-R13 (`APP-47`, `C5-41`) ──────────────────────────────

/// Valida nome de chave de app (`^[A-Z0-9_]{1,64}$`, recusando prefixo reservado `NUCLEO_`, `C4-17`).
pub fn validar_nome_chave_app(nome: &str) -> Result<(), ErroC4> {
    let bytes = nome.as_bytes();
    let ok = (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        && !nome.starts_with("NUCLEO_");
    if !ok {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CHAVE_NAO_DECLARADA,
            format!("Nome de chave inválido ou reservado (^[A-Z0-9_]{{1,64}}$): \"{nome}\"."),
        )
        .com_regra("C4-17.3"));
    }
    Ok(())
}

/// Deriva o escopo HKDF-R13 canônico do cofre para o app (`app:<slug>`, `C4-17.1`).
pub fn escopo_cofre_app(slug: &str) -> Result<EscopoCofre, ErroC4> {
    if !validar_slug_com_max(slug, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            "Slug de app inválido para derivação de escopo HKDF-R13.",
        )
        .com_regra("C4-17.1"));
    }
    Ok(EscopoCofre::Personalizado {
        escopo: "app".to_owned(),
        id: slug.to_owned(),
    })
}

/// Rótulo textual do escopo HKDF-R13 (`app:<slug>`).
pub fn rotulo_escopo_app(slug: &str) -> Result<String, ErroC4> {
    if !validar_slug_com_max(slug, 32) {
        return Err(
            ErroC4::entrada_invalida(ERRO_APP_MANIFESTO_INVALIDO, "Slug de app inválido.")
                .com_regra("C4-17.1"),
        );
    }
    Ok(format!("app:{slug}"))
}

/// Mascara o valor de uma chave expondo no máximo o sufixo seguro (`****` + até 4 caracteres
/// finais quando o valor tem `>= 8` caracteres, sem nunca fatiar `&str` por índice de byte).
pub fn mascarar_sufixo_chave(valor: &str) -> String {
    let chars: Vec<char> = valor.chars().collect();
    if chars.len() < 8 {
        return "****".to_owned();
    }
    let sufixo: String = chars[chars.len() - 4..].iter().collect();
    format!("****{sufixo}")
}

/// Projeção segura para `GET /api/v1/apps/{slug}/chaves` — zero valores em claro (`C4-17.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MetadadosChaveAppPublica {
    pub nome: String,
    pub obrigatoria: bool,
    pub descricao: String,
    pub configurada: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sufixo_mascarado: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotacionada_em: Option<i64>,
}

/// Resultado da cifragem controlada de uma chave de app em formato `v2:` (`C4-17.1/.3`).
#[derive(Clone, PartialEq, Eq)]
pub struct ChaveAppCifrada {
    pub app_slug: String,
    pub escopo_hkdf: String,
    pub nome: String,
    pub valor_cifrado_v2: String,
    pub sufixo_mascarado: String,
    pub disparar_republicacao_se_no_ar: bool,
}

impl fmt::Debug for ChaveAppCifrada {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaveAppCifrada")
            .field("app_slug", &self.app_slug)
            .field("escopo_hkdf", &self.escopo_hkdf)
            .field("nome", &self.nome)
            .field("valor_cifrado_v2", &"[REDACTED]")
            .field("sufixo_mascarado", &self.sufixo_mascarado)
            .field(
                "disparar_republicacao_se_no_ar",
                &self.disparar_republicacao_se_no_ar,
            )
            .finish()
    }
}

/// Guarda RAII que assegura a zeragem anti-DSE de `SegredoZeroizado` em todos os caminhos de
/// retorno (sucesso ou erro via `?`) (`C4-39.5`).
struct GuardaZerarSegredo<'a>(&'a mut SegredoZeroizado);

impl Drop for GuardaZerarSegredo<'_> {
    fn drop(&mut self) {
        self.0.zerar_agora();
    }
}

/// Valida e cifra uma chave declarada em `manifesto.chaves` no cofre HKDF-R13 (`app:<slug>`),
/// exigindo Nível 3 + tela segura (`CM-43.2`), valor de linha única `1..=8.192` bytes e zerando
/// o buffer sensível imediatamente em qualquer caminho de retorno (`C4-17.1/.3`, `C4-39.5`).
#[allow(clippy::too_many_arguments)]
pub fn cifrar_chave_app(
    cofre: &Cofre,
    slug: &str,
    nome: &str,
    valor: &mut SegredoZeroizado,
    chaves_declaradas: &[ChaveDeclaradaApp],
    nivel3_validado: bool,
    tela_segura: bool,
    app_no_ar: bool,
) -> Result<ChaveAppCifrada, ErroC4> {
    let valor = GuardaZerarSegredo(valor);

    if !nivel3_validado {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Gravar ou remover chave de app exige Nível 3 administrativo.",
        )
        .com_regra("C4-17.3"));
    }
    if !tela_segura {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_TELA_SEGURA_OBRIGATORIA,
            "Gravar chave de app exige tela segura (CM-43.2).",
        )
        .com_regra("C4-17.3"));
    }
    validar_nome_chave_app(nome)?;
    if !chaves_declaradas.iter().any(|c| c.nome == nome) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CHAVE_NAO_DECLARADA,
            format!("Chave \"{nome}\" não declarada em manifesto.chaves."),
        )
        .com_regra("C4-17.3"));
    }

    let claro = valor.0.expor();
    if valor.0.is_empty()
        || valor.0.len() > CHAVE_VALOR_MAX_BYTES
        || claro.is_empty()
        || claro.contains('\0')
        || claro.contains('\r')
        || claro.contains('\n')
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CHAVE_VALOR_INVALIDO,
            format!(
                "Valor da chave deve ser linha única UTF-8 entre 1 e {CHAVE_VALOR_MAX_BYTES} bytes."
            ),
        )
        .com_regra("C4-17.3"));
    }

    let escopo = escopo_cofre_app(slug)?;
    let escopo_hkdf = rotulo_escopo_app(slug)?;
    let sufixo_mascarado = mascarar_sufixo_chave(claro);
    let cifrado = cofre.cifrar_no_escopo(&escopo, claro).map_err(|e| {
        ErroC4::indisponivel(ERRO_APP_CHAVE_VALOR_INVALIDO, e.mensagem).com_regra("C4-17.1")
    });
    // Zera o segredo em claro imediatamente após a operação de cifragem (também garantido no Drop).
    drop(valor);

    let valor_cifrado_v2 = cifrado?;
    Ok(ChaveAppCifrada {
        app_slug: slug.to_owned(),
        escopo_hkdf,
        nome: nome.to_owned(),
        valor_cifrado_v2,
        sufixo_mascarado,
        disparar_republicacao_se_no_ar: app_no_ar,
    })
}

/// Monta a lista pública segura de chaves (`GET /api/v1/apps/{slug}/chaves`, zero valores claros).
pub fn listar_metadados_chaves_app(
    chaves_declaradas: &[ChaveDeclaradaApp],
    configuradas: &BTreeMap<String, (String, i64)>,
) -> Vec<MetadadosChaveAppPublica> {
    chaves_declaradas
        .iter()
        .map(|decl| match configuradas.get(&decl.nome) {
            Some((sufixo, rotacionada_em)) => MetadadosChaveAppPublica {
                nome: decl.nome.clone(),
                obrigatoria: decl.obrigatoria,
                descricao: decl.descricao.clone(),
                configurada: true,
                sufixo_mascarado: Some(sufixo.clone()),
                rotacionada_em: Some(*rotacionada_em),
            },
            None => MetadadosChaveAppPublica {
                nome: decl.nome.clone(),
                obrigatoria: decl.obrigatoria,
                descricao: decl.descricao.clone(),
                configurada: false,
                sufixo_mascarado: None,
                rotacionada_em: None,
            },
        })
        .collect()
}

// ── C4-18: Tarefas periódicas de app delegadas ao Agendador Unificado (`CADERNO-6`) ─────────

/// Item sincronizado para `agenda_itens` (`tipo = 'app_timer'`) + `agenda_scripts` do `CADERNO-6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct TimerAppAgendaC6 {
    pub id: String,
    pub item_id_c6: String,
    pub app_slug: String,
    pub tipo_agenda: String,
    pub autoridade: String,
    pub titulo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cron: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intervalo_min: Option<u32>,
    pub comando_argv: Vec<String>,
    pub modo_exec: String,
    pub teto_min: u16,
    pub politica_misfire: String,
    pub concorrencia: String,
    pub entrada_script_c6: EntradaScriptC6,
    pub hash_exec_sha256: String,
    pub desafio_n3_hash: String,
    pub aprov_selo_hmac: String,
}

/// Plano atômico de sincronização dos timers do app com o `CADERNO-6` (zero `.timer` systemd).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PlanoSincronizacaoTimersC6 {
    pub app_slug: String,
    pub criar_ou_atualizar: Vec<TimerAppAgendaC6>,
    pub remover_ids: Vec<String>,
    pub gera_systemd_timer: bool,
}

/// Projeção somente leitura de um timer em `GET /api/v1/apps/{slug}/tarefas` (`C4-18.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RegistroAgendaC6Timer {
    pub id: String,
    pub app_slug: String,
    pub tipo_agenda: String,
    pub titulo: String,
    pub ligada: bool,
    pub teto_min: u16,
    #[serde(default)]
    pub ultima_execucao_em: Option<i64>,
    #[serde(default)]
    pub ultimo_estado: Option<String>,
}

/// Valida `manifesto.tarefas_periodicas` (`<= 10` ativos/app, `timeout_min` em `1..=60 min`) e
/// gera o plano determinístico de delegação ao agendador unificado do `CADERNO-6` (`C4-18`),
/// selando cada `app_timer` via `EntradaScriptC6` + `hash_exec_sha256_c6` + `selo_hmac_c6`
/// compatível diretamente com `nucleo_agenda::c6::execucao::verificar_selo_c6`.
#[allow(clippy::too_many_arguments)]
pub fn planejar_sincronizacao_timers_app(
    app_slug: &str,
    aprovador_pessoa: &str,
    area_id: Option<&str>,
    chaves_refs_app: &[String],
    tarefas: &[TarefaPeriodicaApp],
    timers_atuais_c6_ids: &[String],
    desafio_n3_hash: &str,
    chave_aprovacao: &ChaveAprovacao,
) -> Result<PlanoSincronizacaoTimersC6, ErroC4> {
    if !validar_slug_com_max(app_slug, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            "Slug de app inválido para sincronização de timers.",
        )
        .com_regra("C4-18.2"));
    }
    if aprovador_pessoa.trim().is_empty() || tem_controle_ou_m73(aprovador_pessoa) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            "Pessoa aprovadora inválida para sincronização de app_timer.",
        )
        .com_regra("C4-18.3"));
    }
    if let Some(area) = area_id
        && (area.trim().is_empty() || tem_controle_ou_m73(area))
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANIFESTO_INVALIDO,
            "area_id inválido para sincronização de app_timer.",
        )
        .com_regra("C4-18.3"));
    }
    if !eh_hex_minusculo_exato(desafio_n3_hash, 64) {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Sincronização de app_timer exige desafio Nível 3 válido.",
        )
        .com_regra("C4-18.3"));
    }
    if tarefas.len() > MAX_TAREFAS_PERIODICAS_APP {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_APP_LIMITE_TAREFAS,
            format!("App excede o teto de {MAX_TAREFAS_PERIODICAS_APP} tarefas periódicas ativas."),
        )
        .com_regra("C4-18.2"));
    }

    let mut vistos = Vec::with_capacity(tarefas.len());
    let mut vistos_c6 = Vec::with_capacity(tarefas.len());
    let mut criar_ou_atualizar = Vec::with_capacity(tarefas.len());

    for t in tarefas {
        if t.id.is_empty()
            || t.id.len() > 32
            || vistos.iter().any(|v: &String| v == &t.id)
            || !t
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            || !t
                .id
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                format!(
                    "ID de tarefa periódica inválido ou duplicado: \"{}\".",
                    t.id
                ),
            )
            .com_regra("C4-18.2"));
        }
        if !(TAREFA_TIMEOUT_MIN..=TAREFA_TIMEOUT_MAX_MIN).contains(&t.timeout_min) {
            return Err(ErroC4::entidade_improcesavel(
                ERRO_APP_LIMITE_TAREFAS,
                format!(
                    "timeout_min deve estar entre {TAREFA_TIMEOUT_MIN} e {TAREFA_TIMEOUT_MAX_MIN} minutos."
                ),
            )
            .com_regra("C4-18.2"));
        }
        match (&t.cron, t.intervalo_min) {
            (Some(c), None) if cron_valido(c) => {}
            (None, Some(iv)) if (TAREFA_INTERVALO_MIN..=TAREFA_INTERVALO_MAX).contains(&iv) => {}
            _ => {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_MANIFESTO_INVALIDO,
                    format!(
                        "Agendamento (cron/intervalo_min) inválido na tarefa \"{}\".",
                        t.id
                    ),
                )
                .com_regra("C4-18.2"));
            }
        }
        if t.comando.is_empty()
            || t.comando.len() > 32
            || t.comando
                .iter()
                .any(|a| a.is_empty() || a.contains('\0') || tem_controle_c0_c1(a))
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                format!("Comando argv inválido na tarefa \"{}\".", t.id),
            )
            .com_regra("C4-18.2"));
        }
        let tit_chars = t.titulo.chars().count();
        if t.titulo.trim().is_empty() || tit_chars > 80 || tem_controle_ou_m73(&t.titulo) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                format!("Título inválido na tarefa \"{}\".", t.id),
            )
            .com_regra("C4-18.2"));
        }

        let Some((executavel, args_slice)) = t.comando.split_first() else {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                format!("Comando argv vazio na tarefa \"{}\".", t.id),
            )
            .com_regra("C4-18.2"));
        };
        let item_id_c6 = format!("app_timer:{app_slug}:{}", t.id);
        let entrada_script_c6 = EntradaScriptC6 {
            item_id: item_id_c6.clone(),
            pessoa: aprovador_pessoa.to_owned(),
            area_id: area_id.map(str::to_owned),
            no_id: None,
            modo_exec: ModoExecScript::Argv,
            executavel: executavel.clone(),
            args: args_slice.to_vec(),
            comando_shell: String::new(),
            cwd_rel: String::new(),
            env_nao_secreto: BTreeMap::new(),
            chaves_refs: chaves_refs_app.to_vec(),
        };
        entrada_script_c6.validar().map_err(|e| {
            ErroC4::entrada_invalida(
                ERRO_APP_MANIFESTO_INVALIDO,
                format!(
                    "Especificação C6 inválida para tarefa \"{}\": {}",
                    t.id, e.mensagem
                ),
            )
            .com_regra("C4-18.2")
        })?;

        let hash_exec_sha256 = hash_exec_sha256_c6(&entrada_script_c6);
        let aprov_selo_hmac = selo_hmac_c6(chave_aprovacao, &hash_exec_sha256).map_err(|e| {
            ErroC4::proibido(
                ERRO_ACESSO_NIVEL3_OBRIGATORIO,
                format!(
                    "Falha ao emitir selo C6 para tarefa \"{}\": {}",
                    t.id, e.mensagem
                ),
            )
            .com_regra("C4-18.3")
        })?;

        vistos.push(t.id.clone());
        vistos_c6.push(item_id_c6.clone());

        criar_ou_atualizar.push(TimerAppAgendaC6 {
            id: t.id.clone(),
            item_id_c6,
            app_slug: app_slug.to_owned(),
            tipo_agenda: "app_timer".to_owned(),
            autoridade: "app".to_owned(),
            titulo: t.titulo.clone(),
            cron: t.cron.clone(),
            intervalo_min: t.intervalo_min,
            comando_argv: t.comando.clone(),
            modo_exec: "argv".to_owned(),
            teto_min: t.timeout_min,
            politica_misfire: if t.recuperar_perdida {
                "executar_uma_vez".to_owned()
            } else {
                "pular".to_owned()
            },
            concorrencia: "pular_se_rodando".to_owned(),
            entrada_script_c6,
            hash_exec_sha256,
            desafio_n3_hash: desafio_n3_hash.to_owned(),
            aprov_selo_hmac,
        });
    }

    let remover_ids: Vec<String> = timers_atuais_c6_ids
        .iter()
        .filter(|ant| {
            !vistos.iter().any(|novo| novo == *ant) && !vistos_c6.iter().any(|novo| novo == *ant)
        })
        .cloned()
        .collect();

    Ok(PlanoSincronizacaoTimersC6 {
        app_slug: app_slug.to_owned(),
        criar_ou_atualizar,
        remover_ids,
        gera_systemd_timer: false,
    })
}

/// Projeção filtrada somente leitura de `GET /api/v1/apps/{slug}/tarefas` (`C4-18.4`).
pub fn projetar_tarefas_app_somente_leitura(
    app_slug: &str,
    registros_c6: &[RegistroAgendaC6Timer],
) -> Vec<RegistroAgendaC6Timer> {
    registros_c6
        .iter()
        .filter(|r| r.tipo_agenda == "app_timer" && r.app_slug == app_slug)
        .cloned()
        .collect()
}

// ── C4-19: Atalhos (`APP-05`), Cadastro manual (`APP-55`), Pasta estática (`APP-56`) e Fixados (`APP-02`) ──

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtalhoApp {
    PaginaEstatica,
    UrlExterna,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct EntradaAtalhoApp {
    pub nome: String,
    #[serde(default)]
    pub descricao: String,
    pub tipo: TipoAtalhoApp,
    pub destino: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AtalhoAppValidado {
    pub nome: String,
    pub descricao: String,
    pub tipo: TipoAtalhoApp,
    pub destino_normalizado: String,
}

/// Valida criação ou atualização de atalho (`APP-05`, `C4-19.1`):
/// - teto de `100` atalhos por instalação (permite `ON CONFLICT DO UPDATE` na 100ª linha);
/// - `url_externa`: exige `https://`, porta padrão `443`, zero `userinfo` (`@`), zero IP literal,
///   guarda SSRF `R12` (inclusive `::ffff:0:0/96`), sem colisão com domínios do núcleo.
/// - `pagina_estatica`: caminho relativo seguro sem `..`, `\`, `.git` ou `C5-07` trancados.
pub fn validar_atalho_app(
    entrada: &EntradaAtalhoApp,
    total_atalhos_existentes: usize,
    atualizando_existente: bool,
    dominios_nucleo: &DominiosHospedagemValidados,
    ips_resolvidos_se_externo: Option<&[IpAddr]>,
) -> Result<AtalhoAppValidado, ErroC4> {
    if !atualizando_existente && total_atalhos_existentes >= MAX_ATALHOS_INSTALACAO {
        return Err(ErroC4::entidade_improcesavel(
            ERRO_APP_LIMITE_ATALHOS,
            format!("Limite de {MAX_ATALHOS_INSTALACAO} atalhos por instalação atingido."),
        )
        .com_regra("C4-19.1"));
    }

    let nome_trim = entrada.nome.trim();
    let nome_chars = nome_trim.chars().count();
    if nome_trim.is_empty() || nome_chars > 60 || tem_controle_ou_m73(nome_trim) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ATALHO_INVALIDO,
            "Nome do atalho deve ter entre 1 e 60 caracteres válidos.",
        )
        .com_regra("C4-19.1"));
    }

    let desc_chars = entrada.descricao.chars().count();
    if desc_chars > 240 || tem_controle_ou_m73(&entrada.descricao) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ATALHO_INVALIDO,
            "Descrição do atalho deve ter até 240 caracteres válidos.",
        )
        .com_regra("C4-19.1"));
    }

    let destino_trim = entrada.destino.trim();
    if destino_trim.is_empty() || destino_trim.len() > 1_024 || tem_controle_ou_m73(destino_trim) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ATALHO_INVALIDO,
            "Destino do atalho inválido ou excede 1024 bytes.",
        )
        .com_regra("C4-19.1"));
    }

    let destino_normalizado = match entrada.tipo {
        TipoAtalhoApp::UrlExterna => {
            let validada = validar_url_sintaxe(destino_trim).map_err(|e| {
                ErroC4::entrada_invalida(ERRO_APP_ATALHO_INVALIDO, e.mensagem).com_regra("C4-19.1")
            })?;
            if validada.esquema != EsquemaHttp::Https {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_ATALHO_INVALIDO,
                    "Atalho externo exige estritamente esquema https://.",
                )
                .com_regra("C4-19.1"));
            }
            if validada.porta != 443 {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_ATALHO_INVALIDO,
                    "Atalho externo não permite porta não padrão (apenas 443).",
                )
                .com_regra("C4-19.1"));
            }
            if validada.host.parse::<IpAddr>().is_ok()
                || validada
                    .host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .is_ok()
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_ATALHO_INVALIDO,
                    "Atalho externo recusa endereço IP literal.",
                )
                .com_regra("C4-19.1"));
            }
            if host_interno(&validada.host) || eh_dominio_local_ou_especial(&validada.host) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_ATALHO_INVALIDO,
                    "Atalho externo recusa domínio interno ou reservado (R12).",
                )
                .com_regra("C4-19.1"));
            }
            // Não pode apontar para portal, apps ou publicados do próprio núcleo.
            let mut internos = vec![
                dominios_nucleo.dominio_portal.as_str(),
                dominios_nucleo.dominio_apps.as_str(),
            ];
            if let Some(dp) = dominios_nucleo.dominio_publicados.as_deref() {
                internos.push(dp);
            }
            for interno in internos {
                if dominios_colidem_ou_mesmo_etld(&validada.host, interno).unwrap_or(true) {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_APP_ATALHO_INVALIDO,
                        "Atalho externo não pode apontar para domínio interno do núcleo.",
                    )
                    .com_regra("C4-19.1"));
                }
            }
            if let Some(ips) = ips_resolvidos_se_externo
                && (ips.is_empty() || ips.iter().any(|&ip| ip_proibido_dominio_proprio(ip)))
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_ATALHO_INVALIDO,
                    "Atalho externo bloqueado pela guarda SSRF R12 (IP privado/mapeado).",
                )
                .com_regra("C4-19.1"));
            }
            validada.url.as_str().to_owned()
        }
        TipoAtalhoApp::PaginaEstatica => {
            if destino_trim.starts_with('/')
                || destino_trim.contains("..")
                || destino_trim.contains('\\')
                || destino_trim.contains("//")
                || destino_trim.contains('%')
                || contem_segmento_ponto(destino_trim)
                || eh_caminho_proibido_publicado(destino_trim)
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_ATALHO_INVALIDO,
                    "Caminho de página estática inválido ou proibido (C5-07).",
                )
                .com_regra("C4-19.1"));
            }
            match classificar_caminho_relativo(destino_trim) {
                Ok(ClassificacaoCaminho::Comum) => destino_trim.to_owned(),
                _ => {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_APP_ATALHO_INVALIDO,
                        "Caminho de página estática bloqueado pela política C5-07.",
                    )
                    .com_regra("C4-19.1"));
                }
            }
        }
    };

    Ok(AtalhoAppValidado {
        nome: nome_trim.to_owned(),
        descricao: entrada.descricao.clone(),
        tipo: entrada.tipo,
        destino_normalizado,
    })
}

/// Configuração de serviço cadastrado manualmente (`apps_manuais`, `APP-55`, `C4-19.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ConfigAppManual {
    pub slug: String,
    pub titulo: String,
    #[serde(default)]
    pub descricao: String,
    pub upstream_url: String,
    #[serde(default)]
    pub strip_prefix: bool,
    pub acesso_padrao: AcessoPadraoApp,
    pub possui_segredo_hmac: bool,
    #[serde(default)]
    pub websocket_habilitado: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AppManualValidado {
    pub slug: String,
    pub porta_loopback: Option<u16>,
    pub injeta_identidade_hmac: bool,
    pub herda_travas_c4_05: bool,
}

/// Bloqueia qualquer tentativa de mutação ou remoção de `apps_manuais` via API ou ferramenta de
/// agente (`APP-55`, `C4-19.2`, `TC4-19`).
pub fn recusar_mutacao_app_manual_api() -> ErroC4 {
    ErroC4::proibido(
        ERRO_APP_MANUAL_IMUTAVEL,
        "Apps manuais são somente leitura via API e inacessíveis a ferramentas de agentes.",
    )
    .com_regra("C4-19.2")
}

/// Valida entrada de configuração administrativa de `apps_manuais` (`C4-19.2`):
/// - `upstream_url` estritamente `http://127.0.0.1:<1024..=65535>` ou `unix://...`;
/// - colisão de slug/porta contra `apps_hospedados`, `publicados` e outros `apps_manuais`;
/// - `acesso_padrao` em `{todos_completos, somente_admins, lista_explicita}`;
/// - nunca injeta `x-nucleo-identidade` quando `segredo_hmac_enc IS NULL`.
pub fn validar_app_manual(
    cfg: &ConfigAppManual,
    slugs_existentes: &[String],
    portas_em_uso: &[u16],
) -> Result<AppManualValidado, ErroC4> {
    if !validar_slug_com_max(&cfg.slug, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANUAL_INVALIDO,
            "Slug de app manual inválido ou reservado.",
        )
        .com_regra("C4-19.2"));
    }
    if slugs_existentes.iter().any(|s| s == &cfg.slug) {
        return Err(ErroC4::conflito(
            ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA,
            format!(
                "Slug \"{}\" colide com app ou publicado existente.",
                cfg.slug
            ),
        )
        .com_regra("C4-19.2"));
    }
    let tit_chars = cfg.titulo.trim().chars().count();
    if tit_chars == 0 || tit_chars > 60 || tem_controle_ou_m73(&cfg.titulo) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANUAL_INVALIDO,
            "Título de app manual inválido.",
        )
        .com_regra("C4-19.2"));
    }
    if cfg.descricao.chars().count() > 240 || tem_controle_ou_m73(&cfg.descricao) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANUAL_INVALIDO,
            "Descrição de app manual inválida.",
        )
        .com_regra("C4-19.2"));
    }
    if cfg.acesso_padrao == AcessoPadraoApp::Area {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANUAL_INVALIDO,
            "apps_manuais aceita apenas todos_completos, somente_admins ou lista_explicita.",
        )
        .com_regra("C4-19.2"));
    }

    let porta_loopback = if let Some(resto) = cfg.upstream_url.strip_prefix("http://127.0.0.1:") {
        let (porta_str, sufixo) = match resto.split_once('/') {
            Some((p, s)) => (p, Some(s)),
            None => (resto, None),
        };
        if porta_str.is_empty() || !porta_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "Porta inválida em upstream_url de app manual.",
            )
            .com_regra("C4-19.2"));
        }
        let porta: u16 = porta_str.parse().map_err(|_| {
            ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "Porta fora da faixa u16 em upstream_url.",
            )
            .com_regra("C4-19.2")
        })?;
        if porta < 1024 {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "Porta privilegiada (< 1024) proibida em app manual.",
            )
            .com_regra("C4-19.2"));
        }
        if let Some(s) = sufixo
            && (s.contains("..") || s.contains('\\') || tem_controle_c0_c1(s))
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "Caminho de upstream_url inválido.",
            )
            .com_regra("C4-19.2"));
        }
        if portas_em_uso.contains(&porta) {
            return Err(ErroC4::conflito(
                ERRO_HOSPEDAGEM_COLISAO_SLUG_OU_PORTA,
                format!("Porta loopback {porta} já está em uso por outro app ou publicado."),
            )
            .com_regra("C4-19.2"));
        }
        Some(porta)
    } else if let Some(unix_path) = cfg.upstream_url.strip_prefix("unix://") {
        if unix_path.is_empty()
            || !unix_path.starts_with('/')
            || unix_path.contains("..")
            || unix_path.contains('\\')
            || tem_controle_c0_c1(unix_path)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "Caminho unix:// inválido em app manual.",
            )
            .com_regra("C4-19.2"));
        }
        None
    } else {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANUAL_INVALIDO,
            "upstream_url de app manual exige http://127.0.0.1:<porta> ou unix://<caminho>.",
        )
        .com_regra("C4-19.2"));
    };

    Ok(AppManualValidado {
        slug: cfg.slug.clone(),
        porta_loopback,
        injeta_identidade_hmac: cfg.possui_segredo_hmac,
        herda_travas_c4_05: true,
    })
}

/// Reescreve `Location` em app manual com `strip_prefix`, mantendo o redirecionamento estritamente
/// na origem do próprio host do app (`C4-19.2`).
pub fn reescrever_location_app_manual(
    location_upstream: &str,
    origem_propria_app: &str,
    prefixo_removido: Option<&str>,
) -> Result<String, ErroC4> {
    let loc = location_upstream.trim();
    if loc.is_empty() || tem_controle_c0_c1(loc) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_MANUAL_INVALIDO,
            "Cabeçalho Location inválido do upstream.",
        )
        .com_regra("C4-19.2"));
    }

    let caminho = if let Some(rel) = loc.strip_prefix(origem_propria_app) {
        if rel.is_empty() { "/" } else { rel }
    } else if loc.starts_with('/') && !loc.starts_with("//") {
        loc
    } else {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
            "Redirecionamento Location fora da origem do app manual bloqueado.",
        )
        .com_regra("C4-19.2"));
    };

    let validado = validar_caminho_relativo(Some(caminho))?;
    if let Some(pref) = prefixo_removido
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "/")
    {
        let pref_limpo = pref.trim_end_matches('/');
        if !pref_limpo.starts_with('/') || pref_limpo.contains("..") || pref_limpo.contains("//") {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_MANUAL_INVALIDO,
                "Prefixo strip_prefix inválido.",
            )
            .com_regra("C4-19.2"));
        }
        if validado == "/" {
            return Ok(format!("{origem_propria_app}{pref_limpo}/"));
        }
        return Ok(format!("{origem_propria_app}{pref_limpo}{validado}"));
    }

    Ok(format!("{origem_propria_app}{validado}"))
}

/// Cabeçalhos obrigatórios de resposta de pasta estática (`APP-56`, `C4-19.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RespostaPastaEstaticaValidada {
    pub caminho_normalizado: String,
    pub extensao: String,
    pub cabecalhos: BTreeMap<String, String>,
}

/// Valida leitura de arquivo na pasta estática (`APP-56`, `C4-19.3`):
/// - recusa symlinks, travessias, segmentos ocultos, `.git` e trancados `C5-07` (`404` sem oráculo);
/// - exige extensão segura de `EXTENSOES_PASTA_ESTATICA` e tamanho `<= 10 MiB` (`413` acima);
/// - devolve `X-Content-Type-Options: nosniff`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`.
pub fn validar_arquivo_pasta_estatica(
    caminho_rel: &str,
    tamanho_bytes: u64,
    eh_symlink: bool,
) -> Result<RespostaPastaEstaticaValidada, ErroC4> {
    let limpo = caminho_rel.strip_prefix('/').unwrap_or(caminho_rel);
    if eh_symlink
        || limpo.is_empty()
        || limpo.contains("..")
        || limpo.contains('\\')
        || limpo.contains("//")
        || limpo.contains('%')
        || tem_controle_ou_m73(limpo)
        || limpo.split('/').any(|s| s.is_empty() || s.starts_with('.'))
        || eh_caminho_proibido_publicado(limpo)
    {
        return Err(
            ErroC4::nao_encontrado(ERRO_APP_ESTATICO_PROIBIDO, "Recurso não encontrado.")
                .com_regra("C4-19.3"),
        );
    }

    match classificar_caminho_relativo(limpo) {
        Ok(ClassificacaoCaminho::Comum) => {}
        _ => {
            return Err(ErroC4::nao_encontrado(
                ERRO_APP_ESTATICO_PROIBIDO,
                "Recurso não encontrado.",
            )
            .com_regra("C4-19.3"));
        }
    }

    let ext = limpo
        .rsplit('/')
        .next()
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !EXTENSOES_PASTA_ESTATICA.contains(&ext.as_str()) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_ESTATICO_PROIBIDO,
            format!("Extensão \".{ext}\" não permitida em pasta estática."),
        )
        .com_regra("C4-19.3"));
    }

    if tamanho_bytes > MAX_ARQUIVO_ESTATICO_BYTES {
        return Err(ErroC4::payload_grande(
            ERRO_APP_ESTATICO_TAMANHO,
            format!(
                "Arquivo estático excede o teto de {MAX_ARQUIVO_ESTATICO_BYTES} bytes (10 MiB)."
            ),
        )
        .com_regra("C4-19.3"));
    }

    let mut cabecalhos = BTreeMap::new();
    cabecalhos.insert("X-Content-Type-Options".to_owned(), "nosniff".to_owned());
    cabecalhos.insert(
        "Content-Security-Policy".to_owned(),
        "frame-ancestors 'none'".to_owned(),
    );
    cabecalhos.insert("X-Frame-Options".to_owned(), "DENY".to_owned());
    cabecalhos.insert(
        "Cross-Origin-Resource-Policy".to_owned(),
        "same-origin".to_owned(),
    );
    cabecalhos.insert(
        "Cross-Origin-Opener-Policy".to_owned(),
        "same-origin".to_owned(),
    );

    Ok(RespostaPastaEstaticaValidada {
        caminho_normalizado: limpo.to_owned(),
        extensao: ext,
        cabecalhos,
    })
}

/// Valida `PUT /api/v1/apps/fixados` (`APP-02`, `C4-19.4`, `C4-12.4`):
/// aceita tanto `apps_hospedados` quanto `apps_manuais`, recusa aparelho `leitura`, recusa
/// qualquer slug não autorizado e deduplica preservando a ordem solicitada.
pub fn validar_fixados_pessoa(
    escopo_conta: EscopoAcesso,
    escopo_aparelho: Option<EscopoAparelho>,
    slugs_solicitados: &[String],
    slugs_autorizados_pessoa: &[String],
    slugs_existentes_hospedados_e_manuais: &[String],
) -> Result<Vec<String>, ErroC4> {
    if escopo_aparelho == Some(EscopoAparelho::Leitura) {
        let codigo = if escopo_conta == EscopoAcesso::SoApps {
            ERRO_ACESSO_SOMENTE_APPS
        } else {
            ERRO_APP_FIXADOS_NAO_AUTORIZADO
        };
        return Err(ErroC4::proibido(
            codigo,
            "Aparelho com escopo somente leitura não pode alterar apps fixados.",
        )
        .com_regra("C4-19.4"));
    }

    let mut normalizados = Vec::with_capacity(slugs_solicitados.len());
    for slug in slugs_solicitados {
        if !validar_slug_com_max(slug, 32) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_FIXADOS_NAO_AUTORIZADO,
                format!("Slug inválido em fixados: \"{slug}\"."),
            )
            .com_regra("C4-19.4"));
        }
        // Verifica autorização ANTES de existência para eliminar oráculo de slugs (especialmente p/ `so_apps`).
        if !slugs_autorizados_pessoa.iter().any(|a| a == slug) {
            let codigo = if escopo_conta == EscopoAcesso::SoApps {
                ERRO_ACESSO_SOMENTE_APPS
            } else {
                ERRO_APP_FIXADOS_NAO_AUTORIZADO
            };
            return Err(ErroC4::proibido(
                codigo,
                format!("Pessoa não tem acesso autorizado ao app \"{slug}\"."),
            )
            .com_regra("C4-19.4"));
        }
        if !slugs_existentes_hospedados_e_manuais
            .iter()
            .any(|s| s == slug)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_FIXADOS_NAO_AUTORIZADO,
                format!("App inexistente em fixados: \"{slug}\"."),
            )
            .com_regra("C4-19.4"));
        }
        if !normalizados.iter().any(|n| n == slug) {
            normalizados.push(slug.clone());
        }
    }

    Ok(normalizados)
}

/// Pré-fixa automaticamente até os `7` primeiros apps autorizados quando a pessoa tem `< 7`
/// fixados (`C4-19.4`).
pub fn calcular_prefixados_iniciais(
    fixados_atuais: &[String],
    autorizados_ordenados: &[String],
) -> Vec<String> {
    let mut resultado = fixados_atuais.to_vec();
    if resultado.len() >= MAX_PRE_FIXADOS_INICIAIS {
        return resultado;
    }
    for slug in autorizados_ordenados {
        if resultado.len() >= MAX_PRE_FIXADOS_INICIAIS {
            break;
        }
        if !resultado.iter().any(|f| f == slug) {
            resultado.push(slug.clone());
        }
    }
    resultado
}

// ── C4-21: Ponte cross-origin `/_nucleo/*` (`CM-22.4`, `APP-25..28`) ────────────────────────

/// Entrada para validação de borda nas rotas `/_nucleo/*` (`C4-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RequisicaoPonteNucleo {
    pub tipo_host: TipoHostIsolado,
    pub metodo: String,
    pub caminho: String,
    pub origem_propria_host: String,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub sec_fetch_site: Option<String>,
    pub sessao_app_valida: bool,
}

/// Rota canônica reconhecida pela ponte `/_nucleo/*` (`C4-21.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rota", rename_all = "snake_case")]
pub enum RotaPonteValidada {
    PonteRascunho,
    PonteTela,
    PonteTema,
    PonteRotear,
    PonteRotearStatus { item_id: i64 },
    PonteConversas,
    AtivoEstatico { caminho: String },
}

fn caminho_ponte_tem_anomalia(caminho: &str) -> bool {
    !caminho.starts_with('/')
        || caminho.contains("..")
        || caminho.contains("//")
        || caminho.contains('\\')
        || caminho.contains('%')
        || caminho.contains(';')
        || caminho.contains('?')
        || caminho.contains('#')
        || contem_segmento_ponto(caminho)
        || tem_controle_ou_m73(caminho)
}

fn mesma_origem_estrita(
    origem_propria_host: &str,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
) -> bool {
    if let Some(sfs) = sec_fetch_site.map(str::trim).filter(|s| !s.is_empty()) {
        if !sfs.eq_ignore_ascii_case("same-origin") {
            return false;
        }
        if let Some(orig) = origin.map(str::trim)
            && orig != origem_propria_host
        {
            return false;
        }
        return true;
    }
    match origin.map(str::trim) {
        Some(orig) if !orig.is_empty() && !orig.eq_ignore_ascii_case("null") => {
            orig == origem_propria_host
        }
        _ => false,
    }
}

/// Valida fail-closed uma requisição à ponte `/_nucleo/*` (`C4-21.1`):
/// - em publicado ou prévia isolada (`Domínio 2`), `/_nucleo/ponte/*` devolve sempre `404`;
/// - recusa caminhos com `.`, `..`, `%`, `;`, `//`, `\` ou controles (`400`/`403`);
/// - recusa `OPTIONS` cross-origin (`403`, zero cabeçalho CORS);
/// - em `/_nucleo/ponte/*`, exige `Sec-Fetch-Site: same-origin` (ou `Origin` exato) e sessão
///   `__Host-app_<slug>` válida (`401`/`403`).
pub fn validar_requisicao_ponte(req: &RequisicaoPonteNucleo) -> Result<RotaPonteValidada, ErroC4> {
    let metodo = req.metodo.trim().to_ascii_uppercase();

    // Em publicados e prévias isoladas, toda rota `/_nucleo/ponte/*` devolve `404` (`C4-21.1`).
    if !matches!(req.tipo_host, TipoHostIsolado::App) {
        return Err(ErroC4::nao_encontrado(
            ERRO_APP_PONTE_INDISPONIVEL,
            "Ponte /_nucleo/ponte/* indisponível fora de hosts de app.",
        )
        .com_regra("C4-21.1"));
    }

    if caminho_ponte_tem_anomalia(&req.caminho) {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
            "Caminho anômalo recusado na ponte /_nucleo/* (./../%/;//).",
        )
        .com_regra("C4-21.1"));
    }

    // `OPTIONS` cross-origin sempre 403 sem CORS (`C4-06.4`, `C4-21.1`).
    if metodo == "OPTIONS" {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
            "OPTIONS/CORS proibido na ponte /_nucleo/*.",
        )
        .com_regra("C4-21.1"));
    }

    // Extensão opcional de ativos estáticos (`GET`/`HEAD`).
    let eh_ativo_fonte = req
        .caminho
        .strip_prefix("/_nucleo/fontes/")
        .is_some_and(|nome| {
            !nome.contains('/')
                && nome.ends_with(".woff2")
                && nome.len() > 6
                && nome.len() <= 64
                && nome
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
    if req.caminho == "/_nucleo/tema.css" || req.caminho == "/_nucleo/app.js" || eh_ativo_fonte {
        if metodo != "GET" && metodo != "HEAD" {
            return Err(ErroC4::metodo_nao_permitido(
                ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                "Ativos da ponte aceitam apenas GET ou HEAD.",
            )
            .com_regra("C4-21.1"));
        }
        return Ok(RotaPonteValidada::AtivoEstatico {
            caminho: req.caminho.clone(),
        });
    }

    // Rotas autenticadas `/_nucleo/ponte/*`: exige mesma origem estrita e sessão do app.
    let rota = match req.caminho.as_str() {
        "/_nucleo/ponte/rascunho" => {
            if metodo != "POST" {
                return Err(ErroC4::metodo_nao_permitido(
                    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                    "/_nucleo/ponte/rascunho aceita apenas POST.",
                )
                .com_regra("C4-21.3"));
            }
            RotaPonteValidada::PonteRascunho
        }
        "/_nucleo/ponte/tela" => {
            if metodo != "POST" {
                return Err(ErroC4::metodo_nao_permitido(
                    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                    "/_nucleo/ponte/tela aceita apenas POST.",
                )
                .com_regra("C4-21.4"));
            }
            RotaPonteValidada::PonteTela
        }
        "/_nucleo/ponte/tema" => {
            if metodo != "GET" && metodo != "HEAD" {
                return Err(ErroC4::metodo_nao_permitido(
                    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                    "/_nucleo/ponte/tema aceita apenas GET ou HEAD.",
                )
                .com_regra("C4-21.5"));
            }
            RotaPonteValidada::PonteTema
        }
        "/_nucleo/ponte/rotear" => {
            if metodo != "POST" {
                return Err(ErroC4::metodo_nao_permitido(
                    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                    "/_nucleo/ponte/rotear aceita apenas POST.",
                )
                .com_regra("C4-21.1"));
            }
            RotaPonteValidada::PonteRotear
        }
        "/_nucleo/ponte/conversas" => {
            if metodo != "POST" {
                return Err(ErroC4::metodo_nao_permitido(
                    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                    "/_nucleo/ponte/conversas aceita apenas POST.",
                )
                .com_regra("C4-21.1"));
            }
            RotaPonteValidada::PonteConversas
        }
        c if c.starts_with("/_nucleo/ponte/rotear/") => {
            let resto = c.trim_start_matches("/_nucleo/ponte/rotear/");
            let Ok(item_id) = resto.parse::<i64>() else {
                return Err(ErroC4::nao_encontrado(
                    ERRO_APP_PONTE_INDISPONIVEL,
                    "Identificador de item inválido na ponte.",
                )
                .com_regra("C4-21.1"));
            };
            if item_id <= 0 {
                return Err(ErroC4::nao_encontrado(
                    ERRO_APP_PONTE_INDISPONIVEL,
                    "Identificador de item inválido na ponte.",
                )
                .com_regra("C4-21.1"));
            }
            if metodo != "GET" && metodo != "HEAD" {
                return Err(ErroC4::metodo_nao_permitido(
                    ERRO_HOSPEDAGEM_METODO_NAO_PERMITIDO,
                    "/_nucleo/ponte/rotear/{id} aceita apenas GET ou HEAD.",
                )
                .com_regra("C4-21.1"));
            }
            RotaPonteValidada::PonteRotearStatus { item_id }
        }
        _ => {
            return Err(ErroC4::nao_encontrado(
                ERRO_APP_PONTE_INDISPONIVEL,
                "Rota da ponte /_nucleo/* não encontrada.",
            )
            .com_regra("C4-21.1"));
        }
    };

    if !mesma_origem_estrita(
        &req.origem_propria_host,
        req.origin.as_deref(),
        req.sec_fetch_site.as_deref(),
    ) {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_MUTACAO_BLOQUEADA,
            "Ponte /_nucleo/ponte/* exige mesma origem exata do host do app.",
        )
        .com_regra("C4-21.1"));
    }

    if !req.sessao_app_valida {
        return Err(ErroC4::nao_autenticado(
            ERRO_ACESSO_NAO_AUTENTICADO,
            "Sessão __Host-app_<slug> válida é obrigatória na ponte.",
        )
        .com_regra("C4-21.1"));
    }

    Ok(rota)
}

/// Corpo de `POST /_nucleo/ponte/rascunho` (`C4-21.3`). Campos `enviar`/`auto_enviar` são aceitos
/// na desserialização estrita e **sempre ignorados** (nunca disparam envio automático!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct CorpoRascunhoPonte {
    pub texto: String,
    #[serde(default)]
    pub enviar: Option<bool>,
    #[serde(default)]
    pub auto_enviar: Option<bool>,
}

/// Registro persistível de rascunho (`apps_rascunhos`, TTL `600 s`, uso único, `C4-21.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RegistroRascunhoPonte {
    pub id: String,
    pub app_slug: String,
    pub pessoa: String,
    pub texto: String,
    pub sinais_m73: Vec<String>,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(default)]
    pub consumido_em: Option<i64>,
}

/// Resposta de `POST /_nucleo/ponte/rascunho` (`201`, `C4-21.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RascunhoEmitidoPonte {
    pub id: String,
    pub url: String,
    pub expira_em: i64,
    pub registro: RegistroRascunhoPonte,
}

/// Resultado do consumo seguro (`POST /api/v1/conversas/rascunhos/{id}/abrir`, `C4-21.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct RascunhoConsumido {
    pub app_slug: String,
    pub texto: String,
    pub sinais_m73: Vec<String>,
    pub origem_entrada: String,
    pub requer_clique_humano: bool,
    pub conta_como_prova_cm28: bool,
}

/// Cria um rascunho de conversa pela ponte (`C4-21.3`), aplicando teto `1..=16.384` bytes UTF-8,
/// rate-limit `30/h` por `(pessoa, app_slug)` em LRU `O(1)` fail-closed, ignorando `enviar`/`auto_enviar`
/// e gerando `url` `/conversas/nova#rascunho=<id>` com `id` CSPRNG de `128 bits`.
pub fn criar_rascunho_ponte(
    app_slug: &str,
    pessoa: &str,
    origem_portal: &str,
    corpo: &CorpoRascunhoPonte,
    limitador: &mut LimitadorJanelaLru<(String, String)>,
    agora_unix_s: i64,
) -> Result<RascunhoEmitidoPonte, (ErroC4, Option<i64>)> {
    if !validar_slug_com_max(app_slug, 32)
        || pessoa.trim().is_empty()
        || tem_controle_ou_m73(pessoa)
        || !origem_portal.starts_with("https://")
        || origem_portal.ends_with('/')
        || tem_controle_ou_m73(origem_portal)
    {
        return Err((
            ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "Parâmetros de origem/app/pessoa inválidos ao criar rascunho.",
            )
            .com_regra("C4-21.3"),
            None,
        ));
    }

    if corpo.texto.is_empty() {
        return Err((
            ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "Texto do rascunho não pode ser vazio.",
            )
            .com_regra("C4-21.3"),
            None,
        ));
    }
    if corpo.texto.len() > MAX_RASCUNHO_BYTES {
        return Err((
            ErroC4::payload_grande(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                format!("Texto do rascunho excede {MAX_RASCUNHO_BYTES} bytes UTF-8."),
            )
            .com_regra("C4-21.3"),
            None,
        ));
    }

    match limitador.tentar_registrar((pessoa.to_owned(), app_slug.to_owned()), agora_unix_s) {
        DecisaoJanelaLru::Permitido { .. } => {}
        DecisaoJanelaLru::Bloqueado { retry_after_s } => {
            return Err((
                ErroC4::muitas_requisicoes(
                    ERRO_APP_LIMITE_RASCUNHOS,
                    "Limite de 30 rascunhos por hora atingido para este app.",
                )
                .com_regra("C4-21.3"),
                Some(retry_after_s),
            ));
        }
    }

    let mut entropia = [0u8; RASCUNHO_ID_BYTES];
    if getrandom::fill(&mut entropia).is_err() {
        return Err((
            ErroC4::erro_interno(
                ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL,
                "Falha de entropia CSPRNG ao gerar id de rascunho.",
            )
            .com_regra("C4-21.3"),
            None,
        ));
    }
    let id = codificar_hex(&entropia);
    zerar_array_anti_dse(&mut entropia);

    let sinais_m73: Vec<String> = detectar_sinais_m73_completo(&corpo.texto)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let expira_em = agora_unix_s.saturating_add(RASCUNHO_TTL_S);
    let url = format!("{origem_portal}/conversas/nova#rascunho={id}");

    let registro = RegistroRascunhoPonte {
        id: id.clone(),
        app_slug: app_slug.to_owned(),
        pessoa: pessoa.to_owned(),
        texto: corpo.texto.clone(),
        sinais_m73,
        criado_em: agora_unix_s,
        expira_em,
        consumido_em: None,
    };

    Ok(RascunhoEmitidoPonte {
        id,
        url,
        expira_em,
        registro,
    })
}

/// Consome um rascunho com CAS de uso único, devolvendo **`404` uniforme sem oráculo** para
/// outra pessoa, rascunho vencido, já usado, recuo de relógio ou `origem_iframe_app` divergente (`C4-21.3`).
pub fn consumir_rascunho_ponte(
    registro: &mut RegistroRascunhoPonte,
    pessoa_sessao: &str,
    origem_iframe_app: Option<&str>,
    agora_unix_s: i64,
) -> Result<RascunhoConsumido, ErroC4> {
    let sem_oraculo = || {
        ErroC4::nao_encontrado(ERRO_APP_RASCUNHO_NAO_ENCONTRADO, "Rascunho não encontrado.")
            .com_regra("C4-21.3")
    };

    let ttl = registro.expira_em.saturating_sub(registro.criado_em);
    let expirado_ou_invalido = registro.expira_em <= registro.criado_em
        || ttl > RASCUNHO_TTL_S
        || agora_unix_s < registro.criado_em
        || agora_unix_s >= registro.expira_em;

    if registro.pessoa != pessoa_sessao
        || registro.consumido_em.is_some()
        || expirado_ou_invalido
        || origem_iframe_app.is_some_and(|orig| orig != registro.app_slug)
    {
        return Err(sem_oraculo());
    }

    registro.consumido_em = Some(agora_unix_s);

    Ok(RascunhoConsumido {
        app_slug: registro.app_slug.clone(),
        texto: registro.texto.clone(),
        sinais_m73: registro.sinais_m73.clone(),
        origem_entrada: "compartilhar".to_owned(),
        requer_clique_humano: true,
        conta_como_prova_cm28: false,
    })
}

/// Valida e extrai `<id>` da URL de abertura de rascunho `https://<portal>/conversas/nova#rascunho=<id>`
/// preservando o fragmento e barrando anomalias `M-73`, controles ou origem divergente (`C4-21.3`).
pub fn validar_url_abertura_rascunho(url: &str, origem_portal: &str) -> Result<String, ErroC4> {
    if tem_controle_ou_m73(url) || tem_controle_ou_m73(origem_portal) {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "URL de abertura de rascunho contém caractere de controle ou M-73.",
        )
        .com_regra("C4-21.3"));
    }
    let prefixo_esperado = format!("{origem_portal}/conversas/nova#rascunho=");
    let Some(id) = url.strip_prefix(&prefixo_esperado) else {
        return Err(ErroC4::proibido(
            ERRO_HOSPEDAGEM_ORIGEM_NAO_AUTORIZADA,
            "URL de rascunho fora do formato estrito <origem_portal>/conversas/nova#rascunho=<id>.",
        )
        .com_regra("C4-21.3"));
    };
    if id.len() < 32
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ErroC4::entrada_invalida(
            ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
            "Identificador de rascunho inválido no fragmento #rascunho=.",
        )
        .com_regra("C4-21.3"));
    }
    Ok(id.to_owned())
}

/// Corpo de `POST /_nucleo/ponte/tela` (`C4-21.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct CorpoContextoTelaPonte {
    #[serde(default)]
    pub titulo: Option<String>,
    #[serde(default)]
    pub detalhe: Option<String>,
}

/// Contexto de tela opt-in retornado por `GET /api/v1/apps/telas` (`C4-21.4`, `C4-22.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContextoTelaApp {
    pub app_slug: String,
    pub pessoa: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub titulo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detalhe: Option<String>,
    pub sinais_m73: Vec<String>,
    pub dado_externo_nao_privilegiado: bool,
    pub conta_como_prova_cm28: bool,
    pub atualizado_em: i64,
    pub expira_em: i64,
}

/// Registra contexto de tela opt-in com truncamento UTF-8 seguro (`120`/`140` chars, zero fatiamento
/// cru), detecção `M-73`, remoção de controles, TTL `30 min` e rate-limit `60 req/min` (`C4-21.4`).
pub fn registrar_contexto_tela(
    app_slug: &str,
    pessoa: &str,
    corpo: &CorpoContextoTelaPonte,
    limitador: &mut LimitadorJanelaLru<(String, String)>,
    agora_unix_s: i64,
) -> Result<ContextoTelaApp, (ErroC4, Option<i64>)> {
    if !validar_slug_com_max(app_slug, 32)
        || pessoa.trim().is_empty()
        || tem_controle_ou_m73(pessoa)
    {
        return Err((
            ErroC4::entrada_invalida(
                ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                "App ou pessoa inválidos no contexto de tela.",
            )
            .com_regra("C4-21.4"),
            None,
        ));
    }

    match limitador.tentar_registrar((pessoa.to_owned(), app_slug.to_owned()), agora_unix_s) {
        DecisaoJanelaLru::Permitido { .. } => {}
        DecisaoJanelaLru::Bloqueado { retry_after_s } => {
            return Err((
                ErroC4::muitas_requisicoes(
                    ERRO_APP_LIMITE_TELA,
                    "Limite de 60 atualizações de tela por minuto atingido.",
                )
                .com_regra("C4-21.4"),
                Some(retry_after_s),
            ));
        }
    }

    let mut sinais: Vec<String> = Vec::new();
    let titulo = corpo.titulo.as_deref().map(|t| {
        for s in detectar_sinais_m73_completo(t) {
            if !sinais.iter().any(|x| x == s) {
                sinais.push(s.to_owned());
            }
        }
        let limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(t));
        let (cortado, _) = truncar_utf8_chars(&limpo, TELA_TITULO_MAX_CHARS);
        cortado.to_owned()
    });

    let detalhe = corpo.detalhe.as_deref().map(|d| {
        for s in detectar_sinais_m73_completo(d) {
            if !sinais.iter().any(|x| x == s) {
                sinais.push(s.to_owned());
            }
        }
        let limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(d));
        let (cortado, _) = truncar_utf8_chars(&limpo, TELA_DETALHE_MAX_CHARS);
        cortado.to_owned()
    });

    Ok(ContextoTelaApp {
        app_slug: app_slug.to_owned(),
        pessoa: pessoa.to_owned(),
        titulo,
        detalhe,
        sinais_m73: sinais,
        dado_externo_nao_privilegiado: true,
        conta_como_prova_cm28: false,
        atualizado_em: agora_unix_s,
        expira_em: agora_unix_s.saturating_add(TELA_TTL_S),
    })
}

/// Verifica se um [`ContextoTelaApp`] ainda está vigente em `agora_unix_s` (fail-closed sob recuo
/// de relógio, `C4-21.4`).
pub fn contexto_tela_ativo(ctx: &ContextoTelaApp, agora_unix_s: i64) -> bool {
    ctx.expira_em > ctx.atualizado_em
        && ctx.expira_em.saturating_sub(ctx.atualizado_em) <= TELA_TTL_S
        && agora_unix_s >= ctx.atualizado_em
        && agora_unix_s < ctx.expira_em
}

// ── C4-22: Protocolo fechado `postMessage` (`CM-22.2/.5/.6`) ────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuperficieIframe {
    PalcoWeb,
    CartaoApp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirecaoPostMessage {
    PortalParaIframe,
    IframeParaPortal,
    PaginaMinimaParaPortal,
}

const fn versao_postmessage_padrao() -> u8 {
    POSTMESSAGE_VERSAO_ATUAL
}

/// Lista estritamente fechada de mensagens `postMessage` (`C4-22.2`, `deny_unknown_fields`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tipo", deny_unknown_fields)]
pub enum MensagemPostMessage {
    #[serde(rename = "nucleo:bilhete")]
    NucleoBilhete {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
        bilhete: String,
    },
    #[serde(rename = "nucleo:tema")]
    NucleoTema {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
        tema: TemaNucleo,
    },
    #[serde(rename = "nucleo:terminou")]
    NucleoTerminou {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
        #[serde(default)]
        sessao_id: Option<String>,
    },
    #[serde(rename = "nucleo:tela")]
    NucleoTela {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
        #[serde(default)]
        titulo: Option<String>,
        #[serde(default)]
        detalhe: Option<String>,
    },
    #[serde(rename = "nucleo:rascunho")]
    NucleoRascunho {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
        id: String,
    },
    #[serde(rename = "nucleo:altura")]
    NucleoAltura {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
        px: u32,
    },
    #[serde(rename = "nucleo:pronto")]
    NucleoPronto {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
    },
    #[serde(rename = "nucleo:sem_sessao")]
    NucleoSemSessao {
        #[serde(default = "versao_postmessage_padrao")]
        v: u8,
    },
}

impl fmt::Debug for MensagemPostMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NucleoBilhete { v, .. } => f
                .debug_struct("NucleoBilhete")
                .field("v", v)
                .field("bilhete", &"[REDACTED]")
                .finish(),
            Self::NucleoTema { v, tema } => f
                .debug_struct("NucleoTema")
                .field("v", v)
                .field("tema", tema)
                .finish(),
            Self::NucleoTerminou { v, sessao_id } => f
                .debug_struct("NucleoTerminou")
                .field("v", v)
                .field("sessao_id", sessao_id)
                .finish(),
            Self::NucleoTela { v, titulo, detalhe } => f
                .debug_struct("NucleoTela")
                .field("v", v)
                .field("titulo", titulo)
                .field("detalhe", detalhe)
                .finish(),
            Self::NucleoRascunho { v, id } => f
                .debug_struct("NucleoRascunho")
                .field("v", v)
                .field("id", id)
                .finish(),
            Self::NucleoAltura { v, px } => f
                .debug_struct("NucleoAltura")
                .field("v", v)
                .field("px", px)
                .finish(),
            Self::NucleoPronto { v } => f.debug_struct("NucleoPronto").field("v", v).finish(),
            Self::NucleoSemSessao { v } => f.debug_struct("NucleoSemSessao").field("v", v).finish(),
        }
    }
}

/// Decisão do receptor do protocolo `postMessage` (`C4-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisaoPostMessage {
    Aceita(MensagemPostMessage),
    /// Mensagem fora da lista fechada ou `nucleo:altura` no palco Web: ignorada sem resposta (`C4-22.2/.3`).
    IgnorarSilenciosamente,
}

const TIPOS_POSTMESSAGE_FECHADOS: &[&str] = &[
    "nucleo:bilhete",
    "nucleo:tema",
    "nucleo:terminou",
    "nucleo:tela",
    "nucleo:rascunho",
    "nucleo:altura",
    "nucleo:pronto",
    "nucleo:sem_sessao",
];

/// Valida uma mensagem `postMessage` segundo o protocolo fechado `C4-22`:
/// - proíbe `targetOrigin == "*"` (`403`);
/// - valida simultaneamente `origem_recebida == origem_esperada` (não nula) e
///   `source_corresponde_janela == true` (`403`);
/// - impõe teto de payload `<= 8 KiB` (`413`);
/// - ignora silenciosamente qualquer `tipo` fora da lista fechada (regra "dado, nunca ordem");
/// - valida versão (`v == 1`), direção exata, `deny_unknown_fields`, clamping `80..=1200` de
///   `nucleo:altura` no cartão (e ignora `nucleo:altura` no palco Web!), e truncamento UTF-8 seguro
///   em `nucleo:tela`.
pub fn validar_post_message(
    payload_json: &[u8],
    direcao: DirecaoPostMessage,
    superficie: SuperficieIframe,
    origem_recebida: &str,
    origem_esperada: &str,
    source_corresponde_janela: bool,
    target_origin_usado: Option<&str>,
) -> Result<DecisaoPostMessage, ErroC4> {
    if target_origin_usado.is_some_and(|t| t.trim() == "*" || t.trim() != origem_esperada) {
        return Err(ErroC4::proibido(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            "postMessage exige targetOrigin exato (proibido '*').",
        )
        .com_regra("C4-22.1"));
    }

    let orig_rec = origem_recebida.trim();
    if orig_rec.is_empty()
        || orig_rec.eq_ignore_ascii_case("null")
        || orig_rec != origem_esperada
        || !source_corresponde_janela
    {
        return Err(ErroC4::proibido(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            "Receptor postMessage exige event.origin exato e event.source correspondente à janela alvo.",
        )
        .com_regra("C4-22.1"));
    }

    if payload_json.len() > POSTMESSAGE_MAX_PAYLOAD_BYTES {
        return Err(ErroC4::payload_grande(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            format!("Payload postMessage excede {POSTMESSAGE_MAX_PAYLOAD_BYTES} bytes."),
        )
        .com_regra("C4-22.2"));
    }

    let valor: serde_json::Value = serde_json::from_slice(payload_json).map_err(|_| {
        ErroC4::entrada_invalida(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            "Payload postMessage não é JSON válido.",
        )
        .com_regra("C4-22.2")
    })?;

    let Some(tipo_str) = valor.get("tipo").and_then(serde_json::Value::as_str) else {
        return Ok(DecisaoPostMessage::IgnorarSilenciosamente);
    };
    if !TIPOS_POSTMESSAGE_FECHADOS.contains(&tipo_str) {
        // Regra C4-22.3: qualquer tipo fora da lista fechada é ignorado silenciosamente.
        return Ok(DecisaoPostMessage::IgnorarSilenciosamente);
    }

    let mut msg: MensagemPostMessage = serde_json::from_value(valor).map_err(|_| {
        ErroC4::entrada_invalida(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            "Envelope postMessage inválido ou contém campos desconhecidos.",
        )
        .com_regra("C4-22.2")
    })?;

    let versao = match &msg {
        MensagemPostMessage::NucleoBilhete { v, .. }
        | MensagemPostMessage::NucleoTema { v, .. }
        | MensagemPostMessage::NucleoTerminou { v, .. }
        | MensagemPostMessage::NucleoTela { v, .. }
        | MensagemPostMessage::NucleoRascunho { v, .. }
        | MensagemPostMessage::NucleoAltura { v, .. }
        | MensagemPostMessage::NucleoPronto { v }
        | MensagemPostMessage::NucleoSemSessao { v } => *v,
    };
    if versao != POSTMESSAGE_VERSAO_ATUAL {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            format!("Versão postMessage não suportada: {versao}."),
        )
        .com_regra("C4-22.2"));
    }

    let direcao_correta = matches!(
        (&msg, direcao),
        (
            MensagemPostMessage::NucleoBilhete { .. }
                | MensagemPostMessage::NucleoTema { .. }
                | MensagemPostMessage::NucleoTerminou { .. },
            DirecaoPostMessage::PortalParaIframe,
        ) | (
            MensagemPostMessage::NucleoTela { .. }
                | MensagemPostMessage::NucleoRascunho { .. }
                | MensagemPostMessage::NucleoAltura { .. },
            DirecaoPostMessage::IframeParaPortal,
        ) | (
            MensagemPostMessage::NucleoPronto { .. } | MensagemPostMessage::NucleoSemSessao { .. },
            DirecaoPostMessage::PaginaMinimaParaPortal,
        )
    );
    if !direcao_correta {
        return Err(ErroC4::proibido(
            ERRO_APP_POSTMESSAGE_INVALIDO,
            "Tipo de mensagem postMessage não permitido nesta direção.",
        )
        .com_regra("C4-22.2"));
    }

    match &mut msg {
        MensagemPostMessage::NucleoAltura { px, .. } => {
            if superficie == SuperficieIframe::PalcoWeb {
                // C4-22.2: no palco da Web, o portal DEVE ignorar `nucleo:altura`.
                return Ok(DecisaoPostMessage::IgnorarSilenciosamente);
            }
            *px = (*px).clamp(
                u32::from(CARTAO_ALTURA_MIN_PX),
                u32::from(CARTAO_ALTURA_MAX_PX),
            );
        }
        MensagemPostMessage::NucleoTela {
            titulo, detalhe, ..
        } => {
            if let Some(t) = titulo {
                let limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(t));
                let (cortado, _) = truncar_utf8_chars(&limpo, TELA_TITULO_MAX_CHARS);
                *t = cortado.to_owned();
            }
            if let Some(d) = detalhe {
                let limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(d));
                let (cortado, _) = truncar_utf8_chars(&limpo, TELA_DETALHE_MAX_CHARS);
                *d = cortado.to_owned();
            }
        }
        MensagemPostMessage::NucleoRascunho { id, .. } => {
            if id.len() < 32
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_POSTMESSAGE_INVALIDO,
                    "nucleo:rascunho aceita exclusivamente id opaco válido (nunca texto livre).",
                )
                .com_regra("C4-22.2"));
            }
        }
        MensagemPostMessage::NucleoBilhete { bilhete, .. } => {
            if bilhete.is_empty()
                || bilhete.len() > 256
                || !bilhete
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_POSTMESSAGE_INVALIDO,
                    "Formato de bilhete inválido em nucleo:bilhete.",
                )
                .com_regra("C4-22.2"));
            }
        }
        MensagemPostMessage::NucleoTerminou { sessao_id, .. } => {
            if let Some(sid) = sessao_id
                && (sid.is_empty() || sid.len() > 128 || tem_controle_ou_m73(sid))
            {
                return Err(ErroC4::entrada_invalida(
                    ERRO_APP_POSTMESSAGE_INVALIDO,
                    "sessao_id inválido em nucleo:terminou.",
                )
                .com_regra("C4-22.2"));
            }
        }
        MensagemPostMessage::NucleoTema { .. }
        | MensagemPostMessage::NucleoPronto { .. }
        | MensagemPostMessage::NucleoSemSessao { .. } => {}
    }

    Ok(DecisaoPostMessage::Aceita(msg))
}

// ── C4-25: Cartões embutidos de confirmação em 2 passos (`APP-34`, `CM-22.1`) ───────────────

/// Bloco opcional `cartao_app` retornado por ferramenta MCP de app (`C4-25.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct CartaoAppEntrada {
    pub caminho_rel: String,
    pub titulo: String,
    #[serde(default)]
    pub altura_inicial_px: Option<u32>,
}

/// Cartão `APP-34` validado pronto para renderização isolada via `/_nucleo/embutir` (`C4-25.2/.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CartaoAppValidado {
    pub app_slug: String,
    pub caminho_rel: String,
    pub titulo: String,
    pub sinais_m73: Vec<String>,
    pub altura_inicial_px: u16,
    pub url_embutir: String,
    pub sandbox: String,
    pub referrer_policy: String,
}

/// Valida `cartao_app` (`C4-25.2/.3`), fixando `app_slug` estritamente pelo vínculo autenticado
/// da ferramenta MCP (jamais do payload), checando `cartoes_prefixos`, `M-73`, clamping de altura
/// (`80..=1200`) e sandbox sem `allow-popups*` nem `allow-top-navigation*`.
pub fn validar_cartao_app(
    app_slug_vinculado: &str,
    dominio_apps: &str,
    cartoes_prefixos: &[String],
    entrada: &CartaoAppEntrada,
) -> Result<CartaoAppValidado, ErroC4> {
    if !validar_slug_com_max(app_slug_vinculado, 32) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CARTAO_INVALIDO,
            "Slug vinculado inválido para cartão de app.",
        )
        .com_regra("C4-25.2"));
    }
    let caminho_val = validar_caminho_relativo(Some(&entrada.caminho_rel)).map_err(|_| {
        ErroC4::entrada_invalida(
            ERRO_APP_CARTAO_INVALIDO,
            "caminho_rel inválido ou contém parâmetro proibido em cartao_app.",
        )
        .com_regra("C4-25.2")
    })?;
    let casa_prefixo = cartoes_prefixos
        .iter()
        .any(|pref| caminho_casa_prefixo(&caminho_val, pref));
    if !casa_prefixo {
        return Err(ErroC4::proibido(
            ERRO_APP_CARTAO_INVALIDO,
            "caminho_rel fora dos prefixos declarados em cartoes_prefixos do app.",
        )
        .com_regra("C4-25.2"));
    }

    let tit_trim = entrada.titulo.trim();
    let tit_chars = tit_trim.chars().count();
    if tit_trim.is_empty() || tit_chars > 120 {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_CARTAO_INVALIDO,
            "titulo do cartão deve ter entre 1 e 120 caracteres.",
        )
        .com_regra("C4-25.2"));
    }
    let sinais_m73: Vec<String> = detectar_sinais_m73_completo(tit_trim)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let titulo_limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(tit_trim));

    let altura_clamped = entrada
        .altura_inicial_px
        .unwrap_or(u32::from(CARTAO_ALTURA_PADRAO_PX))
        .clamp(
            u32::from(CARTAO_ALTURA_MIN_PX),
            u32::from(CARTAO_ALTURA_MAX_PX),
        );
    let altura_inicial_px = u16::try_from(altura_clamped).unwrap_or(CARTAO_ALTURA_MAX_PX);

    Ok(CartaoAppValidado {
        app_slug: app_slug_vinculado.to_owned(),
        caminho_rel: caminho_val,
        titulo: titulo_limpo,
        sinais_m73,
        altura_inicial_px,
        url_embutir: format!("https://{app_slug_vinculado}.{dominio_apps}/_nucleo/embutir"),
        sandbox: SANDBOX_IFRAME_CARTAO.to_owned(),
        referrer_policy: "no-referrer".to_owned(),
    })
}

/// Estado do ciclo de vida de um cartão de confirmação em 2 passos (`C4-25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoCartaoConfirmacao {
    Pendente,
    Confirmado,
    Recusado,
    Expirado,
}

/// Cartão de confirmação em 2 passos vinculado ao titular com TTL rígido e anti-replay (`C4-25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct CartaoConfirmacao2Passos {
    pub cartao_id: String,
    pub app_slug: String,
    pub titular_pessoa: String,
    pub conversa_id: String,
    pub acao_resumo: String,
    pub estado: EstadoCartaoConfirmacao,
    pub criado_em: i64,
    pub expira_em: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decidido_em: Option<i64>,
}

/// Registro em memória com teto LRU `O(1)` de cartões de confirmação 2 passos, idempotência por
/// `cartao_id`, vínculo estrito ao titular e proteção anti-replay (`C4-25`).
#[derive(Debug, Clone)]
pub struct RegistroCartoesConfirmacao {
    cartoes: MapaExpiravelLru<String, CartaoConfirmacao2Passos>,
}

impl RegistroCartoesConfirmacao {
    pub fn novo(capacidade_max: usize) -> Self {
        Self {
            cartoes: MapaExpiravelLru::novo(capacidade_max),
        }
    }

    pub fn len(&self) -> usize {
        self.cartoes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cartoes.len() == 0
    }

    /// Cria um cartão `pendente` (idempotente se já existir com os mesmos parâmetros exatos;
    /// `409` se `cartao_id` colidir com parâmetros divergentes).
    #[allow(clippy::too_many_arguments)]
    pub fn criar_cartao(
        &mut self,
        cartao_id: &str,
        app_slug: &str,
        titular_pessoa: &str,
        conversa_id: &str,
        acao_resumo: &str,
        ttl_s: Option<i64>,
        agora_unix_s: i64,
    ) -> Result<CartaoConfirmacao2Passos, ErroC4> {
        if cartao_id.trim().is_empty()
            || cartao_id.len() > 128
            || tem_controle_ou_m73(cartao_id)
            || !validar_slug_com_max(app_slug, 32)
            || titular_pessoa.trim().is_empty()
            || tem_controle_ou_m73(titular_pessoa)
            || conversa_id.trim().is_empty()
            || tem_controle_ou_m73(conversa_id)
        {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_CARTAO_INVALIDO,
                "Parâmetros obrigatórios inválidos ao criar cartão de confirmação.",
            )
            .com_regra("C4-25"));
        }
        let ttl = ttl_s.unwrap_or(CARTAO_CONFIRMACAO_TTL_PADRAO_S);
        if !(1..=CARTAO_CONFIRMACAO_TTL_MAX_S).contains(&ttl) {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_CARTAO_INVALIDO,
                format!("TTL do cartão deve estar entre 1 e {CARTAO_CONFIRMACAO_TTL_MAX_S} s."),
            )
            .com_regra("C4-25"));
        }

        let resumo_limpo =
            remover_invisiveis_m73_extras(&remover_controles_e_ansi(acao_resumo.trim()));
        let (resumo_cortado, _) = truncar_utf8_chars(&resumo_limpo, 140);
        if resumo_cortado.trim().is_empty() {
            return Err(ErroC4::entrada_invalida(
                ERRO_APP_CARTAO_INVALIDO,
                "Resumo da ação do cartão não pode ser vazio.",
            )
            .com_regra("C4-25"));
        }

        let chave = cartao_id.to_owned();
        if let Some(existente) = self.cartoes.obter_mut(&chave) {
            if existente.app_slug == app_slug
                && existente.titular_pessoa == titular_pessoa
                && existente.conversa_id == conversa_id
                && existente.acao_resumo == resumo_cortado
            {
                return Ok(existente.clone());
            }
            return Err(ErroC4::conflito(
                ERRO_APP_CARTAO_CONFLITO,
                "cartao_id já registrado com parâmetros diferentes.",
            )
            .com_regra("C4-25"));
        }

        let cartao = CartaoConfirmacao2Passos {
            cartao_id: chave.clone(),
            app_slug: app_slug.to_owned(),
            titular_pessoa: titular_pessoa.to_owned(),
            conversa_id: conversa_id.to_owned(),
            acao_resumo: resumo_cortado.to_owned(),
            estado: EstadoCartaoConfirmacao::Pendente,
            criado_em: agora_unix_s,
            expira_em: agora_unix_s.saturating_add(ttl),
            decidido_em: None,
        };
        // Mantém o registro na LRU após expiração por uma janela adicional para barrar replay tardio.
        let retencao = cartao
            .expira_em
            .saturating_add(CARTAO_CONFIRMACAO_TTL_MAX_S);
        self.cartoes
            .inserir(chave, cartao.clone(), agora_unix_s, retencao, agora_unix_s);
        Ok(cartao)
    }

    /// Transita `pendente -> confirmado | recusado | expirado` com vínculo estrito ao titular,
    /// relógio fail-closed e proteção anti-replay (`C4-25`).
    pub fn decidir_cartao(
        &mut self,
        cartao_id: &str,
        ator_pessoa: &str,
        app_slug: &str,
        confirmar: bool,
        agora_unix_s: i64,
    ) -> Result<CartaoConfirmacao2Passos, ErroC4> {
        let chave = cartao_id.to_owned();
        let Some(cartao) = self.cartoes.obter_mut(&chave) else {
            return Err(ErroC4::nao_encontrado(
                ERRO_APP_CARTAO_INVALIDO,
                "Cartão de confirmação não encontrado.",
            )
            .com_regra("C4-25"));
        };

        if cartao.titular_pessoa != ator_pessoa || cartao.app_slug != app_slug {
            return Err(ErroC4::proibido(
                ERRO_APP_CARTAO_INVALIDO,
                "Cartão de confirmação pertence a outro titular ou app.",
            )
            .com_regra("C4-25"));
        }

        if cartao.estado != EstadoCartaoConfirmacao::Pendente {
            return Err(ErroC4::conflito(
                ERRO_APP_CARTAO_CONFLITO,
                "Cartão já foi decidido ou expirado (replay bloqueado).",
            )
            .com_regra("C4-25"));
        }

        // Relógio fail-closed: recuo de relógio ou expiração marca `Expirado`.
        if agora_unix_s < cartao.criado_em || agora_unix_s >= cartao.expira_em {
            cartao.estado = EstadoCartaoConfirmacao::Expirado;
            return Err(ErroC4::nova(
                410,
                ERRO_APP_CARTAO_EXPIRADO,
                "Cartão de confirmação expirado.",
                false,
                Some("C4-25"),
            ));
        }

        cartao.estado = if confirmar {
            EstadoCartaoConfirmacao::Confirmado
        } else {
            EstadoCartaoConfirmacao::Recusado
        };
        cartao.decidido_em = Some(agora_unix_s);
        Ok(cartao.clone())
    }
}

// ── C4-26: Avisos assinados de app com teto `60/h` delegados ao `C6-16` (`APP-36`, `CM-24`) ─

/// Destinatário fechado de `POST /api/v1/apps/{slug}/avisos` (`C4-26.3`):
/// aceita exatamente um modo — `{ pessoa }`, `{ pessoas }` (`1..=50`) ou `{ papel_app }` — com
/// `deny_unknown_fields` estrito em cada variante.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DestinoAvisoApp {
    UmaPessoa(DestinoUmaPessoa),
    ListaPessoas(DestinoListaPessoas),
    PorPapelApp(DestinoPorPapelApp),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct DestinoUmaPessoa {
    pub pessoa: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct DestinoListaPessoas {
    pub pessoas: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct DestinoPorPapelApp {
    pub papel_app: String,
}

/// Payload JSON estrito (`deny_unknown_fields`) de `POST /api/v1/apps/{slug}/avisos` (`C4-26.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PayloadAvisoApp {
    pub destino: DestinoAvisoApp,
    pub titulo: String,
    #[serde(default)]
    pub detalhe: String,
    #[serde(default)]
    pub grave: bool,
    #[serde(default)]
    pub caminho_app: Option<String>,
    #[serde(default)]
    pub assunto_id: Option<String>,
}

/// Envelope neutro de Push `M-16` (`CM-24`): **zero `titulo` ou `detalhe` do app** (`C4-26.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EnvelopePushNeutro {
    #[serde(rename = "ref")]
    pub referencia: String,
    pub cat: String,
    pub n: u32,
}

/// Delegação interna ao pipeline unificado `C6-16` do `CADERNO-6` (`zero` evento paralelo `app.aviso`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DelegacaoAvisoC6 {
    pub origem_tipo: String,
    pub origem_id: String,
    pub chave_dedupe: String,
    pub rota_destino: String,
    pub gravidade: GravidadeAviso,
    pub titulo_sanitizado: String,
    pub detalhe_sanitizado: String,
    pub sinais_m73: Vec<String>,
    pub destinatarios_autorizados: Vec<String>,
    pub evento_consumo_tipo: String,
    pub push_neutro: EnvelopePushNeutro,
    pub nonce_hash_sha256: String,
    pub nonce_expira_em: i64,
}

/// Pessoa elegível com papel ativo no app para filtragem silenciosa de destinatários (`C4-26.3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MembroAtivoApp {
    pub pessoa: String,
    pub papel_app: String,
    pub conta_ativa: bool,
}

/// Resultado de verificação da assinatura `x-nucleo-app-assinatura` (`C4-26.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssinaturaAvisoVerificada {
    pub timestamp_s: i64,
    pub nonce_hash_sha256: String,
}

/// Gera o cabeçalho `x-nucleo-app-assinatura: t=<unix_s>,n=<nonce>,sig=<hmac_sha256_hex>`
/// sobre `t || "\n" || n || "\n" || corpo_bruto_utf8` (`C4-26.2`).
pub fn assinar_aviso_app(
    segredo_hmac: &[u8],
    timestamp_s: i64,
    nonce: &str,
    corpo_bruto_utf8: &str,
) -> Result<String, ErroC4> {
    if segredo_hmac.len() < MIN_SEGREDO_HMAC_BYTES {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_AVISO_ASSINATURA_INVALIDA,
            "Segredo HMAC do app deve ter ao menos 32 bytes.",
        )
        .com_regra("C4-26.2"));
    }
    if !eh_nonce_aviso_valido(nonce) {
        return Err(ErroC4::entrada_invalida(
            ERRO_APP_AVISO_ASSINATURA_INVALIDA,
            "Nonce de aviso inválido (esperado 16..=128 chars [A-Za-z0-9_-]).",
        )
        .com_regra("C4-26.2"));
    }
    let mensagem = format!("{timestamp_s}\n{nonce}\n{corpo_bruto_utf8}");
    let mac = hmac_sha256(segredo_hmac, mensagem.as_bytes());
    let sig_hex = codificar_hex(&mac);
    Ok(format!("t={timestamp_s},n={nonce},sig={sig_hex}"))
}

fn eh_nonce_aviso_valido(n: &str) -> bool {
    (16..=128).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn eh_assunto_id_valido(s: &str) -> bool {
    (1..=AVISO_APP_ASSUNTO_MAX_LEN).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn decodificar_hex_32(hex: &str) -> Option<[u8; 32]> {
    if !eh_hex_minusculo_exato(hex, 64) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    let (pares, _) = bytes.as_chunks::<2>();
    for (idx, &[hi_b, lo_b]) in pares.iter().enumerate() {
        let hi = nibble_hex(hi_b)?;
        let lo = nibble_hex(lo_b)?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn nibble_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Verifica assinatura HMAC-SHA256 em tempo constante, janela `|agora - t| <= 300 s` e estado
/// `no_ar` do app (`C4-26.2`).
///
/// Sem oráculo de estado (R8): o formato do cabeçalho é conferido antes (só depende do que o
/// chamador mandou), mas o HMAC é **sempre** calculado e comparado, e `no_ar` e o tamanho do
/// segredo só são olhados depois, todos juntos, devolvendo o mesmo erro e a mesma mensagem
/// que uma assinatura errada. Assim app fora do ar, segredo curto e HMAC inválido levam o
/// mesmo caminho e o mesmo tempo.
pub fn verificar_assinatura_aviso_app(
    cabecalho: &str,
    segredo_hmac: &[u8],
    corpo_bruto_utf8: &str,
    app_no_ar: bool,
    agora_unix_s: i64,
) -> Result<AssinaturaAvisoVerificada, ErroC4> {
    let erro_auth = |msg: &str| {
        ErroC4::nao_autenticado(ERRO_APP_AVISO_ASSINATURA_INVALIDA, msg).com_regra("C4-26.2")
    };

    if cabecalho.trim().is_empty() {
        return Err(erro_auth("Assinatura de aviso ausente."));
    }

    let mut t_opt: Option<i64> = None;
    let mut n_opt: Option<&str> = None;
    let mut sig_opt: Option<&str> = None;

    for parte in cabecalho.split(',') {
        let Some((k, v)) = parte.trim().split_once('=') else {
            return Err(erro_auth("Formato inválido em x-nucleo-app-assinatura."));
        };
        let chave = k.trim();
        let val = v.trim();
        match chave {
            "t" if t_opt.is_none() => {
                let parsed: i64 = val
                    .parse()
                    .map_err(|_| erro_auth("Timestamp inválido na assinatura."))?;
                t_opt = Some(parsed);
            }
            "n" if n_opt.is_none() => {
                if !eh_nonce_aviso_valido(val) {
                    return Err(erro_auth("Nonce inválido na assinatura."));
                }
                n_opt = Some(val);
            }
            "sig" if sig_opt.is_none() => {
                sig_opt = Some(val);
            }
            _ => {
                return Err(erro_auth("Campo desconhecido ou duplicado na assinatura."));
            }
        }
    }

    let (Some(timestamp_s), Some(nonce), Some(sig_hex)) = (t_opt, n_opt, sig_opt) else {
        return Err(erro_auth(
            "Campos obrigatórios t, n ou sig ausentes na assinatura.",
        ));
    };

    // Janela de `5 minutos` (`|agora - t| <= 300 s`, sem overflow via `abs_diff`).
    if agora_unix_s.abs_diff(timestamp_s) > AVISO_APP_JANELA_ASSINATURA_S as u64 {
        return Err(erro_auth(
            "Assinatura fora da janela permitida de 5 minutos.",
        ));
    }

    let Some(sig_bytes) = decodificar_hex_32(sig_hex) else {
        return Err(erro_auth("Assinatura HMAC malformada (esperado 64 hex)."));
    };

    // R8: HMAC sempre calculado e comparado; estado do app e tamanho do segredo só depois,
    // sem curto-circuito (`&` em bool, não `&&`), e com o mesmo erro.
    let mensagem = format!("{timestamp_s}\n{nonce}\n{corpo_bruto_utf8}");
    let esperado = hmac_sha256(segredo_hmac, mensagem.as_bytes());
    let hmac_ok = igual_tempo_constante_32(&esperado, &sig_bytes);
    let segredo_ok = segredo_hmac.len() >= MIN_SEGREDO_HMAC_BYTES;
    if !(hmac_ok & segredo_ok & app_no_ar) {
        return Err(erro_auth("Assinatura HMAC de aviso de app inválida."));
    }

    Ok(AssinaturaAvisoVerificada {
        timestamp_s,
        nonce_hash_sha256: sha256_hex(nonce.as_bytes()),
    })
}

/// Controlador puro de avisos assinados de app com anti-replay de nonces (`>= 1 h`) e
/// rate-limit `60/h` por app em LRU `O(1)` amortizado fail-closed (`C4-26`).
#[derive(Debug, Clone)]
pub struct ControladorAvisosAppLru {
    taxa_por_app: LimitadorJanelaLru<String>,
    nonces_vistos: MapaExpiravelLru<(String, String), ()>,
}

impl ControladorAvisosAppLru {
    pub fn novo(capacidade_apps: usize, capacidade_nonces: usize) -> Self {
        Self {
            taxa_por_app: LimitadorJanelaLru::novo(
                capacidade_apps,
                AVISO_APP_LIMITE_HORA,
                JANELA_HORA_S,
            ),
            nonces_vistos: MapaExpiravelLru::novo(capacidade_nonces),
        }
    }

    pub fn apps_ativos_taxa(&self) -> usize {
        self.taxa_por_app.chaves_ativas()
    }

    pub fn nonces_ativos(&self) -> usize {
        self.nonces_vistos.len()
    }

    pub fn podar_app_se_vazio(&mut self, app_slug: &str, agora_s: i64) -> bool {
        self.taxa_por_app
            .podar_chave_se_vazia(&app_slug.to_owned(), agora_s)
    }

    /// Processa integralmente `POST /api/v1/apps/{slug}/avisos` (`C4-26`):
    /// 1. autentica HMAC + janela `5 min` + estado `no_ar`;
    /// 2. analisa e valida payload estrito (`destino <= 50`, `titulo <= 140`, `detalhe <= 300`,
    ///    redação de segredos `C5-42.4` e `M-73`, `caminho_app`, `assunto_id`);
    /// 3. verifica anti-replay por `(app_slug, SHA-256(nonce))` (`409 app.aviso_repetido`);
    /// 4. aplica teto `60/h` por app em LRU `O(1)` fail-closed (`429 app.limite_avisos` + `Retry-After`);
    /// 5. filtra destinatários silenciosamente contra membros ativos do app e devolve delegação
    ///    canônica ao pipeline `C6-16` com Push neutro `M-16`.
    #[allow(clippy::too_many_arguments)]
    pub fn processar_aviso(
        &mut self,
        app_slug: &str,
        cabecalho_assinatura: &str,
        corpo_bruto_utf8: &str,
        segredo_hmac: &[u8],
        app_no_ar: bool,
        membros_ativos_app: &[MembroAtivoApp],
        redator: &RedatorSegredos,
        agora_unix_s: i64,
    ) -> Result<DelegacaoAvisoC6, (ErroC4, Option<i64>)> {
        if !validar_slug_com_max(app_slug, 32) {
            return Err((
                ErroC4::entrada_invalida(ERRO_APP_AVISO_PAYLOAD_INVALIDO, "Slug de app inválido.")
                    .com_regra("C4-26.1"),
                None,
            ));
        }

        // 1. Autenticação HMAC-SHA256 e janela de 5 minutos.
        let verif = verificar_assinatura_aviso_app(
            cabecalho_assinatura,
            segredo_hmac,
            corpo_bruto_utf8,
            app_no_ar,
            agora_unix_s,
        )
        .map_err(|e| (e, None))?;

        // 2. Parse estrito do payload JSON (`deny_unknown_fields`).
        let payload: PayloadAvisoApp = serde_json::from_str(corpo_bruto_utf8).map_err(|_| {
            (
                ErroC4::entrada_invalida(
                    ERRO_APP_AVISO_PAYLOAD_INVALIDO,
                    "Payload JSON de aviso inválido ou contém campos desconhecidos.",
                )
                .com_regra("C4-26.3"),
                None,
            )
        })?;

        // Valida destinatários (`<= 50` contas na lista).
        match &payload.destino {
            DestinoAvisoApp::UmaPessoa(DestinoUmaPessoa { pessoa }) if pessoa.trim().is_empty() => {
                return Err((
                    ErroC4::entrada_invalida(
                        ERRO_APP_AVISO_DESTINO_INVALIDO,
                        "Destinatário pessoa não pode ser vazio.",
                    )
                    .com_regra("C4-26.3"),
                    None,
                ));
            }
            DestinoAvisoApp::ListaPessoas(DestinoListaPessoas { pessoas })
                if pessoas.is_empty() || pessoas.len() > AVISO_APP_MAX_DESTINATARIOS =>
            {
                return Err((
                    ErroC4::entrada_invalida(
                        ERRO_APP_AVISO_DESTINO_INVALIDO,
                        format!(
                            "destino.pessoas deve conter entre 1 e {AVISO_APP_MAX_DESTINATARIOS} contas."
                        ),
                    )
                    .com_regra("C4-26.3"),
                    None,
                ));
            }
            DestinoAvisoApp::PorPapelApp(DestinoPorPapelApp { papel_app })
                if papel_app.trim().is_empty() =>
            {
                return Err((
                    ErroC4::entrada_invalida(
                        ERRO_APP_AVISO_DESTINO_INVALIDO,
                        "destino.papel_app não pode ser vazio.",
                    )
                    .com_regra("C4-26.3"),
                    None,
                ));
            }
            _ => {}
        }

        // Valida título (`1..=140`), detalhe (`0..=300`), caminho_app e assunto_id.
        let tit_chars = payload.titulo.trim().chars().count();
        if tit_chars == 0 || tit_chars > AVISO_APP_TITULO_MAX_CHARS {
            return Err((
                ErroC4::entrada_invalida(
                    ERRO_APP_AVISO_PAYLOAD_INVALIDO,
                    format!("titulo deve ter entre 1 e {AVISO_APP_TITULO_MAX_CHARS} caracteres."),
                )
                .com_regra("C4-26.3"),
                None,
            ));
        }
        if payload.detalhe.chars().count() > AVISO_APP_DETALHE_MAX_CHARS {
            return Err((
                ErroC4::entrada_invalida(
                    ERRO_APP_AVISO_PAYLOAD_INVALIDO,
                    format!("detalhe excede {AVISO_APP_DETALHE_MAX_CHARS} caracteres."),
                )
                .com_regra("C4-26.3"),
                None,
            ));
        }
        if let Some(cam) = payload.caminho_app.as_deref() {
            validar_caminho_relativo(Some(cam)).map_err(|_| {
                (
                    ErroC4::entrada_invalida(
                        ERRO_APP_AVISO_PAYLOAD_INVALIDO,
                        "caminho_app inválido em aviso de app.",
                    )
                    .com_regra("C4-26.3"),
                    None,
                )
            })?;
        }
        if let Some(assunto) = payload.assunto_id.as_deref()
            && !eh_assunto_id_valido(assunto)
        {
            return Err((
                ErroC4::entrada_invalida(
                    ERRO_APP_AVISO_PAYLOAD_INVALIDO,
                    "assunto_id inválido (esperado ^[a-zA-Z0-9._:-]{1,64}$).",
                )
                .com_regra("C4-26.3"),
                None,
            ));
        }

        // 3. Anti-replay de nonce (retenção >= 3600 s).
        let chave_nonce = (app_slug.to_owned(), verif.nonce_hash_sha256.clone());
        if self.nonces_vistos.contem_ativo(&chave_nonce, agora_unix_s) {
            return Err((
                ErroC4::conflito(
                    ERRO_APP_AVISO_REPETIDO,
                    "Nonce de aviso já utilizado (replay bloqueado).",
                )
                .com_regra("C4-26.2"),
                None,
            ));
        }

        // 4. Rate-limit `60/h` por app em LRU `O(1)` fail-closed.
        match self
            .taxa_por_app
            .tentar_registrar(app_slug.to_owned(), agora_unix_s)
        {
            DecisaoJanelaLru::Permitido { .. } => {}
            DecisaoJanelaLru::Bloqueado { retry_after_s } => {
                return Err((
                    ErroC4::muitas_requisicoes(
                        ERRO_APP_LIMITE_AVISOS,
                        "Limite de 60 avisos por hora atingido para este app.",
                    )
                    .com_regra("C4-26.3"),
                    Some(retry_after_s),
                ));
            }
        }

        let nonce_expira_em = agora_unix_s.saturating_add(AVISO_APP_RETENCAO_NONCE_MIN_S);
        self.nonces_vistos
            .inserir(chave_nonce, (), agora_unix_s, nonce_expira_em, agora_unix_s);

        // 5. Redação de segredos e sinais `M-73` (camada completa) sobre título e detalhe.
        let red_titulo = redator.redigir(payload.titulo.trim());
        let red_detalhe = redator.redigir(payload.detalhe.trim());
        let mut sinais_m73 = red_titulo.sinais_texto;
        for s in red_detalhe.sinais_texto {
            if !sinais_m73.iter().any(|x| x == &s) {
                sinais_m73.push(s);
            }
        }
        for s in detectar_sinais_m73_completo(payload.titulo.trim())
            .into_iter()
            .chain(detectar_sinais_m73_completo(payload.detalhe.trim()))
        {
            if !sinais_m73.iter().any(|x| x == s) {
                sinais_m73.push(s.to_owned());
            }
        }
        let tit_limpo = remover_invisiveis_m73_extras(&remover_controles_e_ansi(&red_titulo.texto));
        let (tit_final, _) = truncar_utf8_chars(&tit_limpo, AVISO_APP_TITULO_MAX_CHARS);
        let det_limpo =
            remover_invisiveis_m73_extras(&remover_controles_e_ansi(&red_detalhe.texto));
        let (det_final, _) = truncar_utf8_chars(&det_limpo, AVISO_APP_DETALHE_MAX_CHARS);

        // 6. Filtragem silenciosa de destinatários autorizados (sem oráculo para contas externas).
        let mut destinatarios_autorizados: Vec<String> = Vec::new();
        match &payload.destino {
            DestinoAvisoApp::UmaPessoa(DestinoUmaPessoa { pessoa }) => {
                if membros_ativos_app
                    .iter()
                    .any(|m| m.conta_ativa && m.pessoa == *pessoa)
                {
                    destinatarios_autorizados.push(pessoa.clone());
                }
            }
            DestinoAvisoApp::ListaPessoas(DestinoListaPessoas { pessoas }) => {
                for p in pessoas {
                    if membros_ativos_app
                        .iter()
                        .any(|m| m.conta_ativa && m.pessoa == *p)
                        && !destinatarios_autorizados.iter().any(|d| d == p)
                    {
                        destinatarios_autorizados.push(p.clone());
                    }
                }
            }
            DestinoAvisoApp::PorPapelApp(DestinoPorPapelApp { papel_app }) => {
                for m in membros_ativos_app {
                    if m.conta_ativa
                        && m.papel_app == *papel_app
                        && !destinatarios_autorizados.iter().any(|d| d == &m.pessoa)
                    {
                        destinatarios_autorizados.push(m.pessoa.clone());
                    }
                }
            }
        }

        // 7. Delegação canônica ao pipeline C6-16 (rota validada, evento `aviso.criado`, Push neutro M-16).
        let rota_destino =
            validar_rota_destino(&format!("/apps/{app_slug}/abrir")).map_err(|e| {
                (
                    ErroC4::entrada_invalida(ERRO_APP_AVISO_PAYLOAD_INVALIDO, e.mensagem)
                        .com_regra("C4-26.4"),
                    None,
                )
            })?;
        let ref_push = gerar_ref_push().map_err(|e| {
            (
                ErroC4::erro_interno(ERRO_HOSPEDAGEM_ENTROPIA_INDISPONIVEL, e.mensagem)
                    .com_regra("C4-26.4"),
                None,
            )
        })?;

        Ok(DelegacaoAvisoC6 {
            origem_tipo: "app".to_owned(),
            origem_id: app_slug.to_owned(),
            chave_dedupe: payload.assunto_id.unwrap_or_default(),
            rota_destino,
            gravidade: if payload.grave {
                GravidadeAviso::Critico
            } else {
                GravidadeAviso::Info
            },
            titulo_sanitizado: tit_final.to_owned(),
            detalhe_sanitizado: det_final.to_owned(),
            sinais_m73,
            destinatarios_autorizados,
            evento_consumo_tipo: "aviso.criado".to_owned(),
            push_neutro: EnvelopePushNeutro {
                referencia: ref_push,
                cat: "aviso".to_owned(),
                n: 1,
            },
            nonce_hash_sha256: verif.nonce_hash_sha256,
            nonce_expira_em,
        })
    }
}

// ── C4-37: Matriz consolidada de papéis e autorização ───────────────────────────────────────

/// Tipo de ator autenticado ou anônimo avaliado na matriz `C4-37`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TipoAtorC4 {
    Pessoa,
    Servico,
    VisitanteAnonimo,
}

/// Papel efetivo da pessoa na área de origem do recurso (`C4-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapelAreaC4 {
    Administrador,
    Operador,
    SomenteLeitura,
    Nenhum,
}

/// Todas as classes de operação cobertas pela matriz normativa `C4-37`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operacao", rename_all = "snake_case")]
pub enum OperacaoC4 {
    ListarApps,
    VerApp { slug: String },
    LerFixados,
    AtualizarFixados { slugs: Vec<String> },
    EmitirBilheteApp { slug: String },
    PublicarApp,
    PararApp,
    ApagarApp,
    GerirAcessosApp,
    LiberarPalcoApp,
    LerChavesApp,
    GravarOuRemoverChaveApp,
    GerirAtalhosApp { mutacao: bool },
    VerManifestosApps,
    VerRegistrosOuTarefasApp,
    PonteAppRascunhoOuTela,
    AbrirRascunhoConversa,
    LerTelasApps,
    UsarMcpApp,
    EnviarAvisoAssinadoApp,
    AcessarRotaPublicaOuWebhookApp,
    ListarPublicados,
    GerirPublicadoTime { mutacao: bool },
    AbrirPublicadoTime,
    ExporPublicadoExterno,
    LiberarPublicadoPub15,
    AbrirPublicadoSenha { via_portal: bool },
    AbrirPublicadoPublico,
    AbrirPreviaIsolada,
}

/// Contexto de autorização avaliado de forma pura contra a matriz `C4-37`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ContextoAutorizacaoC4 {
    pub tipo_ator: TipoAtorC4,
    #[serde(default)]
    pub conta: Option<ContaAcessoApp>,
    /// `None` representa sessão Web; `Some(...)` representa aparelho pareado.
    #[serde(default)]
    pub escopo_aparelho: Option<EscopoAparelho>,
    #[serde(default)]
    pub nivel3_validado: bool,
    #[serde(default)]
    pub tela_segura: bool,
    pub papel_area: PapelAreaC4,
    #[serde(default)]
    pub acesso_app_autorizado: bool,
    #[serde(default)]
    pub slugs_apps_autorizados: Vec<String>,
    #[serde(default)]
    pub hmac_app_valido: bool,
}

/// Decisão consolidada da matriz `C4-37`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisaoAutorizacaoC4 {
    Permitido,
    PermitidoPendenteLiberacaoPub15,
    PermitidoSemIdentidade,
    PermitidoViaSenhaExterna,
}

fn exigir_pessoa_ativa(ctx: &ContextoAutorizacaoC4) -> Result<&ContaAcessoApp, ErroC4> {
    match ctx.tipo_ator {
        TipoAtorC4::VisitanteAnonimo => Err(ErroC4::nao_autenticado(
            ERRO_ACESSO_NAO_AUTENTICADO,
            "Autenticação humana obrigatória.",
        )
        .com_regra("C4-37")),
        TipoAtorC4::Servico => Err(ErroC4::proibido(
            ERRO_ACESSO_PROIBIDO,
            "Conta de serviço (tipo_ator == servico) não pode executar esta operação.",
        )
        .com_regra("C4-37")),
        TipoAtorC4::Pessoa => match ctx.conta.as_ref() {
            Some(c) if c.estado == EstadoConta::Ativa => Ok(c),
            _ => Err(ErroC4::nao_autenticado(
                ERRO_ACESSO_NAO_AUTENTICADO,
                "Conta inativa, suspensa ou ausente.",
            )
            .com_regra("C4-37")),
        },
    }
}

fn exigir_admin_n3(ctx: &ContextoAutorizacaoC4, exige_tela_segura: bool) -> Result<(), ErroC4> {
    let conta = exigir_pessoa_ativa(ctx)?;
    if conta.escopo_acesso == EscopoAcesso::SoApps {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_SOMENTE_APPS,
            "Conta somente_apps bloqueada em operação administrativa.",
        )
        .com_regra("C4-37"));
    }
    if conta.papel != PapelConta::Administrador {
        return Err(
            ErroC4::proibido(ERRO_ACESSO_PROIBIDO, "Operação exclusiva de administrador.")
                .com_regra("C4-37"),
        );
    }
    if let Some(ap) = ctx.escopo_aparelho
        && ap != EscopoAparelho::Admin
    {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_PROIBIDO,
            "Operação exige aparelho com escopo admin.",
        )
        .com_regra("C4-37"));
    }
    if !ctx.nivel3_validado {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_NIVEL3_OBRIGATORIO,
            "Operação exige confirmação Nível 3 administrativa (CM-27).",
        )
        .com_regra("C4-37"));
    }
    if exige_tela_segura && !ctx.tela_segura {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_TELA_SEGURA_OBRIGATORIA,
            "Operação exige tela segura (CM-43.2).",
        )
        .com_regra("C4-37"));
    }
    Ok(())
}

fn exigir_aparelho_operacao_ou_admin(ctx: &ContextoAutorizacaoC4) -> Result<(), ErroC4> {
    if ctx.escopo_aparelho == Some(EscopoAparelho::Leitura) {
        return Err(ErroC4::proibido(
            ERRO_ACESSO_PROIBIDO,
            "Aparelho com escopo leitura não pode executar mutações.",
        )
        .com_regra("C4-37"));
    }
    Ok(())
}

fn eh_slug_app_rota_valido(slug: &str) -> bool {
    validar_slug_com_max(slug, 32)
        && !matches!(slug, "fixados" | "manifestos" | "atalhos" | "telas")
}

/// Avaliador puro da matriz consolidada de papéis e autorização (`C4-37`), cobrindo
/// `administrador`, `usuario` (`completo`, `operador`/`somente_leitura`), `so_apps`, `servico`,
/// visitante anônimo, escopo de aparelho e Nível 3.
pub fn avaliar_autorizacao_c4(
    op: &OperacaoC4,
    ctx: &ContextoAutorizacaoC4,
) -> Result<DecisaoAutorizacaoC4, ErroC4> {
    match op {
        // Subcaminhos públicos/webhooks e publicado público: abertos sem identidade.
        OperacaoC4::AcessarRotaPublicaOuWebhookApp | OperacaoC4::AbrirPublicadoPublico => {
            Ok(DecisaoAutorizacaoC4::PermitidoSemIdentidade)
        }

        // Avisos assinados: exclusivamente HMAC válido do próprio app.
        OperacaoC4::EnviarAvisoAssinadoApp => {
            if ctx.hmac_app_valido {
                Ok(DecisaoAutorizacaoC4::Permitido)
            } else {
                Err(ErroC4::nao_autenticado(
                    ERRO_APP_AVISO_ASSINATURA_INVALIDA,
                    "Envio de aviso de app exige assinatura HMAC válida do app.",
                )
                .com_regra("C4-37"))
            }
        }

        // Rotas na allowlist `so_apps` (`C3-18.1` + `C4-12.4`).
        OperacaoC4::ListarApps => {
            let _ = exigir_pessoa_ativa(ctx)?;
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::VerApp { slug } => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if !eh_slug_app_rota_valido(slug) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                    "Slug de app inválido.",
                )
                .com_regra("C4-37"));
            }
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                verificar_guarda_so_apps(
                    conta.escopo_acesso,
                    "GET",
                    &format!("/api/v1/apps/{slug}"),
                    &ctx.slugs_apps_autorizados,
                    None,
                    ctx.escopo_aparelho,
                )?;
                return Ok(DecisaoAutorizacaoC4::Permitido);
            }
            if conta.papel == PapelConta::Administrador || ctx.acesso_app_autorizado {
                Ok(DecisaoAutorizacaoC4::Permitido)
            } else {
                Err(ErroC4::proibido(
                    ERRO_APP_ACESSO_NEGADO,
                    "Pessoa sem acesso ao app solicitado.",
                )
                .com_regra("C4-37"))
            }
        }
        OperacaoC4::LerFixados => {
            let _ = exigir_pessoa_ativa(ctx)?;
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::AtualizarFixados { slugs } => {
            let conta = exigir_pessoa_ativa(ctx)?;
            for slug in slugs {
                if !eh_slug_app_rota_valido(slug) {
                    return Err(ErroC4::entrada_invalida(
                        ERRO_APP_FIXADOS_NAO_AUTORIZADO,
                        format!("Slug inválido em fixados: \"{slug}\"."),
                    )
                    .com_regra("C4-37"));
                }
            }
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                verificar_guarda_so_apps(
                    conta.escopo_acesso,
                    "PUT",
                    "/api/v1/apps/fixados",
                    &ctx.slugs_apps_autorizados,
                    Some(slugs.as_slice()),
                    ctx.escopo_aparelho,
                )?;
                return Ok(DecisaoAutorizacaoC4::Permitido);
            }
            exigir_aparelho_operacao_ou_admin(ctx)?;
            if conta.papel != PapelConta::Administrador {
                for slug in slugs {
                    if !ctx.slugs_apps_autorizados.iter().any(|a| a == slug) {
                        return Err(ErroC4::proibido(
                            ERRO_APP_FIXADOS_NAO_AUTORIZADO,
                            format!("Pessoa não tem acesso autorizado ao app \"{slug}\"."),
                        )
                        .com_regra("C4-37"));
                    }
                }
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::EmitirBilheteApp { slug } => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if !eh_slug_app_rota_valido(slug) {
                return Err(ErroC4::entrada_invalida(
                    ERRO_HOSPEDAGEM_CAMINHO_INVALIDO,
                    "Slug de app inválido para emissão de bilhete.",
                )
                .com_regra("C4-37"));
            }
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                verificar_guarda_so_apps(
                    conta.escopo_acesso,
                    "POST",
                    &format!("/api/v1/apps/{slug}/bilhete"),
                    &ctx.slugs_apps_autorizados,
                    None,
                    ctx.escopo_aparelho,
                )?;
                exigir_aparelho_operacao_ou_admin(ctx)?;
                return Ok(DecisaoAutorizacaoC4::Permitido);
            }
            exigir_aparelho_operacao_ou_admin(ctx)?;
            if conta.papel == PapelConta::Administrador || ctx.acesso_app_autorizado {
                Ok(DecisaoAutorizacaoC4::Permitido)
            } else {
                Err(ErroC4::proibido(
                    ERRO_APP_ACESSO_NEGADO,
                    "Pessoa sem permissão para emitir bilhete deste app.",
                )
                .com_regra("C4-37"))
            }
        }

        // Operações administrativas Nível 3 (+ aparelho admin).
        OperacaoC4::PublicarApp
        | OperacaoC4::PararApp
        | OperacaoC4::ApagarApp
        | OperacaoC4::GerirAcessosApp
        | OperacaoC4::LiberarPalcoApp
        | OperacaoC4::LiberarPublicadoPub15 => {
            exigir_admin_n3(ctx, false)?;
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::GravarOuRemoverChaveApp => {
            exigir_admin_n3(ctx, true)?;
            Ok(DecisaoAutorizacaoC4::Permitido)
        }

        // Operações administrativas sem Nível 3 obrigatório.
        OperacaoC4::LerChavesApp
        | OperacaoC4::VerManifestosApps
        | OperacaoC4::VerRegistrosOuTarefasApp => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps bloqueada nesta rota administrativa.",
                )
                .com_regra("C4-37"));
            }
            if conta.papel != PapelConta::Administrador {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_PROIBIDO,
                    "Operação exclusiva de administrador.",
                )
                .com_regra("C4-37"));
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::GerirAtalhosApp { mutacao } => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps bloqueada em /api/v1/apps/atalhos.",
                )
                .com_regra("C4-37"));
            }
            if *mutacao {
                if conta.papel != PapelConta::Administrador {
                    return Err(ErroC4::proibido(
                        ERRO_ACESSO_PROIBIDO,
                        "Alterar atalhos exige papel administrador.",
                    )
                    .com_regra("C4-37"));
                }
                exigir_aparelho_operacao_ou_admin(ctx)?;
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }

        // Ponte `/_nucleo/ponte/*` no host do app e MCP/conversas.
        OperacaoC4::PonteAppRascunhoOuTela => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if !(conta.papel == PapelConta::Administrador || ctx.acesso_app_autorizado) {
                let codigo = if conta.escopo_acesso == EscopoAcesso::SoApps {
                    ERRO_ACESSO_SOMENTE_APPS
                } else {
                    ERRO_APP_ACESSO_NEGADO
                };
                return Err(
                    ErroC4::proibido(codigo, "Sem acesso ao app na ponte.").com_regra("C4-37")
                );
            }
            exigir_aparelho_operacao_ou_admin(ctx)?;
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::AbrirRascunhoConversa | OperacaoC4::LerTelasApps | OperacaoC4::UsarMcpApp => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps não tem acesso a conversas, telas ou MCP de conversa.",
                )
                .com_regra("C4-37"));
            }
            if matches!(
                op,
                OperacaoC4::AbrirRascunhoConversa | OperacaoC4::UsarMcpApp
            ) {
                exigir_aparelho_operacao_ou_admin(ctx)?;
            }
            if matches!(op, OperacaoC4::UsarMcpApp)
                && conta.papel != PapelConta::Administrador
                && !ctx.acesso_app_autorizado
            {
                return Err(ErroC4::proibido(
                    ERRO_APP_ACESSO_NEGADO,
                    "Pessoa sem acesso autorizado ao app para uso de MCP.",
                )
                .com_regra("C4-37"));
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }

        // Publicados e prévia isolada (`so_apps` sempre `403 acesso.somente_apps` no portal).
        OperacaoC4::ListarPublicados | OperacaoC4::AbrirPublicadoTime => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps bloqueada em publicados.",
                )
                .com_regra("C4-37"));
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::GerirPublicadoTime { mutacao } => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps bloqueada em publicados.",
                )
                .com_regra("C4-37"));
            }
            if *mutacao {
                exigir_aparelho_operacao_ou_admin(ctx)?;
                if conta.papel != PapelConta::Administrador
                    && !matches!(
                        ctx.papel_area,
                        PapelAreaC4::Administrador | PapelAreaC4::Operador
                    )
                {
                    return Err(ErroC4::proibido(
                        ERRO_ACESSO_PROIBIDO,
                        "Mutação de publicado exige administrador ou membro operador na área.",
                    )
                    .com_regra("C4-37"));
                }
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::ExporPublicadoExterno => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps não pode expor publicados.",
                )
                .com_regra("C4-37"));
            }
            exigir_aparelho_operacao_ou_admin(ctx)?;
            if conta.papel == PapelConta::Administrador {
                if let Some(ap) = ctx.escopo_aparelho
                    && ap != EscopoAparelho::Admin
                {
                    return Err(ErroC4::proibido(
                        ERRO_ACESSO_PROIBIDO,
                        "Liberação imediata exige aparelho admin.",
                    )
                    .com_regra("C4-37"));
                }
                if !ctx.nivel3_validado {
                    return Err(ErroC4::proibido(
                        ERRO_ACESSO_NIVEL3_OBRIGATORIO,
                        "Expor publicado externamente como admin exige Nível 3 (PUB-15).",
                    )
                    .com_regra("C4-37"));
                }
                return Ok(DecisaoAutorizacaoC4::Permitido);
            }
            // Membro operador na área cria pendente (fica `time` até admin liberar `PUB-15`).
            if matches!(
                ctx.papel_area,
                PapelAreaC4::Administrador | PapelAreaC4::Operador
            ) {
                Ok(DecisaoAutorizacaoC4::PermitidoPendenteLiberacaoPub15)
            } else {
                Err(ErroC4::proibido(
                    ERRO_ACESSO_PROIBIDO,
                    "Membro somente leitura ou fora da área não pode expor publicado.",
                )
                .com_regra("C4-37"))
            }
        }
        OperacaoC4::AbrirPublicadoSenha { via_portal } => {
            if !*via_portal {
                return Ok(DecisaoAutorizacaoC4::PermitidoViaSenhaExterna);
            }
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps não abre publicado via portal (use senha externa).",
                )
                .com_regra("C4-37"));
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
        OperacaoC4::AbrirPreviaIsolada => {
            let conta = exigir_pessoa_ativa(ctx)?;
            if conta.escopo_acesso == EscopoAcesso::SoApps {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_SOMENTE_APPS,
                    "Conta somente_apps bloqueada em prévia HTML isolada.",
                )
                .com_regra("C4-37"));
            }
            if conta.papel != PapelConta::Administrador && ctx.papel_area == PapelAreaC4::Nenhum {
                return Err(ErroC4::proibido(
                    ERRO_ACESSO_PROIBIDO,
                    "Prévia isolada exige acesso ativo à área.",
                )
                .com_regra("C4-37"));
            }
            Ok(DecisaoAutorizacaoC4::Permitido)
        }
    }
}
