#![forbid(unsafe_code)]
//! Intermediário do servidor para conta pessoal de chave de API compartilhada (`F8`,
//! `docs/contas-compartilhadas.md` §2.9, migração núcleo `087`, contrato revisão `11`).
//!
//! A chave do cofre nunca vai para o nó de quem recebeu a concessão: o nó cria um perfil
//! `sem_credencial` com ouvinte HTTP/1.1 local (`127.0.0.1:0`) e leva cada chamada ao servidor
//! pelo canal WS autenticado (`repasse.abrir`, `repasse.ler`, `repasse.cancelar`).
//! O servidor valida a sessão, a concessão viva, o teto diário (F7), o destino da lista fechada
//! de `dados/agentes.toml` e os limites, injeta a chave via [`nucleo_segredo::Segredo`] num
//! buffer [`Zeroizing`] e repassa ao fornecedor sobre `tokio-rustls` sem seguir redirecionamento
//! nem expor a chave em logs, erros ou respostas (varredura de eco em cabeçalhos e corpo).

use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use motor_contrato::contrato as ct;
use nucleo_segredo::{MASCARA, Segredo};
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::agentes_catalogo::{CatalogoAgentes, DestinoRepasse};
use crate::agentes_contas::{
    auditar_agentes, encaminhar_no, erro_com_detalhes, escopo_cofre_chave, escopo_cofre_conta,
    garantir_no_em_nos_usuarios_so, nome_perfil_para_conta, traduzir_erro_sql,
};
use crate::api::ErroApi;
use crate::banco::NOS;
use crate::canal::No;
use crate::{Srv, util};

/// Teto do bloco de cabeçalhos HTTP recebidos do fornecedor (`64 KiB`).
const TETO_CABECALHOS_FORNECEDOR: usize = 64 * 1024;
/// Capacidade do canal de partes em memória por repasse ativo.
const FILA_PARTES_REPASSE: usize = 8;

/// Cabeçalhos nunca aceitos do nó nem encaminhados ao fornecedor, mesmo que venham na chamada.
const CABECALHOS_PROIBIDOS_ENTRADA: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "cookie",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "expect",
    "te",
    "trailer",
    "upgrade",
    "keep-alive",
];

/// Cabeçalhos da resposta do fornecedor que não voltam ao nó (framing/segredos de sessão HTTP).
const CABECALHOS_OMITIDOS_RESPOSTA: &[&str] = &[
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "te",
    "trailer",
    "upgrade",
    "set-cookie",
];

/// Redirecionamento de destino + raiz TLS usado apenas por testes com fornecedor falso local.
#[derive(Clone)]
pub struct FornecedorTesteRepasse {
    pub porta_local: u16,
    pub raiz_tls_der: Vec<u8>,
    /// Prazos opcionais mais curtos para exercitar timeouts em testes sem esperar 120 s.
    pub prazo_primeiro_byte: Option<Duration>,
    pub prazo_entre_partes: Option<Duration>,
}

/// Estado em memória dos repasses em andamento e da janela de taxa por `(pessoa, conta_id)`.
#[derive(Default)]
pub struct GerenciadorRepasse {
    ativos: Mutex<HashMap<String, Arc<RepasseAtivo>>>,
    taxa: Mutex<HashMap<(String, String), VecDeque<Instant>>>,
    fornecedor_teste: Mutex<Option<FornecedorTesteRepasse>>,
    tls_padrao: Mutex<Option<Arc<rustls::ClientConfig>>>,
}

/// Metadados leves para auditoria e controle sem reter o receptor `mpsc` do fluxo.
#[derive(Clone)]
struct MetaAuditoriaRepasse {
    no_id: String,
    sessao_id: String,
    concessao_id: String,
    conta_id: String,
    pessoa: String,
    provedor: String,
    metodo: String,
    host: String,
    caminho: String,
    bytes_ida: usize,
    inicio: Instant,
    estado: Arc<Mutex<EstadoFluxo>>,
}

struct FilaLeitura {
    rx: mpsc::Receiver<EventoFluxo>,
    /// Parte já retirada de `rx` que ultrapassaria o teto de 256 KiB do retorno atual e fica
    /// preservada para o `repasse.ler` seguinte.
    pendente: Option<EventoFluxo>,
}

struct RepasseAtivo {
    meta: MetaAuditoriaRepasse,
    cancelar: watch::Sender<bool>,
    fila: tokio::sync::Mutex<FilaLeitura>,
}

struct EstadoFluxo {
    status: u16,
    seq: u64,
    bytes_volta: usize,
    eco_detectado: bool,
    auditado: bool,
}

enum EventoFluxo {
    Parte {
        bytes: Vec<u8>,
        eco: bool,
    },
    Fim {
        eco: bool,
    },
    Erro {
        codigo: &'static str,
        mensagem: &'static str,
        pode_repetir: bool,
        detalhe_erro: String,
        eco: bool,
    },
}

/// Erro fechado do cliente HTTP/TLS de repasse: nunca carrega `Display` do erro original nem
/// dados do pedido, cabeçalhos ou chave (§2.9, item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErroClienteRepasse {
    TlsSemRaizes,
    Conexao(ErrorKind),
    Tls(ErrorKind),
    Tempo,
    Redirecionamento,
    RespostaInvalida,
    GrandeDemais,
    Cancelado,
}

impl ErroClienteRepasse {
    fn codigo_contrato(self) -> ct::CodigoErro {
        match self {
            Self::Tempo => ct::REPASSE_TEMPO_ESGOTADO,
            Self::GrandeDemais => ct::REPASSE_GRANDE_DEMAIS,
            Self::Cancelado => ct::REPASSE_SEM_ALCANCE,
            Self::TlsSemRaizes
            | Self::Conexao(_)
            | Self::Tls(_)
            | Self::Redirecionamento
            | Self::RespostaInvalida => ct::REPASSE_FORNECEDOR_INDISPONIVEL,
        }
    }

    fn resultado_auditoria(self) -> &'static str {
        if matches!(self, Self::Cancelado) {
            "cancelado"
        } else {
            "falhou"
        }
    }

    fn mensagem(self) -> &'static str {
        match self {
            Self::TlsSemRaizes => "Fornecedor indisponível: sem raízes TLS no servidor.",
            Self::Conexao(_) => "Falha de conexão com o fornecedor.",
            Self::Tls(_) => "Falha de TLS com o fornecedor.",
            Self::Tempo => "Tempo esgotado na chamada ao fornecedor.",
            Self::Redirecionamento => "Fornecedor devolveu redirecionamento não permitido.",
            Self::RespostaInvalida => "Resposta inválida do fornecedor.",
            Self::GrandeDemais => "Resposta do fornecedor acima do teto permitido.",
            Self::Cancelado => "Chamada de repasse cancelada.",
        }
    }

    fn rotulo_auditoria(self) -> String {
        match self {
            Self::TlsSemRaizes => "tls_sem_raizes".to_owned(),
            Self::Conexao(k) => format!("conexao:{k:?}"),
            Self::Tls(k) => format!("tls:{k:?}"),
            Self::Tempo => "tempo".to_owned(),
            Self::Redirecionamento => "redirecionamento".to_owned(),
            Self::RespostaInvalida => "resposta_invalida".to_owned(),
            Self::GrandeDemais => "grande_demais".to_owned(),
            Self::Cancelado => "cancelado".to_owned(),
        }
    }
}

impl GerenciadorRepasse {
    /// Só harness de teste: injeta porta local + raiz TLS para fornecedor falso em `127.0.0.1`.
    pub fn definir_fornecedor_teste(&self, cfg: Option<FornecedorTesteRepasse>) {
        if let Ok(mut g) = self.fornecedor_teste.lock() {
            *g = cfg;
        }
    }

    fn fornecedor_teste(&self) -> Option<FornecedorTesteRepasse> {
        self.fornecedor_teste.lock().ok().and_then(|g| g.clone())
    }

    /// Obtém a configuração TLS do cliente de repasse: em produção cacheia as raízes do sistema
    /// após a primeira carga bem-sucedida para evitar reler `/etc/ssl/certs` a cada chamada.
    fn obter_tls_config(
        &self,
        teste_cfg: Option<&FornecedorTesteRepasse>,
    ) -> Result<Arc<rustls::ClientConfig>, ErroClienteRepasse> {
        if let Some(t) = teste_cfg {
            return match nucleo_clientes_nativos::push_apns::construir_tls_config(
                Some(t.raiz_tls_der.as_slice()),
                vec![b"http/1.1".to_vec()],
            ) {
                Ok(c) => Ok(Arc::new(c)),
                Err(e) if e.codigo == "tls_raizes_ausentes" => {
                    Err(ErroClienteRepasse::TlsSemRaizes)
                }
                Err(_) => Err(ErroClienteRepasse::Tls(ErrorKind::Other)),
            };
        }
        if let Ok(g) = self.tls_padrao.lock()
            && let Some(cfg) = g.as_ref()
        {
            return Ok(cfg.clone());
        }
        let cfg = match nucleo_clientes_nativos::push_apns::construir_tls_config(
            None,
            vec![b"http/1.1".to_vec()],
        ) {
            Ok(c) => Arc::new(c),
            Err(e) if e.codigo == "tls_raizes_ausentes" => {
                return Err(ErroClienteRepasse::TlsSemRaizes);
            }
            Err(_) => return Err(ErroClienteRepasse::Tls(ErrorKind::Other)),
        };
        if let Ok(mut g) = self.tls_padrao.lock() {
            *g = Some(cfg.clone());
        }
        Ok(cfg)
    }

    /// Cancela todas as chamadas de repasse em andamento de uma sessão (chamado pela F6).
    pub fn cancelar_da_sessao(&self, sessao_id: &str) -> usize {
        self.cancelar_por(|r| r.meta.sessao_id == sessao_id)
    }

    /// Cancela todas as chamadas de repasse em andamento de uma concessão (revogação/expiração).
    pub fn cancelar_da_concessao(&self, concessao_id: &str) -> usize {
        self.cancelar_por(|r| r.meta.concessao_id == concessao_id)
    }

    /// Cancela todas as chamadas de repasse em andamento de um nó (queda/fechamento do WS).
    pub fn cancelar_do_no(&self, no_id: &str) -> usize {
        self.cancelar_por(|r| r.meta.no_id == no_id)
    }

    fn cancelar_por(&self, pred: impl Fn(&RepasseAtivo) -> bool) -> usize {
        let alvos: Vec<Arc<RepasseAtivo>> = match self.ativos.lock() {
            Ok(mut mapa) => {
                let ids: Vec<String> = mapa
                    .iter()
                    .filter(|(_, r)| pred(r))
                    .map(|(k, _)| k.clone())
                    .collect();
                ids.into_iter().filter_map(|id| mapa.remove(&id)).collect()
            }
            Err(_) => return 0,
        };
        let n = alvos.len();
        for r in alvos {
            let _ = r.cancelar.send(true);
        }
        n
    }

    /// Confere e contabiliza a taxa de `REPASSE_TAXA_POR_MINUTO` chamadas/min por `(pessoa, conta_id)`.
    fn registrar_taxa(&self, pessoa: &str, conta_id: &str, agora: Instant) -> bool {
        let Ok(mut mapa) = self.taxa.lock() else {
            return false;
        };
        let chave = (pessoa.to_owned(), conta_id.to_owned());
        let janela = mapa.entry(chave).or_default();
        while let Some(&t) = janela.front() {
            if agora.saturating_duration_since(t) >= Duration::from_secs(60) {
                janela.pop_front();
            } else {
                break;
            }
        }
        if janela.len() >= usize::try_from(ct::REPASSE_TAXA_POR_MINUTO).unwrap_or(120) {
            return false;
        }
        janela.push_back(agora);
        // Limpa entradas ociosas de outras contas se o mapa crescer demais.
        if mapa.len() > 2048 {
            mapa.retain(|_, q| {
                q.back()
                    .is_some_and(|t| agora.saturating_duration_since(*t) < Duration::from_secs(60))
            });
        }
        true
    }

    /// Confere tetos de simultaneidade (`4` por sessão, `16` por concessão) e duplicidade de `id_repasse`.
    fn conferir_vagas_e_inserir(
        &self,
        id_repasse: &str,
        ativo: Arc<RepasseAtivo>,
    ) -> Result<(), ct::CodigoErro> {
        let Ok(mut mapa) = self.ativos.lock() else {
            return Err(ct::INTERNO);
        };
        if mapa.contains_key(id_repasse) {
            return Err(ct::CAMPO_INVALIDO);
        }
        let na_sessao = mapa
            .values()
            .filter(|r| r.meta.sessao_id == ativo.meta.sessao_id)
            .count();
        if na_sessao >= ct::REPASSE_MAX_POR_SESSAO {
            return Err(ct::REPASSE_LIMITE);
        }
        let na_concessao = mapa
            .values()
            .filter(|r| r.meta.concessao_id == ativo.meta.concessao_id)
            .count();
        if na_concessao >= ct::REPASSE_MAX_POR_CONCESSAO {
            return Err(ct::REPASSE_LIMITE);
        }
        mapa.insert(id_repasse.to_owned(), ativo);
        Ok(())
    }

    fn obter(&self, id_repasse: &str) -> Option<Arc<RepasseAtivo>> {
        self.ativos.lock().ok()?.get(id_repasse).cloned()
    }

    fn remover(&self, id_repasse: &str) -> Option<Arc<RepasseAtivo>> {
        self.ativos.lock().ok()?.remove(id_repasse)
    }
}

/// Verifica pelo último `no.estado` se o nó anuncia suporte a repasse (revisão >= 11 ou recurso `"repasse"`).
pub fn no_suporta_repasse(srv: &Srv, no_id: &str) -> bool {
    let Some(no) = srv.banco.ler::<No>(NOS, no_id).ok().flatten() else {
        return false;
    };
    let Some(estado) = no.ultimo_no_estado else {
        return false;
    };
    no_estado_suporta_repasse(&estado)
}

/// Regra pura sobre `no.estado`: exige recurso `"repasse"` em `recursos` ou `revisao_contrato >= 11`.
pub fn no_estado_suporta_repasse(estado: &Value) -> bool {
    let tem_recurso = estado["recursos"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|x| x == ct::RECURSO_REPASSE));
    let rev_ok = estado["revisao_contrato"].as_u64().is_some_and(|r| r >= 11);
    tem_recurso || rev_ok
}

/// Materializa o perfil de repasse (`sem_credencial` + marca em `agentes_contas_perfis_repasse`)
/// no nó de quem recebeu concessão viva de uma conta pessoal de `chave_api` (F8, §2.9).
///
/// Nunca grava nem envia chave de API ao nó. Se o nó não anunciar a revisão 11 / recurso `repasse`,
/// recusa com `422 conta.compartilhamento_indisponivel` (`motivo: "no_desatualizado"`), auditado,
/// sem mandar nada ao nó.
pub async fn assegurar_perfil_repasse_no_no(
    srv: &Arc<Srv>,
    no_id: &str,
    provedor: &str,
    conta_id: &str,
    conduzido_por: &str,
) -> Result<String, ErroApi> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    // Confere se a conta é pessoal `chave_api` vigente e se há concessão viva para o dono do nó.
    let tipo_conta: Option<String> = sqlx::query_scalar(
        "SELECT tipo FROM agentes_contas WHERE conta_id = ?1 AND ciclo = 'vigente'",
    )
    .bind(conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;
    let Some(tipo_c) = tipo_conta else {
        return Err(ErroApi::novo(
            422,
            "conta.indisponivel",
            "Esta conta não está vigente.",
            false,
        ));
    };
    if tipo_c != "chave_api" {
        return Err(crate::agentes_concessoes::erro_compartilhamento_indisponivel(&tipo_c));
    }

    let concessao_opt: Option<(String, String)> = sqlx::query_as(
        "SELECT k.concessao_id, k.pessoa \
           FROM agentes_contas_concessoes k \
           JOIN nos_usuarios_so n ON n.dono_pessoa = k.pessoa \
          WHERE k.conta_id = ?1 AND n.no_id = ?2 AND n.revogado_em IS NULL \
            AND k.revogada_em IS NULL \
            AND (k.expira_em IS NULL OR k.expira_em > ?3)",
    )
    .bind(conta_id)
    .bind(no_id)
    .bind(agora)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    let Some((concessao_id, beneficiario)) = concessao_opt else {
        return Err(crate::agentes_concessoes::erro_compartilhamento_indisponivel("chave_api"));
    };

    if CatalogoAgentes::global()
        .destino_repasse(provedor)
        .is_none()
    {
        auditar_agentes(
            srv,
            &beneficiario,
            "pessoa",
            "conta_usada_por_concessao",
            conta_id,
            provedor,
            no_id,
            "",
            "negado",
            "provedor_sem_repasse",
            "motivo=provedor_sem_repasse",
        )
        .await;
        return Err(erro_com_detalhes(
            422,
            "conta.compartilhamento_indisponivel",
            "Este provedor não tem destinos de repasse liberados no catálogo.",
            false,
            json!({ "tipo": "chave_api", "motivo": "provedor_sem_repasse" }),
        ));
    }

    // Confere se o nó já anuncia a revisão 11 / recurso `repasse` ANTES de criar qualquer perfil.
    if !no_suporta_repasse(srv, no_id) {
        auditar_agentes(
            srv,
            &beneficiario,
            "pessoa",
            "conta_usada_por_concessao",
            conta_id,
            provedor,
            no_id,
            "",
            "negado",
            "no_desatualizado",
            "motivo=no_desatualizado",
        )
        .await;
        return Err(erro_com_detalhes(
            422,
            "conta.compartilhamento_indisponivel",
            "O nó ainda não suporta repasse de conta compartilhada (atualize o motor).",
            false,
            json!({ "tipo": "chave_api", "motivo": "no_desatualizado" }),
        ));
    }

    // Só reaproveita perfil de repasse existente se estiver `pronto`, com `origem = 'sem_credencial'`
    // e ligado exatamente a esta concessão viva. Qualquer estado anterior (`removendo`, `ausente`,
    // `conectando` ou marca de uma concessão revogada anterior) é limpo antes de recriar.
    let perfil_antigo: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT f.perfil_nome, f.estado_local, f.origem, r.concessao_id \
           FROM agentes_contas_perfis f \
           LEFT JOIN agentes_contas_perfis_repasse r \
             ON r.conta_id = f.conta_id AND r.no_id = f.no_id \
          WHERE f.conta_id = ?1 AND f.no_id = ?2",
    )
    .bind(conta_id)
    .bind(no_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| ErroApi::interno(&e.to_string()))?;

    if let Some((nome_antigo, estado_antigo, origem_antiga, marca_conc)) = perfil_antigo {
        if estado_antigo == "pronto"
            && origem_antiga == "sem_credencial"
            && marca_conc.as_deref() == Some(concessao_id.as_str())
        {
            return Ok(nome_antigo);
        }
        if srv.conectado(no_id) {
            let _ = encaminhar_no(
                srv,
                no_id,
                "perfil.remover",
                json!({ "perfil": nome_antigo }),
                Duration::from_secs(srv.cfg.prazo_comando_s.min(15)),
            )
            .await;
        }
        let _ = sqlx::query("DELETE FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2")
            .bind(conta_id)
            .bind(no_id)
            .execute(pool)
            .await;
        let _ = sqlx::query(
            "DELETE FROM agentes_contas_perfis_repasse WHERE conta_id = ?1 AND no_id = ?2",
        )
        .bind(conta_id)
        .bind(no_id)
        .execute(pool)
        .await;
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
        json!({
            "perfil": perfil_nome,
            "agente": provedor,
            "tipo": "sem_credencial",
            "repasse": true,
        }),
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
                "Tempo esgotado materializando perfil de repasse no nó.",
                true,
            ));
        }
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;
    sqlx::query(
        "INSERT INTO agentes_contas_perfis_repasse (conta_id, no_id, concessao_id, criado_em) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(conta_id, no_id) DO NOTHING",
    )
    .bind(conta_id)
    .bind(no_id)
    .bind(&concessao_id)
    .bind(agora)
    .execute(&mut *tx)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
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
    .execute(&mut *tx)
    .await
    .map_err(|e| traduzir_erro_sql(&e))?;
    tx.commit()
        .await
        .map_err(|e| ErroApi::interno(&e.to_string()))?;

    Ok(perfil_nome)
}

fn retorno_ok(id: Value, resultado: Value) -> Value {
    json!({
        "v": 1,
        "tipo": "retorno",
        "id": id,
        "ok": true,
        "resultado": resultado,
    })
}

fn retorno_erro(id: Value, cod: ct::CodigoErro, mensagem: &str) -> Value {
    json!({
        "v": 1,
        "tipo": "retorno",
        "id": id,
        "ok": false,
        "erro": {
            "codigo": cod.codigo,
            "mensagem": mensagem,
            "pode_repetir": cod.pode_repetir,
        }
    })
}

/// Ponto único de despacho assíncrono no servidor para os pedidos `repasse.abrir`, `repasse.ler`
/// e `repasse.cancelar` vindos do nó (chamado por uma tarefa separada no loop WS de `canal.rs`).
pub async fn tratar_pedido_no(srv: Arc<Srv>, no: String, v: Value) -> Value {
    match v["nome"].as_str() {
        Some("repasse.abrir") => pedido_abrir(srv, &no, &v).await,
        Some("repasse.ler") => pedido_ler(srv, &no, &v).await,
        Some("repasse.cancelar") => pedido_cancelar(srv, &no, &v).await,
        _ => retorno_erro(
            v["id"].clone(),
            ct::COMANDO_DESCONHECIDO,
            "Pedido desconhecido.",
        ),
    }
}

/// Validação pura de método, caminho, consulta e cabeçalhos contra o `DestinoRepasse` do catálogo.
#[allow(clippy::type_complexity)]
pub fn validar_destino_e_filtrar(
    destino: &DestinoRepasse,
    metodo: &str,
    caminho: &str,
    consulta: Option<&str>,
    cabecalhos_brutos: &[(String, String)],
) -> Result<(String, Option<String>, Vec<(String, String)>), ct::CodigoErro> {
    if metodo != "GET" && metodo != "POST" {
        return Err(ct::REPASSE_DESTINO_PROIBIDO);
    }
    if caminho.is_empty()
        || caminho.len() > 2048
        || !caminho.starts_with('/')
        || caminho.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || caminho.contains(['?', '#', '\\'])
        || caminho.contains("//")
        || caminho.contains("..")
    {
        return Err(ct::REPASSE_DESTINO_PROIBIDO);
    }
    let cam_min = caminho.to_ascii_lowercase();
    if cam_min.contains("%2f") || cam_min.contains("%5c") || cam_min.contains("%2e") {
        return Err(ct::REPASSE_DESTINO_PROIBIDO);
    }
    let caminho_ok = destino.caminhos.iter().any(|padrao| {
        if let Some(prefixo) = padrao.strip_suffix("/*") {
            match caminho.strip_prefix(prefixo) {
                Some(resto) => {
                    let Some(apos_barra) = resto.strip_prefix('/') else {
                        return false;
                    };
                    !apos_barra.is_empty() && !apos_barra.contains('/')
                }
                None => false,
            }
        } else {
            caminho == padrao
        }
    });
    if !caminho_ok {
        return Err(ct::REPASSE_DESTINO_PROIBIDO);
    }

    let consulta_ok = match consulta {
        None | Some("") => None,
        Some(q) => {
            if q.len() > 2048 || q.bytes().any(|b| b <= 0x20 || b >= 0x7f) || q.contains('#') {
                return Err(ct::REPASSE_DESTINO_PROIBIDO);
            }
            for par in q.split('&') {
                if par.is_empty() {
                    return Err(ct::REPASSE_DESTINO_PROIBIDO);
                }
                let chave = par.split('=').next().unwrap_or("");
                let chave_min = chave.to_ascii_lowercase();
                if chave_min.is_empty() || chave_min == "key" {
                    return Err(ct::REPASSE_DESTINO_PROIBIDO);
                }
                if !destino.consultas_permitidas.iter().any(|p| p == &chave_min) {
                    return Err(ct::REPASSE_DESTINO_PROIBIDO);
                }
            }
            Some(q.to_owned())
        }
    };

    let mut cabecalhos = Vec::new();
    for (nome, valor) in cabecalhos_brutos {
        if cabecalhos.len() >= 32 {
            break;
        }
        let n_min = nome.trim().to_ascii_lowercase();
        if n_min.is_empty() || CABECALHOS_PROIBIDOS_ENTRADA.contains(&n_min.as_str()) {
            continue;
        }
        if !destino.cabecalhos_permitidos.iter().any(|p| p == &n_min) {
            continue;
        }
        let v_trim = valor.trim();
        if v_trim.contains(['\r', '\n', '\0']) {
            continue;
        }
        cabecalhos.push((n_min, v_trim.to_owned()));
    }

    Ok((caminho.to_owned(), consulta_ok, cabecalhos))
}

struct AutorizacaoRepasse {
    pessoa: String,
    conta_id: String,
    provedor: String,
    concessao_id: String,
    chave: Segredo,
}

async fn autorizar_repasse(
    srv: &Srv,
    no_id: &str,
    sessao_id: &str,
    perfil_nome: &str,
) -> Result<AutorizacaoRepasse, &'static str> {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();

    let linha = sqlx::query(
        "SELECT n.dono_pessoa AS pessoa, c.conta_id, c.provedor, c.escopo_conta, \
                COALESCE(c.dono_pessoa, '') AS dono, c.tipo, c.ciclo, c.pausada, \
                r.concessao_id, k.area_id AS conc_area_id, \
                COALESCE(ss.area_id, '') AS sess_area_id, \
                ch.valor_enc, COALESCE(ch.escopo, '') AS chave_escopo, \
                COALESCE(ch.dono_ou_app_id, '') AS chave_dono \
           FROM nos_usuarios_so n \
           JOIN agentes_contas_perfis f ON f.no_id = n.no_id AND f.perfil_nome = ?2 \
           JOIN agentes_contas_perfis_repasse r ON r.conta_id = f.conta_id AND r.no_id = f.no_id \
           JOIN agentes_contas_concessoes k ON k.concessao_id = r.concessao_id \
           JOIN agentes_contas c ON c.conta_id = f.conta_id \
           JOIN agentes_contas_conversas ac ON ac.sessao_id = ?3 AND ac.no_id = n.no_id AND ac.conta_id = c.conta_id \
           JOIN servico_sessoes ss ON ss.sessao_id = ac.sessao_id \
           LEFT JOIN chaves_cofre ch ON ch.id = c.chave_cofre_id \
          WHERE n.no_id = ?1 \
            AND n.revogado_em IS NULL \
            AND f.origem = 'sem_credencial' \
            AND f.estado_local = 'pronto' \
            AND k.revogada_em IS NULL \
            AND (k.expira_em IS NULL OR k.expira_em > ?4) \
            AND k.pessoa = n.dono_pessoa \
            AND ac.pessoa = n.dono_pessoa \
            AND ss.estado != 'fechada' \
            AND c.tipo = 'chave_api' \
            AND c.ciclo = 'vigente' \
            AND c.pausada = 0",
    )
    .bind(no_id)
    .bind(perfil_nome)
    .bind(sessao_id)
    .bind(agora)
    .fetch_optional(pool)
    .await
    .map_err(|_| "erro_banco")?;

    let (row, sess_area_id) = if let Some(r) = linha {
        let sa: String = r.try_get("sess_area_id").map_err(|_| "erro_banco")?;
        (r, sa)
    } else {
        // Fallback para abertura/troca em voo (antes de `agentes_contas_conversas` ser gravada):
        // aceita somente se houver abertura/troca em curso autorizada para `(no_id, perfil_nome)`
        // e para o mesmo dono do nó, com a mesma conferência de concessão viva, área e cofre.
        let chave_np = (no_id.to_owned(), perfil_nome.to_owned());
        let agora_inst = Instant::now();
        // `srv.em_voo` vem primeiro por carregar `ab.area`, evitando que a entrada sem área de
        // `aberturas_chave_em_voo` sombreie a área real em concessões restritas a área.
        let mut aberturas: Vec<(String, String, Option<String>)> = Vec::new();
        if let Some(ab) = crate::travar(&srv.em_voo).get(no_id)
            && let Some((_, ref cr)) = ab.conta_resolvida
            && cr.tipo == "chave_api"
            && cr.perfil_nome == perfil_nome
        {
            aberturas.push((cr.conta_id.clone(), ab.pessoa.clone(), ab.area.clone()));
        }
        {
            let mut map = crate::travar(&srv.agentes.aberturas_chave_em_voo);
            map.retain(|_, lista| {
                lista.retain(|e| e.expira_em > agora_inst);
                !lista.is_empty()
            });
            if let Some(lista) = map.get(&chave_np) {
                aberturas.extend(
                    lista
                        .iter()
                        .map(|e| (e.conta_id.clone(), e.dono_pessoa.clone(), None)),
                );
            }
        }
        if aberturas.is_empty() {
            return Err("sem_concessao_ou_sessao");
        }

        let linha_voo = sqlx::query(
            "SELECT n.dono_pessoa AS pessoa, c.conta_id, c.provedor, c.escopo_conta, \
                    COALESCE(c.dono_pessoa, '') AS dono, c.tipo, c.ciclo, c.pausada, \
                    r.concessao_id, k.area_id AS conc_area_id, \
                    COALESCE((SELECT area_id FROM servico_sessoes WHERE sessao_id = ?3), '') AS sess_area_id, \
                    ch.valor_enc, COALESCE(ch.escopo, '') AS chave_escopo, \
                    COALESCE(ch.dono_ou_app_id, '') AS chave_dono \
               FROM nos_usuarios_so n \
               JOIN agentes_contas_perfis f ON f.no_id = n.no_id AND f.perfil_nome = ?2 \
               JOIN agentes_contas_perfis_repasse r ON r.conta_id = f.conta_id AND r.no_id = f.no_id \
               JOIN agentes_contas_concessoes k ON k.concessao_id = r.concessao_id \
               JOIN agentes_contas c ON c.conta_id = f.conta_id \
               LEFT JOIN chaves_cofre ch ON ch.id = c.chave_cofre_id \
              WHERE n.no_id = ?1 \
                AND n.revogado_em IS NULL \
                AND f.origem = 'sem_credencial' \
                AND f.estado_local = 'pronto' \
                AND k.revogada_em IS NULL \
                AND (k.expira_em IS NULL OR k.expira_em > ?4) \
                AND k.pessoa = n.dono_pessoa \
                AND c.tipo = 'chave_api' \
                AND c.ciclo = 'vigente' \
                AND c.pausada = 0",
        )
        .bind(no_id)
        .bind(perfil_nome)
        .bind(sessao_id)
        .bind(agora)
        .fetch_optional(pool)
        .await
        .map_err(|_| "erro_banco")?;

        let Some(r) = linha_voo else {
            return Err("sem_concessao_ou_sessao");
        };
        let p_no: String = r.try_get("pessoa").map_err(|_| "erro_banco")?;
        let c_id: String = r.try_get("conta_id").map_err(|_| "erro_banco")?;
        let match_ab = aberturas
            .iter()
            .find(|(cid, dono_ab, _)| cid == &c_id && dono_ab == &p_no);
        let Some((_, _, area_voo)) = match_ab else {
            return Err("sem_concessao_ou_sessao");
        };
        let sa_db: String = r.try_get("sess_area_id").map_err(|_| "erro_banco")?;
        let sa = area_voo.clone().unwrap_or(sa_db);
        (r, sa)
    };

    let pessoa: String = row.try_get("pessoa").map_err(|_| "erro_banco")?;
    let conta_id: String = row.try_get("conta_id").map_err(|_| "erro_banco")?;
    let provedor: String = row.try_get("provedor").map_err(|_| "erro_banco")?;
    let escopo_conta: String = row.try_get("escopo_conta").map_err(|_| "erro_banco")?;
    let dono: String = row.try_get("dono").map_err(|_| "erro_banco")?;
    let concessao_id: String = row.try_get("concessao_id").map_err(|_| "erro_banco")?;
    let conc_area_id: Option<String> = row.try_get("conc_area_id").map_err(|_| "erro_banco")?;
    let valor_enc: Option<String> = row.try_get("valor_enc").map_err(|_| "erro_banco")?;
    let chave_escopo: String = row.try_get("chave_escopo").map_err(|_| "erro_banco")?;
    let chave_dono: String = row.try_get("chave_dono").map_err(|_| "erro_banco")?;

    // Se a concessão está restrita a uma área, exige que a sessão pertença a essa área.
    if let Some(ref area_conc) = conc_area_id
        && area_conc != &sess_area_id
    {
        return Err("fora_da_area");
    }

    // Provedor desligado no nó bloqueia o repasse.
    let prov_desl: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_provedores_nos \
          WHERE no_id = ?1 AND provedor = ?2 AND estado = 'desligado'",
    )
    .bind(no_id)
    .bind(&provedor)
    .fetch_optional(pool)
    .await
    .map_err(|_| "erro_banco")?;
    if prov_desl.is_some() {
        return Err("provedor_desligado");
    }

    // Confere alcance efetivo (cobre regra do usuário, conta suspensa, etc.).
    let alc: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM agentes_contas_alcance WHERE pessoa = ?1 AND conta_id = ?2",
    )
    .bind(&pessoa)
    .bind(&conta_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| "erro_banco")?;
    if alc.is_none() {
        return Err("sem_alcance");
    }

    let Some(cifrado) = valor_enc else {
        return Err("chave_ausente");
    };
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
    let Some(chave_clara) = srv.agentes.cofre.abrir_no_escopo(&esc, &cifrado) else {
        return Err("chave_indecifravel");
    };
    let chave = Segredo::from(chave_clara);
    if chave.is_empty() {
        return Err("chave_vazia");
    }

    Ok(AutorizacaoRepasse {
        pessoa,
        conta_id,
        provedor,
        concessao_id,
        chave,
    })
}

async fn pedido_abrir(srv: Arc<Srv>, no_id: &str, v: &Value) -> Value {
    let id = v["id"].clone();
    let dados = &v["dados"];
    let inicio = Instant::now();

    let Some(sessao_id) = dados["sessao"].as_str().filter(|s| util::id_valido(s)) else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "Sessão ausente ou inválida.");
    };
    let Some(perfil_nome) = dados["perfil"].as_str().filter(|s| util::id_valido(s)) else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "Perfil ausente ou inválido.");
    };
    let Some(id_repasse) = dados["id_repasse"]
        .as_str()
        .filter(|s| ct::id_repasse_valido(s))
    else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "id_repasse ausente ou inválido.");
    };
    let Some(metodo) = dados["metodo"].as_str() else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "Método ausente.");
    };
    let Some(caminho_bruto) = dados["caminho"].as_str() else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "Caminho ausente.");
    };
    let consulta_bruta = dados.get("consulta").and_then(Value::as_str);

    // 1. + 2. Sessão deste nó, conversa na conta, concessão viva e chave do cofre.
    let auth = match autorizar_repasse(&srv, no_id, sessao_id, perfil_nome).await {
        Ok(a) => a,
        Err(motivo) => {
            auditar_agentes(
                &srv,
                "sistema",
                "sistema",
                "conta_usada_por_concessao",
                "",
                "",
                no_id,
                "",
                "negado",
                ct::REPASSE_SEM_ALCANCE.codigo,
                &format!("id={id_repasse} motivo={motivo}"),
            )
            .await;
            return retorno_erro(
                id,
                ct::REPASSE_SEM_ALCANCE,
                "A sessão não tem concessão viva para usar esta conta por repasse.",
            );
        }
    };

    // 3. Teto diário por pessoa (F7).
    if let Err(e) =
        crate::agentes_concessoes::verificar_teto_pessoa(&srv, &auth.pessoa, &auth.conta_id).await
    {
        if e.codigo == ct::CONTA_TETO_PESSOA_ATINGIDO.codigo {
            return retorno_erro(
                id,
                ct::CONTA_TETO_PESSOA_ATINGIDO,
                "Teto diário de uso desta pessoa nesta conta atingido.",
            );
        }
        return retorno_erro(id, ct::INTERNO, "Falha ao conferir teto de uso da conta.");
    }

    // 4. Destino na lista fechada do catálogo.
    let Some(destino) = CatalogoAgentes::global().destino_repasse(&auth.provedor) else {
        auditar_chamada(
            &srv,
            &auth,
            no_id,
            id_repasse,
            metodo,
            "",
            caminho_bruto,
            0,
            0,
            0,
            inicio,
            "negado",
            ct::REPASSE_DESTINO_PROIBIDO.codigo,
            Some("provedor_sem_destino"),
        )
        .await;
        return retorno_erro(
            id,
            ct::REPASSE_DESTINO_PROIBIDO,
            "Este provedor não tem destinos de repasse permitidos.",
        );
    };

    let cabecalhos_brutos = extrair_cabecalhos_json(&dados["cabecalhos"]);
    let (caminho, consulta, cabecalhos) = match validar_destino_e_filtrar(
        destino,
        metodo,
        caminho_bruto,
        consulta_bruta,
        &cabecalhos_brutos,
    ) {
        Ok(x) => x,
        Err(cod) => {
            auditar_chamada(
                &srv,
                &auth,
                no_id,
                id_repasse,
                metodo,
                &destino.host,
                caminho_bruto,
                0,
                0,
                0,
                inicio,
                "negado",
                cod.codigo,
                Some("destino_recusado"),
            )
            .await;
            return retorno_erro(
                id,
                cod,
                "Destino, método, caminho ou consulta fora da lista permitida.",
            );
        }
    };

    // 5a. Corpo do pedido <= 4 MiB.
    let corpo: Vec<u8> = match dados.get("corpo_b64").and_then(Value::as_str) {
        Some(b64) if !b64.is_empty() => {
            // Checagem rápida antes de alocar: base64url cresce 4/3.
            let max_b64 = (ct::REPASSE_MAX_CORPO_PEDIDO_BYTES / 3 + 2) * 4;
            if b64.len() > max_b64 {
                auditar_chamada(
                    &srv,
                    &auth,
                    no_id,
                    id_repasse,
                    metodo,
                    &destino.host,
                    &caminho,
                    0,
                    b64.len(),
                    0,
                    inicio,
                    "negado",
                    ct::REPASSE_GRANDE_DEMAIS.codigo,
                    Some("corpo_pedido"),
                )
                .await;
                return retorno_erro(
                    id,
                    ct::REPASSE_GRANDE_DEMAIS,
                    "Corpo do pedido acima do teto de 4 MiB.",
                );
            }
            let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64) else {
                return retorno_erro(id, ct::CAMPO_INVALIDO, "corpo_b64 inválido.");
            };
            if bytes.len() > ct::REPASSE_MAX_CORPO_PEDIDO_BYTES {
                auditar_chamada(
                    &srv,
                    &auth,
                    no_id,
                    id_repasse,
                    metodo,
                    &destino.host,
                    &caminho,
                    0,
                    bytes.len(),
                    0,
                    inicio,
                    "negado",
                    ct::REPASSE_GRANDE_DEMAIS.codigo,
                    Some("corpo_pedido"),
                )
                .await;
                return retorno_erro(
                    id,
                    ct::REPASSE_GRANDE_DEMAIS,
                    "Corpo do pedido acima do teto de 4 MiB.",
                );
            }
            bytes
        }
        _ => Vec::new(),
    };
    let bytes_ida = corpo.len();

    // 5b. Taxa por pessoa e conta (120/min).
    if !srv
        .repasse
        .registrar_taxa(&auth.pessoa, &auth.conta_id, inicio)
    {
        auditar_chamada(
            &srv,
            &auth,
            no_id,
            id_repasse,
            metodo,
            &destino.host,
            &caminho,
            0,
            bytes_ida,
            0,
            inicio,
            "negado",
            ct::REPASSE_LIMITE.codigo,
            Some("taxa"),
        )
        .await;
        return retorno_erro(
            id,
            ct::REPASSE_LIMITE,
            "Limite de chamadas por minuto atingido para esta conta.",
        );
    }

    // 5c. Reserva vaga de simultaneidade (4/sessão, 16/concessão) ANTES de abrir TCP/TLS.
    let (cancelar_tx, cancelar_rx) = watch::channel(false);
    let (partes_tx, partes_rx) = mpsc::channel(FILA_PARTES_REPASSE);
    let meta = MetaAuditoriaRepasse {
        no_id: no_id.to_owned(),
        sessao_id: sessao_id.to_owned(),
        concessao_id: auth.concessao_id.clone(),
        conta_id: auth.conta_id.clone(),
        pessoa: auth.pessoa.clone(),
        provedor: auth.provedor.clone(),
        metodo: metodo.to_owned(),
        host: destino.host.clone(),
        caminho: caminho.clone(),
        bytes_ida,
        inicio,
        estado: Arc::new(Mutex::new(EstadoFluxo {
            status: 0,
            seq: 0,
            bytes_volta: 0,
            eco_detectado: false,
            auditado: false,
        })),
    };
    let ativo = Arc::new(RepasseAtivo {
        meta: meta.clone(),
        cancelar: cancelar_tx,
        fila: tokio::sync::Mutex::new(FilaLeitura {
            rx: partes_rx,
            pendente: None,
        }),
    });

    if let Err(cod) = srv
        .repasse
        .conferir_vagas_e_inserir(id_repasse, ativo.clone())
    {
        auditar_chamada(
            &srv,
            &auth,
            no_id,
            id_repasse,
            metodo,
            &destino.host,
            &caminho,
            0,
            bytes_ida,
            0,
            inicio,
            "negado",
            cod.codigo,
            Some("simultaneas"),
        )
        .await;
        return retorno_erro(
            id,
            cod,
            "Limite de chamadas simultâneas de repasse atingido.",
        );
    }

    // 6. Abre conexão HTTPS/1.1 e lê cabeçalhos da resposta do fornecedor.
    let teste_cfg = srv.repasse.fornecedor_teste();
    let aberta = match abrir_http_fornecedor(
        &srv.repasse,
        destino,
        metodo,
        &caminho,
        consulta.as_deref(),
        &cabecalhos,
        &corpo,
        &auth.chave,
        teste_cfg.as_ref(),
        cancelar_rx.clone(),
    )
    .await
    {
        Ok(ok) => ok,
        Err(erro_cli) => {
            srv.repasse.remover(id_repasse);
            let cod = erro_cli.codigo_contrato();
            let rotulo = erro_cli.rotulo_auditoria();
            auditar_chamada(
                &srv,
                &auth,
                no_id,
                id_repasse,
                metodo,
                &destino.host,
                &caminho,
                0,
                bytes_ida,
                0,
                inicio,
                erro_cli.resultado_auditoria(),
                cod.codigo,
                Some(&rotulo),
            )
            .await;
            return retorno_erro(id, cod, erro_cli.mensagem());
        }
    };

    let status = aberta.status;
    let eco_cab = aberta.eco_cabecalhos;
    let cabecalhos_json: Vec<[String; 2]> = aberta
        .cabecalhos
        .iter()
        .map(|(k, val)| [k.clone(), val.clone()])
        .collect();
    let eh_sse = aberta.cabecalhos.iter().any(|(k, val)| {
        k.eq_ignore_ascii_case("content-type")
            && val.to_ascii_lowercase().starts_with("text/event-stream")
    });

    // Caminho rápido: resposta não-SSE com Content-Length <= 256 KiB já vem inteira em `repasse.abrir`.
    if !eh_sse
        && let ModoCorpoFornecedor::Fixo(tam) = aberta.modo_corpo
        && tam <= ct::REPASSE_MAX_PARTE_BYTES
    {
        let prazo_entre = teste_cfg
            .as_ref()
            .and_then(|t| t.prazo_entre_partes)
            .unwrap_or_else(|| Duration::from_secs(ct::REPASSE_ENTRE_PARTES_S));
        let prazo_global = inicio + Duration::from_secs(ct::REPASSE_CHAMADA_INTEIRA_S);
        let res_corpo = ler_corpo_curto(
            aberta.stream,
            aberta.sobra,
            tam,
            &auth.chave,
            prazo_entre,
            prazo_global,
            cancelar_rx,
        )
        .await;
        srv.repasse.remover(id_repasse);
        match res_corpo {
            Ok((corpo_seguro, eco_corpo)) => {
                let eco = eco_cab || eco_corpo;
                let cod_aud = if eco { "repasse.eco_de_segredo" } else { "" };
                auditar_chamada(
                    &srv,
                    &auth,
                    no_id,
                    id_repasse,
                    metodo,
                    &destino.host,
                    &caminho,
                    status,
                    bytes_ida,
                    corpo_seguro.len(),
                    inicio,
                    "ok",
                    cod_aud,
                    None,
                )
                .await;
                let mut ret = json!({
                    "status": status,
                    "cabecalhos": cabecalhos_json,
                    "fluxo": false,
                    "fim": true,
                });
                if !corpo_seguro.is_empty() {
                    ret["corpo_b64"] = json!(URL_SAFE_NO_PAD.encode(&corpo_seguro));
                }
                return retorno_ok(id, ret);
            }
            Err(erro_cli) => {
                let cod = erro_cli.codigo_contrato();
                let rotulo = erro_cli.rotulo_auditoria();
                auditar_chamada(
                    &srv,
                    &auth,
                    no_id,
                    id_repasse,
                    metodo,
                    &destino.host,
                    &caminho,
                    status,
                    bytes_ida,
                    0,
                    inicio,
                    erro_cli.resultado_auditoria(),
                    cod.codigo,
                    Some(&rotulo),
                )
                .await;
                return retorno_erro(id, cod, erro_cli.mensagem());
            }
        }
    }

    // Caminho em fluxo (SSE, chunked ou corpo grande): atualiza status/eco no `ativo` reservado
    // e spawna a tarefa leitora que alimenta `repasse.ler` (retendo só `meta`, nunca `rx`).
    if srv.repasse.obter(id_repasse).is_none() {
        // Foi cancelado durante o handshake TLS (ex.: revogação F6).
        return retorno_erro(id, ct::REPASSE_SEM_ALCANCE, "Chamada de repasse cancelada.");
    }
    if let Ok(mut st) = meta.estado.lock() {
        st.status = status;
        st.eco_detectado = eco_cab;
    }

    let prazo_entre = teste_cfg
        .as_ref()
        .and_then(|t| t.prazo_entre_partes)
        .unwrap_or_else(|| Duration::from_secs(ct::REPASSE_ENTRE_PARTES_S));
    let prazo_global = inicio + Duration::from_secs(ct::REPASSE_CHAMADA_INTEIRA_S);
    let srv_bg = srv.clone();
    let id_bg = id_repasse.to_owned();
    let chave_bg = auth.chave;
    tokio::spawn(async move {
        bombear_fluxo_fornecedor(
            srv_bg,
            id_bg,
            meta,
            aberta.stream,
            aberta.sobra,
            aberta.modo_corpo,
            chave_bg,
            partes_tx,
            prazo_entre,
            prazo_global,
            cancelar_rx,
        )
        .await;
    });

    retorno_ok(
        id,
        json!({
            "status": status,
            "cabecalhos": cabecalhos_json,
            "fluxo": eh_sse || !matches!(aberta.modo_corpo, ModoCorpoFornecedor::Fixo(_)),
            "fim": false,
        }),
    )
}

async fn pedido_ler(srv: Arc<Srv>, no_id: &str, v: &Value) -> Value {
    let id = v["id"].clone();
    let dados = &v["dados"];
    let Some(id_repasse) = dados["id_repasse"]
        .as_str()
        .filter(|s| ct::id_repasse_valido(s))
    else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "id_repasse inválido.");
    };
    let Some(_seq_pedida) = dados["seq"].as_u64() else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "seq ausente.");
    };

    let Some(ativo) = srv.repasse.obter(id_repasse) else {
        return retorno_erro(
            id,
            ct::REPASSE_SEM_ALCANCE,
            "Chamada de repasse inexistente ou encerrada.",
        );
    };
    if ativo.meta.no_id != no_id {
        return retorno_erro(
            id,
            ct::REPASSE_SEM_ALCANCE,
            "Chamada de repasse pertence a outro nó.",
        );
    }

    let mut fila = ativo.fila.lock().await;
    let mut partes_b64: Vec<String> = Vec::new();
    let mut bytes_neste_lote: usize = 0;
    let mut fim = false;
    let mut erro_fluxo: Option<Value> = None;
    let mut resultado_aud = "ok";
    let mut codigo_aud = String::new();
    let mut detalhe_extra: Option<String> = None;

    let prazo = Duration::from_secs(ct::REPASSE_LONG_POLL_S);
    let primeiro = if let Some(ev) = fila.pendente.take() {
        Ok(Some(ev))
    } else {
        tokio::time::timeout(prazo, fila.rx.recv()).await
    };

    let processar = |ev: EventoFluxo,
                     partes_b64: &mut Vec<String>,
                     bytes_neste_lote: &mut usize,
                     fim: &mut bool,
                     erro_fluxo: &mut Option<Value>,
                     resultado_aud: &mut &str,
                     codigo_aud: &mut String,
                     detalhe_extra: &mut Option<String>| {
        match ev {
            EventoFluxo::Parte { bytes, eco } => {
                if let Ok(mut st) = ativo.meta.estado.lock() {
                    st.seq = st.seq.saturating_add(1);
                    st.bytes_volta = st.bytes_volta.saturating_add(bytes.len());
                    if eco {
                        st.eco_detectado = true;
                    }
                }
                *bytes_neste_lote = bytes_neste_lote.saturating_add(bytes.len());
                partes_b64.push(URL_SAFE_NO_PAD.encode(&bytes));
            }
            EventoFluxo::Fim { eco } => {
                if let Ok(mut st) = ativo.meta.estado.lock()
                    && eco
                {
                    st.eco_detectado = true;
                }
                *fim = true;
            }
            EventoFluxo::Erro {
                codigo,
                mensagem,
                pode_repetir,
                detalhe_erro,
                eco,
            } => {
                if let Ok(mut st) = ativo.meta.estado.lock()
                    && eco
                {
                    st.eco_detectado = true;
                }
                *fim = true;
                *resultado_aud = if codigo == ct::REPASSE_SEM_ALCANCE.codigo {
                    "cancelado"
                } else {
                    "falhou"
                };
                *codigo_aud = codigo.to_owned();
                *detalhe_extra = Some(detalhe_erro);
                *erro_fluxo = Some(json!({
                    "codigo": codigo,
                    "mensagem": mensagem,
                    "pode_repetir": pode_repetir,
                }));
            }
        }
    };

    match primeiro {
        Ok(Some(ev)) => {
            processar(
                ev,
                &mut partes_b64,
                &mut bytes_neste_lote,
                &mut fim,
                &mut erro_fluxo,
                &mut resultado_aud,
                &mut codigo_aud,
                &mut detalhe_extra,
            );
            // Agrupa partes já disponíveis respeitando estritamente o teto de 256 KiB por retorno:
            // parte que passaria do teto fica guardada em `fila.pendente` para o próximo `repasse.ler`.
            while !fim && bytes_neste_lote < ct::REPASSE_MAX_PARTE_BYTES {
                match fila.rx.try_recv() {
                    Ok(ev2) => {
                        let excede_teto = matches!(
                            &ev2,
                            EventoFluxo::Parte { bytes, .. }
                                if bytes_neste_lote.saturating_add(bytes.len())
                                    > ct::REPASSE_MAX_PARTE_BYTES
                        );
                        if excede_teto {
                            fila.pendente = Some(ev2);
                            break;
                        }
                        processar(
                            ev2,
                            &mut partes_b64,
                            &mut bytes_neste_lote,
                            &mut fim,
                            &mut erro_fluxo,
                            &mut resultado_aud,
                            &mut codigo_aud,
                            &mut detalhe_extra,
                        );
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(None) => {
            // Canal fechado (ex.: cancelado por revogação F6).
            fim = true;
            resultado_aud = "cancelado";
            codigo_aud = ct::REPASSE_SEM_ALCANCE.codigo.to_owned();
            erro_fluxo = Some(json!({
                "codigo": ct::REPASSE_SEM_ALCANCE.codigo,
                "mensagem": "Repasse encerrado.",
                "pode_repetir": false,
            }));
        }
        Err(_) => {
            // Long-poll de 25 s venceu sem novas partes: devolve vazio com `fim: false`.
        }
    }
    drop(fila);

    let (seq_atual, bytes_volta, eco_total, precisa_auditar) = ativo
        .meta
        .estado
        .lock()
        .map(|mut st| {
            let aud = fim && !st.auditado;
            if aud {
                st.auditado = true;
            }
            (st.seq, st.bytes_volta, st.eco_detectado, aud)
        })
        .unwrap_or((0, 0, false, false));

    if fim {
        srv.repasse.remover(id_repasse);
        if precisa_auditar {
            let cod_final = if resultado_aud == "ok" && eco_total {
                "repasse.eco_de_segredo"
            } else {
                codigo_aud.as_str()
            };
            auditar_meta(
                &srv,
                &ativo.meta,
                id_repasse,
                bytes_volta,
                resultado_aud,
                cod_final,
                detalhe_extra.as_deref(),
            )
            .await;
        }
    }

    let mut ret = json!({
        "partes": partes_b64,
        "seq": seq_atual,
        "fim": fim,
    });
    if let Some(e) = erro_fluxo {
        ret["erro"] = e;
    }
    retorno_ok(id, ret)
}

async fn pedido_cancelar(srv: Arc<Srv>, no_id: &str, v: &Value) -> Value {
    let id = v["id"].clone();
    let Some(id_repasse) = v["dados"]["id_repasse"]
        .as_str()
        .filter(|s| ct::id_repasse_valido(s))
    else {
        return retorno_erro(id, ct::CAMPO_INVALIDO, "id_repasse inválido.");
    };

    let alvo = srv.repasse.obter(id_repasse);
    if let Some(ativo) = alvo {
        if ativo.meta.no_id != no_id {
            return retorno_erro(
                id,
                ct::REPASSE_SEM_ALCANCE,
                "Chamada de repasse pertence a outro nó.",
            );
        }
        srv.repasse.remover(id_repasse);
        let _ = ativo.cancelar.send(true);
        let (bytes_volta, precisa_auditar) = ativo
            .meta
            .estado
            .lock()
            .map(|mut st| {
                let aud = !st.auditado;
                if aud {
                    st.auditado = true;
                }
                (st.bytes_volta, aud)
            })
            .unwrap_or((0, false));
        if precisa_auditar {
            auditar_meta(
                &srv,
                &ativo.meta,
                id_repasse,
                bytes_volta,
                "cancelado",
                "",
                Some("cancelado_pelo_no"),
            )
            .await;
        }
    }
    retorno_ok(id, json!({}))
}

#[allow(clippy::too_many_arguments)]
async fn auditar_chamada(
    srv: &Srv,
    auth: &AutorizacaoRepasse,
    no_id: &str,
    id_repasse: &str,
    metodo: &str,
    host: &str,
    caminho: &str,
    status: u16,
    bytes_ida: usize,
    bytes_volta: usize,
    inicio: Instant,
    resultado: &str,
    codigo_erro: &str,
    extra: Option<&str>,
) {
    let ms = inicio.elapsed().as_millis();
    let cam_sem_consulta = caminho.split('?').next().unwrap_or(caminho);
    let mut detalhe = format!(
        "id={id_repasse} metodo={metodo} host={host} caminho={cam_sem_consulta} status={status} ida={bytes_ida} volta={bytes_volta} ms={ms}"
    );
    if let Some(ex) = extra {
        detalhe.push_str(" info=");
        detalhe.push_str(ex);
    }
    auditar_agentes(
        srv,
        &auth.pessoa,
        "pessoa",
        "conta_usada_por_concessao",
        &auth.conta_id,
        &auth.provedor,
        no_id,
        "",
        resultado,
        codigo_erro,
        &detalhe,
    )
    .await;
}

async fn auditar_meta(
    srv: &Srv,
    meta: &MetaAuditoriaRepasse,
    id_repasse: &str,
    bytes_volta: usize,
    resultado: &str,
    codigo_erro: &str,
    extra: Option<&str>,
) {
    let ms = meta.inicio.elapsed().as_millis();
    let status = meta.estado.lock().map(|st| st.status).unwrap_or(0);
    let mut detalhe = format!(
        "id={id_repasse} metodo={} host={} caminho={} status={status} ida={} volta={bytes_volta} ms={ms}",
        meta.metodo, meta.host, meta.caminho, meta.bytes_ida
    );
    if let Some(ex) = extra {
        detalhe.push_str(" info=");
        detalhe.push_str(ex);
    }
    auditar_agentes(
        srv,
        &meta.pessoa,
        "pessoa",
        "conta_usada_por_concessao",
        &meta.conta_id,
        &meta.provedor,
        &meta.no_id,
        "",
        resultado,
        codigo_erro,
        &detalhe,
    )
    .await;
}

fn extrair_cabecalhos_json(v: &Value) -> Vec<(String, String)> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(par) = item.as_array() else {
            continue;
        };
        if par.len() != 2 {
            continue;
        }
        if let (Some(k), Some(val)) = (par[0].as_str(), par[1].as_str()) {
            out.push((k.to_owned(), val.to_owned()));
        }
    }
    out
}

// ============================================================================
// Cliente HTTP/1.1 mínimo sobre tokio-rustls + DetectorEco em fluxo
// ============================================================================

/// Varredor de fluxo que substitui toda ocorrência exata da chave por `***` (`MASCARA`),
/// mesmo quando a chave é dividida entre dois blocos consecutivos.
/// Mantém chave e cauda em `Zeroizing` para zeragem garantida contra otimizações do compilador.
pub struct DetectorEco {
    chave: Zeroizing<Vec<u8>>,
    cauda: Zeroizing<Vec<u8>>,
}

impl DetectorEco {
    pub fn novo(chave: &Segredo) -> Self {
        Self {
            chave: Zeroizing::new(chave.expor().as_bytes().to_vec()),
            cauda: Zeroizing::new(Vec::new()),
        }
    }

    /// Processa um bloco novo de bytes, retornando `(bytes_seguros_para_emitir, encontrou_eco)`.
    /// Retém na cauda apenas o maior sufixo que é prefixo exato da chave: assim tokens SSE
    /// pequenos saem com latência zero, mas um eco partido entre dois blocos nunca escapa.
    pub fn alimentar(&mut self, bloco: &[u8]) -> (Vec<u8>, bool) {
        if self.chave.is_empty() {
            return (bloco.to_vec(), false);
        }
        let mut janela = Zeroizing::new(Vec::with_capacity(self.cauda.len() + bloco.len()));
        janela.extend_from_slice(&self.cauda);
        janela.extend_from_slice(bloco);
        self.cauda.clear();

        let (limpo, eco) = substituir_bytes(&janela, &self.chave, MASCARA.as_bytes());
        let manter = maior_sufixo_prefixo(&limpo, &self.chave);
        if manter == 0 {
            return (limpo, eco);
        }
        let corte = limpo.len() - manter;
        self.cauda.extend_from_slice(&limpo[corte..]);
        (limpo[..corte].to_vec(), eco)
    }

    /// Libera os bytes finais da cauda no encerramento do fluxo.
    pub fn finalizar(mut self) -> (Vec<u8>, bool) {
        if self.chave.is_empty() || self.cauda.is_empty() {
            return (std::mem::take(&mut *self.cauda), false);
        }
        let cauda = Zeroizing::new(std::mem::take(&mut *self.cauda));
        substituir_bytes(&cauda, &self.chave, MASCARA.as_bytes())
    }
}

fn maior_sufixo_prefixo(dados: &[u8], agulha: &[u8]) -> usize {
    let max_k = dados.len().min(agulha.len().saturating_sub(1));
    for k in (1..=max_k).rev() {
        if dados[dados.len() - k..] == agulha[..k] {
            return k;
        }
    }
    0
}

fn substituir_bytes(dados: &[u8], agulha: &[u8], troca: &[u8]) -> (Vec<u8>, bool) {
    if agulha.is_empty() || dados.len() < agulha.len() {
        return (dados.to_vec(), false);
    }
    let mut out = Vec::with_capacity(dados.len());
    let mut i = 0usize;
    let mut eco = false;
    while i < dados.len() {
        if i + agulha.len() <= dados.len() && &dados[i..i + agulha.len()] == agulha {
            out.extend_from_slice(troca);
            i += agulha.len();
            eco = true;
        } else {
            out.push(dados[i]);
            i += 1;
        }
    }
    (out, eco)
}

#[derive(Clone, Copy)]
enum ModoCorpoFornecedor {
    Fixo(usize),
    Chunked,
    AteEof,
}

struct RespostaAbertaFornecedor {
    status: u16,
    cabecalhos: Vec<(String, String)>,
    eco_cabecalhos: bool,
    modo_corpo: ModoCorpoFornecedor,
    sobra: Vec<u8>,
    stream: tokio_rustls::client::TlsStream<TcpStream>,
}

#[allow(clippy::too_many_arguments)]
async fn abrir_http_fornecedor(
    ger: &GerenciadorRepasse,
    destino: &DestinoRepasse,
    metodo: &str,
    caminho: &str,
    consulta: Option<&str>,
    cabecalhos: &[(String, String)],
    corpo: &[u8],
    chave: &Segredo,
    teste_cfg: Option<&FornecedorTesteRepasse>,
    mut cancelar_rx: watch::Receiver<bool>,
) -> Result<RespostaAbertaFornecedor, ErroClienteRepasse> {
    let tls_cfg = ger.obter_tls_config(teste_cfg)?;

    let prazo_conectar = Duration::from_secs(ct::REPASSE_CONECTAR_S);
    let inicio_con = Instant::now();
    let tcp = {
        let futuro_tcp = async {
            if let Some(t) = teste_cfg {
                TcpStream::connect(("127.0.0.1", t.porta_local)).await
            } else {
                TcpStream::connect((destino.host.as_str(), 443u16)).await
            }
        };
        tokio::select! {
            _ = aguardar_cancelar(&mut cancelar_rx) => return Err(ErroClienteRepasse::Cancelado),
            res = tokio::time::timeout(prazo_conectar, futuro_tcp) => match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(ErroClienteRepasse::Conexao(e.kind())),
                Err(_) => return Err(ErroClienteRepasse::Tempo),
            }
        }
    };
    let _ = tcp.set_nodelay(true);

    let nome_sni = ServerName::try_from(destino.host.clone())
        .map_err(|_| ErroClienteRepasse::Tls(ErrorKind::InvalidInput))?;
    let restante_con = prazo_conectar
        .checked_sub(inicio_con.elapsed())
        .ok_or(ErroClienteRepasse::Tempo)?;
    let mut stream = tokio::select! {
        _ = aguardar_cancelar(&mut cancelar_rx) => return Err(ErroClienteRepasse::Cancelado),
        res = tokio::time::timeout(restante_con, TlsConnector::from(tls_cfg).connect(nome_sni, tcp)) => match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(ErroClienteRepasse::Tls(e.kind())),
            Err(_) => return Err(ErroClienteRepasse::Tempo),
        }
    };

    // Monta cabeçalhos + chave de API exclusivamente dentro de `Zeroizing<Vec<u8>>` (§2.9, item 2).
    let mut buf_saida: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(512 + corpo.len()));
    buf_saida.extend_from_slice(metodo.as_bytes());
    buf_saida.push(b' ');
    buf_saida.extend_from_slice(caminho.as_bytes());
    if let Some(q) = consulta {
        buf_saida.push(b'?');
        buf_saida.extend_from_slice(q.as_bytes());
    }
    buf_saida.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    buf_saida.extend_from_slice(destino.host.as_bytes());
    buf_saida.extend_from_slice(b"\r\nConnection: close\r\n");
    if metodo == "POST" || !corpo.is_empty() {
        buf_saida.extend_from_slice(format!("Content-Length: {}\r\n", corpo.len()).as_bytes());
    }
    for (k, val) in cabecalhos {
        buf_saida.extend_from_slice(k.as_bytes());
        buf_saida.extend_from_slice(b": ");
        buf_saida.extend_from_slice(val.as_bytes());
        buf_saida.extend_from_slice(b"\r\n");
    }
    buf_saida.extend_from_slice(destino.auth_cabecalho.as_bytes());
    buf_saida.extend_from_slice(b": ");
    buf_saida.extend_from_slice(destino.auth_prefixo.as_bytes());
    buf_saida.extend_from_slice(chave.expor().as_bytes());
    buf_saida.extend_from_slice(b"\r\n\r\n");
    buf_saida.extend_from_slice(corpo);

    let prazo_primeiro = teste_cfg
        .and_then(|t| t.prazo_primeiro_byte)
        .unwrap_or_else(|| Duration::from_secs(ct::REPASSE_PRIMEIRO_BYTE_S));
    let inicio_resp = Instant::now();

    let res_envio = tokio::select! {
        _ = aguardar_cancelar(&mut cancelar_rx) => return Err(ErroClienteRepasse::Cancelado),
        res = tokio::time::timeout(prazo_primeiro, async {
            stream.write_all(&buf_saida).await?;
            stream.flush().await
        }) => res,
    };
    drop(buf_saida);
    match res_envio {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(ErroClienteRepasse::Conexao(e.kind())),
        Err(_) => return Err(ErroClienteRepasse::Tempo),
    }

    // Lê os cabeçalhos da resposta do fornecedor até `\r\n\r\n`.
    let mut bruto = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let fim_cab = loop {
        if let Some(pos) = bruto.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if bruto.len() >= TETO_CABECALHOS_FORNECEDOR {
            return Err(ErroClienteRepasse::RespostaInvalida);
        }
        let restante = prazo_primeiro
            .checked_sub(inicio_resp.elapsed())
            .ok_or(ErroClienteRepasse::Tempo)?;
        let n = tokio::select! {
            _ = aguardar_cancelar(&mut cancelar_rx) => return Err(ErroClienteRepasse::Cancelado),
            res = tokio::time::timeout(restante, stream.read(&mut tmp)) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(ErroClienteRepasse::Conexao(e.kind())),
                Err(_) => return Err(ErroClienteRepasse::Tempo),
            }
        };
        if n == 0 {
            return Err(ErroClienteRepasse::RespostaInvalida);
        }
        bruto.extend_from_slice(&tmp[..n]);
        if bruto.len() > TETO_CABECALHOS_FORNECEDOR && !bruto.windows(4).any(|w| w == b"\r\n\r\n") {
            return Err(ErroClienteRepasse::RespostaInvalida);
        }
    };

    let cab_txt =
        std::str::from_utf8(&bruto[..fim_cab]).map_err(|_| ErroClienteRepasse::RespostaInvalida)?;
    let mut linhas = cab_txt.split("\r\n");
    let linha_status = linhas.next().ok_or(ErroClienteRepasse::RespostaInvalida)?;
    let status: u16 = linha_status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or(ErroClienteRepasse::RespostaInvalida)?;

    // Nunca segue redirecionamento (§2.9).
    if (300..=399).contains(&status) {
        return Err(ErroClienteRepasse::Redirecionamento);
    }

    let mut cabecalhos_resp = Vec::new();
    let mut eco_cabecalhos = false;
    let mut content_length: Option<usize> = None;
    let mut eh_chunked = false;

    for linha in linhas {
        if linha.is_empty() {
            continue;
        }
        let Some((k, val)) = linha.split_once(':') else {
            continue;
        };
        let k_trim = k.trim();
        let val_trim = val.trim();
        if k_trim.is_empty() {
            continue;
        }
        if k_trim.eq_ignore_ascii_case("content-length")
            && let Ok(n) = val_trim.parse::<usize>()
        {
            content_length = Some(n);
        } else if k_trim.eq_ignore_ascii_case("transfer-encoding")
            && val_trim.to_ascii_lowercase().contains("chunked")
        {
            eh_chunked = true;
        }
        let k_min = k_trim.to_ascii_lowercase();
        if CABECALHOS_OMITIDOS_RESPOSTA.contains(&k_min.as_str()) {
            continue;
        }
        let tapado = nucleo_segredo::tapar(val_trim, &[chave]);
        if tapado != val_trim {
            eco_cabecalhos = true;
        }
        cabecalhos_resp.push((k_min, tapado));
    }

    if let Some(n) = content_length
        && n > ct::REPASSE_MAX_RESPOSTA_BYTES
    {
        return Err(ErroClienteRepasse::GrandeDemais);
    }

    let modo_corpo = if status == 204 || status == 304 {
        ModoCorpoFornecedor::Fixo(0)
    } else if eh_chunked {
        ModoCorpoFornecedor::Chunked
    } else if let Some(n) = content_length {
        ModoCorpoFornecedor::Fixo(n)
    } else {
        ModoCorpoFornecedor::AteEof
    };

    let sobra = bruto[fim_cab + 4..].to_vec();
    Ok(RespostaAbertaFornecedor {
        status,
        cabecalhos: cabecalhos_resp,
        eco_cabecalhos,
        modo_corpo,
        sobra,
        stream,
    })
}

async fn ler_corpo_curto<S: AsyncRead + Unpin>(
    mut stream: S,
    mut buf: Vec<u8>,
    tamanho: usize,
    chave: &Segredo,
    prazo_entre: Duration,
    prazo_global: Instant,
    mut cancelar_rx: watch::Receiver<bool>,
) -> Result<(Vec<u8>, bool), ErroClienteRepasse> {
    let mut tmp = [0u8; 16384];
    while buf.len() < tamanho {
        let restante_global = prazo_global
            .checked_duration_since(Instant::now())
            .ok_or(ErroClienteRepasse::Tempo)?;
        let prazo = prazo_entre.min(restante_global);
        let falta = (tamanho - buf.len()).min(tmp.len());
        let n = tokio::select! {
            _ = aguardar_cancelar(&mut cancelar_rx) => return Err(ErroClienteRepasse::Cancelado),
            res = tokio::time::timeout(prazo, stream.read(&mut tmp[..falta])) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(ErroClienteRepasse::Conexao(e.kind())),
                Err(_) => return Err(ErroClienteRepasse::Tempo),
            }
        };
        if n == 0 {
            return Err(ErroClienteRepasse::RespostaInvalida);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf.truncate(tamanho);
    let (seguro, eco) = substituir_bytes(&buf, chave.expor().as_bytes(), MASCARA.as_bytes());
    Ok((seguro, eco))
}

#[allow(clippy::too_many_arguments)]
async fn bombear_fluxo_fornecedor<S: AsyncRead + Unpin>(
    srv: Arc<Srv>,
    id_repasse: String,
    meta: MetaAuditoriaRepasse,
    mut stream: S,
    sobra: Vec<u8>,
    modo: ModoCorpoFornecedor,
    chave: Segredo,
    tx: mpsc::Sender<EventoFluxo>,
    prazo_entre: Duration,
    prazo_global: Instant,
    mut cancelar_rx: watch::Receiver<bool>,
) {
    let mut detector = DetectorEco::novo(&chave);
    drop(chave);
    let mut total_bytes: usize = 0;
    let mut eco_acumulado = false;

    let res = match modo {
        ModoCorpoFornecedor::Fixo(tam) => {
            bombear_fixo_ou_eof(
                &mut stream,
                sobra,
                Some(tam),
                &mut detector,
                &mut total_bytes,
                &mut eco_acumulado,
                &tx,
                prazo_entre,
                prazo_global,
                &mut cancelar_rx,
            )
            .await
        }
        ModoCorpoFornecedor::AteEof => {
            bombear_fixo_ou_eof(
                &mut stream,
                sobra,
                None,
                &mut detector,
                &mut total_bytes,
                &mut eco_acumulado,
                &tx,
                prazo_entre,
                prazo_global,
                &mut cancelar_rx,
            )
            .await
        }
        ModoCorpoFornecedor::Chunked => {
            bombear_chunked(
                &mut stream,
                sobra,
                &mut detector,
                &mut total_bytes,
                &mut eco_acumulado,
                &tx,
                prazo_entre,
                prazo_global,
                &mut cancelar_rx,
            )
            .await
        }
    };

    // Libera imediatamente o socket TLS e o detector antes de qualquer espera de drenagem.
    drop(stream);
    let (final_bytes, eco_final) = detector.finalizar();

    let mut resultado_orfao = "ok";
    let mut codigo_orfao = String::new();
    let mut detalhe_orfao: Option<String> = None;

    match res {
        Ok(()) => {
            let eco_total = eco_acumulado || eco_final;
            if eco_total {
                codigo_orfao = "repasse.eco_de_segredo".to_owned();
            }
            let ok_envio = if !final_bytes.is_empty() {
                enviar_fatiado(&tx, final_bytes, eco_total, &mut cancelar_rx, prazo_global)
                    .await
                    .is_ok()
            } else {
                true
            };
            if ok_envio {
                let _ = enviar_evento_com_cancelamento(
                    &tx,
                    EventoFluxo::Fim { eco: eco_total },
                    &mut cancelar_rx,
                    prazo_global,
                )
                .await;
            }
        }
        Err(ErroBombeamento::Cancelado) => {
            // `try_send` nunca bloqueia mesmo se o canal bounded estiver cheio.
            let _ = tx.try_send(EventoFluxo::Erro {
                codigo: ct::REPASSE_SEM_ALCANCE.codigo,
                mensagem: "Chamada de repasse cancelada.",
                pode_repetir: false,
                detalhe_erro: "cancelado".to_owned(),
                eco: false,
            });
            srv.repasse.remover(&id_repasse);
            let (bytes_volta, precisa_auditar) = meta
                .estado
                .lock()
                .map(|mut st| {
                    let aud = !st.auditado;
                    if aud {
                        st.auditado = true;
                    }
                    (st.bytes_volta, aud)
                })
                .unwrap_or((0, false));
            if precisa_auditar {
                auditar_meta(
                    &srv,
                    &meta,
                    &id_repasse,
                    bytes_volta,
                    "cancelado",
                    ct::REPASSE_SEM_ALCANCE.codigo,
                    Some("cancelado_em_fluxo"),
                )
                .await;
            }
            return;
        }
        Err(ErroBombeamento::Cliente(err)) => {
            let cod = err.codigo_contrato();
            resultado_orfao = "falhou";
            codigo_orfao = cod.codigo.to_owned();
            detalhe_orfao = Some(err.rotulo_auditoria());
            let _ = enviar_evento_com_cancelamento(
                &tx,
                EventoFluxo::Erro {
                    codigo: cod.codigo,
                    mensagem: err.mensagem(),
                    pode_repetir: cod.pode_repetir,
                    detalhe_erro: err.rotulo_auditoria(),
                    eco: false,
                },
                &mut cancelar_rx,
                prazo_global,
            )
            .await;
        }
    }

    // Guarda contra órfãos: se o nó nunca mais chamar `repasse.ler` após o término do fluxo,
    // remove a entrada após a janela de drenagem e garante a auditoria.
    let prazo_drenagem = Duration::from_secs(ct::REPASSE_LONG_POLL_S + 10);
    tokio::select! {
        _ = tx.closed() => {}
        _ = aguardar_cancelar(&mut cancelar_rx) => {}
        _ = tokio::time::sleep(prazo_drenagem) => {}
    }
    drop(tx);
    if srv.repasse.remover(&id_repasse).is_some() {
        let (bytes_volta, precisa_auditar) = meta
            .estado
            .lock()
            .map(|mut st| {
                let aud = !st.auditado;
                if aud {
                    st.auditado = true;
                }
                (st.bytes_volta, aud)
            })
            .unwrap_or((0, false));
        if precisa_auditar {
            let det = detalhe_orfao.as_deref().or(Some("orfao_sem_leitura"));
            auditar_meta(
                &srv,
                &meta,
                &id_repasse,
                bytes_volta,
                resultado_orfao,
                &codigo_orfao,
                det,
            )
            .await;
        }
    }
}

enum ErroBombeamento {
    Cancelado,
    Cliente(ErroClienteRepasse),
}

async fn enviar_evento_com_cancelamento(
    tx: &mpsc::Sender<EventoFluxo>,
    ev: EventoFluxo,
    cancelar_rx: &mut watch::Receiver<bool>,
    prazo_global: Instant,
) -> Result<(), ErroBombeamento> {
    let deadline = tokio::time::Instant::from_std(prazo_global);
    tokio::select! {
        _ = aguardar_cancelar(cancelar_rx) => Err(ErroBombeamento::Cancelado),
        _ = tokio::time::sleep_until(deadline) => Err(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo)),
        res = tx.send(ev) => res.map_err(|_| ErroBombeamento::Cancelado),
    }
}

async fn enviar_fatiado(
    tx: &mpsc::Sender<EventoFluxo>,
    dados: Vec<u8>,
    eco: bool,
    cancelar_rx: &mut watch::Receiver<bool>,
    prazo_global: Instant,
) -> Result<(), ErroBombeamento> {
    if dados.len() <= ct::REPASSE_MAX_PARTE_BYTES {
        return enviar_evento_com_cancelamento(
            tx,
            EventoFluxo::Parte { bytes: dados, eco },
            cancelar_rx,
            prazo_global,
        )
        .await;
    }
    let mut marcou_eco = false;
    for fatia in dados.chunks(ct::REPASSE_MAX_PARTE_BYTES) {
        let e = eco && !marcou_eco;
        marcou_eco = true;
        enviar_evento_com_cancelamento(
            tx,
            EventoFluxo::Parte {
                bytes: fatia.to_vec(),
                eco: e,
            },
            cancelar_rx,
            prazo_global,
        )
        .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn bombear_fixo_ou_eof<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut sobra: Vec<u8>,
    limite_fixo: Option<usize>,
    detector: &mut DetectorEco,
    total_bytes: &mut usize,
    eco_acumulado: &mut bool,
    tx: &mpsc::Sender<EventoFluxo>,
    prazo_entre: Duration,
    prazo_global: Instant,
    cancelar_rx: &mut watch::Receiver<bool>,
) -> Result<(), ErroBombeamento> {
    if let Some(lim) = limite_fixo
        && sobra.len() > lim
    {
        sobra.truncate(lim);
    }
    if !sobra.is_empty() {
        *total_bytes = total_bytes.saturating_add(sobra.len());
        if *total_bytes > ct::REPASSE_MAX_RESPOSTA_BYTES {
            return Err(ErroBombeamento::Cliente(ErroClienteRepasse::GrandeDemais));
        }
        let (seguro, eco) = detector.alimentar(&sobra);
        *eco_acumulado |= eco;
        if !seguro.is_empty() {
            enviar_fatiado(tx, seguro, eco, cancelar_rx, prazo_global).await?;
        }
    }
    let mut tmp = [0u8; 32768];
    loop {
        if let Some(lim) = limite_fixo
            && *total_bytes >= lim
        {
            return Ok(());
        }
        let restante_global = prazo_global
            .checked_duration_since(Instant::now())
            .ok_or(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo))?;
        let prazo = prazo_entre.min(restante_global);
        let max_ler = match limite_fixo {
            Some(lim) => (lim - *total_bytes).min(tmp.len()),
            None => tmp.len(),
        };
        let n = tokio::select! {
            _ = aguardar_cancelar(cancelar_rx) => return Err(ErroBombeamento::Cancelado),
            res = tokio::time::timeout(prazo, stream.read(&mut tmp[..max_ler])) => match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    // Em AteEof, fechamento abrupto sem close_notify pode ocorrer no fim do corpo.
                    if limite_fixo.is_none() && e.kind() == ErrorKind::UnexpectedEof {
                        0
                    } else {
                        return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Conexao(e.kind())));
                    }
                }
                Err(_) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo)),
            }
        };
        if n == 0 {
            if limite_fixo.is_some() {
                return Err(ErroBombeamento::Cliente(
                    ErroClienteRepasse::RespostaInvalida,
                ));
            }
            return Ok(());
        }
        *total_bytes = total_bytes.saturating_add(n);
        if *total_bytes > ct::REPASSE_MAX_RESPOSTA_BYTES {
            return Err(ErroBombeamento::Cliente(ErroClienteRepasse::GrandeDemais));
        }
        let (seguro, eco) = detector.alimentar(&tmp[..n]);
        *eco_acumulado |= eco;
        if !seguro.is_empty() {
            enviar_fatiado(tx, seguro, eco, cancelar_rx, prazo_global).await?;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn bombear_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut bruto: Vec<u8>,
    detector: &mut DetectorEco,
    total_bytes: &mut usize,
    eco_acumulado: &mut bool,
    tx: &mpsc::Sender<EventoFluxo>,
    prazo_entre: Duration,
    prazo_global: Instant,
    cancelar_rx: &mut watch::Receiver<bool>,
) -> Result<(), ErroBombeamento> {
    let mut pos = 0usize;
    let mut tmp = [0u8; 32768];

    loop {
        // Lê linha de tamanho do chunk (`<hex>\r\n`).
        let fim_linha = loop {
            if let Some(rel) = bruto[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if bruto.len() - pos > 1024 {
                return Err(ErroBombeamento::Cliente(
                    ErroClienteRepasse::RespostaInvalida,
                ));
            }
            let restante_global = prazo_global
                .checked_duration_since(Instant::now())
                .ok_or(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo))?;
            let prazo = prazo_entre.min(restante_global);
            let n = tokio::select! {
                _ = aguardar_cancelar(cancelar_rx) => return Err(ErroBombeamento::Cancelado),
                res = tokio::time::timeout(prazo, stream.read(&mut tmp)) => match res {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Conexao(e.kind()))),
                    Err(_) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo)),
                }
            };
            if n == 0 {
                return Err(ErroBombeamento::Cliente(
                    ErroClienteRepasse::RespostaInvalida,
                ));
            }
            bruto.extend_from_slice(&tmp[..n]);
        };

        let linha = std::str::from_utf8(&bruto[pos..fim_linha])
            .map_err(|_| ErroBombeamento::Cliente(ErroClienteRepasse::RespostaInvalida))?;
        let hex = linha.split(';').next().unwrap_or("").trim();
        let tam = usize::from_str_radix(hex, 16)
            .map_err(|_| ErroBombeamento::Cliente(ErroClienteRepasse::RespostaInvalida))?;
        pos = fim_linha + 2;

        if tam == 0 {
            return Ok(());
        }
        *total_bytes = total_bytes.saturating_add(tam);
        if *total_bytes > ct::REPASSE_MAX_RESPOSTA_BYTES {
            return Err(ErroBombeamento::Cliente(ErroClienteRepasse::GrandeDemais));
        }

        let mut falta = tam;
        while falta > 0 {
            if pos < bruto.len() {
                let disp = (bruto.len() - pos).min(falta);
                let (seguro, eco) = detector.alimentar(&bruto[pos..pos + disp]);
                *eco_acumulado |= eco;
                if !seguro.is_empty() {
                    enviar_fatiado(tx, seguro, eco, cancelar_rx, prazo_global).await?;
                }
                pos += disp;
                falta -= disp;
                if pos > 65536 {
                    bruto.drain(..pos);
                    pos = 0;
                }
                continue;
            }
            bruto.clear();
            pos = 0;
            let restante_global = prazo_global
                .checked_duration_since(Instant::now())
                .ok_or(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo))?;
            let prazo = prazo_entre.min(restante_global);
            let n = tokio::select! {
                _ = aguardar_cancelar(cancelar_rx) => return Err(ErroBombeamento::Cancelado),
                res = tokio::time::timeout(prazo, stream.read(&mut tmp)) => match res {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Conexao(e.kind()))),
                    Err(_) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo)),
                }
            };
            if n == 0 {
                return Err(ErroBombeamento::Cliente(
                    ErroClienteRepasse::RespostaInvalida,
                ));
            }
            bruto.extend_from_slice(&tmp[..n]);
        }

        // Consome o `\r\n` após o corpo do chunk.
        while bruto.len() - pos < 2 {
            let restante_global = prazo_global
                .checked_duration_since(Instant::now())
                .ok_or(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo))?;
            let prazo = prazo_entre.min(restante_global);
            let n = tokio::select! {
                _ = aguardar_cancelar(cancelar_rx) => return Err(ErroBombeamento::Cancelado),
                res = tokio::time::timeout(prazo, stream.read(&mut tmp)) => match res {
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Conexao(e.kind()))),
                    Err(_) => return Err(ErroBombeamento::Cliente(ErroClienteRepasse::Tempo)),
                }
            };
            if n == 0 {
                return Err(ErroBombeamento::Cliente(
                    ErroClienteRepasse::RespostaInvalida,
                ));
            }
            bruto.extend_from_slice(&tmp[..n]);
        }
        if &bruto[pos..pos + 2] != b"\r\n" {
            return Err(ErroBombeamento::Cliente(
                ErroClienteRepasse::RespostaInvalida,
            ));
        }
        pos += 2;
        if pos > 65536 {
            bruto.drain(..pos);
            pos = 0;
        }
    }
}

async fn aguardar_cancelar(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn valida_destinos_caminhos_consultas_e_cabecalhos() {
        let cat = CatalogoAgentes::global();
        let Some(cl) = cat.destino_repasse("claude") else {
            return;
        };
        assert_eq!(cl.host, "api.anthropic.com");
        assert!(cat.destino_repasse("opencode").is_none());
        assert!(cat.destino_repasse("antigravity").is_none());

        let c_ok = validar_destino_e_filtrar(
            cl,
            "POST",
            "/v1/messages",
            None,
            &[
                ("Anthropic-Version".into(), "2023-06-01".into()),
                ("x-api-key".into(), "falsa".into()),
                ("Authorization".into(), "Bearer ruim".into()),
                ("X-Estranho".into(), "1".into()),
            ],
        );
        assert_eq!(
            c_ok,
            Ok((
                "/v1/messages".to_owned(),
                None,
                vec![("anthropic-version".to_owned(), "2023-06-01".to_owned())]
            ))
        );

        // Recusas de destino/caminho/método/consulta.
        for (met, cam, q) in [
            ("DELETE", "/v1/messages", None),
            ("POST", "/v1/messages/../admin", None),
            ("POST", "/v1//messages", None),
            ("POST", "/v1/messages%2fextra", None),
            ("POST", "/v1/outro", None),
            ("POST", "/v1/messages", Some("key=segredo")),
            ("POST", "/v1/messages", Some("alt=sse")),
        ] {
            assert_eq!(
                validar_destino_e_filtrar(cl, met, cam, q, &[]),
                Err(ct::REPASSE_DESTINO_PROIBIDO),
                "{met} {cam} {q:?}"
            );
        }

        // Gemini aceita `/v1beta/models/*` e consulta só `alt`, nunca `key=`.
        let Some(gem) = cat.destino_repasse("gemini") else {
            return;
        };
        assert!(
            validar_destino_e_filtrar(
                gem,
                "POST",
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
                Some("alt=sse"),
                &[]
            )
            .is_ok()
        );
        assert_eq!(
            validar_destino_e_filtrar(
                gem,
                "POST",
                "/v1beta/models/gemini-2.5-pro:generateContent",
                Some("alt=sse&key=abc"),
                &[]
            ),
            Err(ct::REPASSE_DESTINO_PROIBIDO)
        );
        assert_eq!(
            validar_destino_e_filtrar(gem, "POST", "/v1beta/models/a/b", None, &[]),
            Err(ct::REPASSE_DESTINO_PROIBIDO)
        );
    }

    #[test]
    fn detector_eco_tapa_chave_mesmo_cruzando_fronteira_de_chunks() {
        let chave = Segredo::novo("sk-ant-MARCADOR-EXATO-9988");
        let mut det = DetectorEco::novo(&chave);
        let mut saida = Vec::new();
        let mut eco = false;

        // Divide o eco exatamente no meio da chave entre dois chunks.
        for parte in [
            &b"erro: chave sk-ant-MARC"[..],
            &b"ADOR-EXATO-9988 recusada"[..],
        ] {
            let (s, e) = det.alimentar(parte);
            saida.extend_from_slice(&s);
            eco |= e;
        }
        let (fim, e_fim) = det.finalizar();
        saida.extend_from_slice(&fim);
        eco |= e_fim;

        let txt = String::from_utf8_lossy(&saida);
        assert!(eco, "deveria detectar eco cruzando chunks");
        assert!(!txt.contains("sk-ant-MARCADOR-EXATO-9988"), "{txt}");
        assert_eq!(txt, "erro: chave *** recusada");

        // Emissão imediata de chunk SSE menor que a chave quando não há prefixo dela.
        let mut det_sse = DetectorEco::novo(&chave);
        let (imediato, e_sse) = det_sse.alimentar(b"data: oi\n\n");
        assert!(!e_sse);
        assert_eq!(imediato, b"data: oi\n\n");
    }

    #[test]
    fn no_estado_suporta_repasse_exige_recurso_ou_revisao_11() {
        assert!(!no_estado_suporta_repasse(&json!({"motor": "0.1.0"})));
        assert!(!no_estado_suporta_repasse(&json!({
            "revisao_contrato": 9,
            "recursos": ["sessao.anexo_gravar"]
        })));
        assert!(no_estado_suporta_repasse(&json!({
            "recursos": ["sessao.anexo_gravar", "repasse"]
        })));
        assert!(no_estado_suporta_repasse(&json!({
            "revisao_contrato": 11
        })));
    }
}
