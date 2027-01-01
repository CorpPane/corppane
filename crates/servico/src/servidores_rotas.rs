//! Rotas HTTP/SSE e fachada de agentes dos Servidores SSH remotos (`CADERNO-13` v1.1, fatia
//! `S2-WIRE`, `C13-37`).
//!
//! Handlers finos: a regra de negócio mora em `nucleo-servidores` (domínio, repositório SQLite,
//! pool `russh`, SFTP, túneis, terminal e tarefas). Aqui fica só o que é do `servico`:
//! - cadeia de autorização `C13-04` (`so_apps` → `403 acesso.somente_apps`, `tipo_ator ==
//!   "servico"` → `403` em mutação/terminal, `404 servidor.nao_encontrado` sem oráculo para quem
//!   não tem permissão, Nível 3 `CM-27` por `desafio_nivel3_id` ou `X-Nucleo-Desafio-N3`);
//! - `Idempotency-Key` (`CM-31`) nas mutações com corpo JSON;
//! - fonte de chaves do pool sobre `chaves_cofre` (Cofre HKDF `v2:`, `C13-14`): o pool só vê o
//!   material decifrado durante o aperto de mão (`Zeroizing`);
//! - eventos `servidor.*` no fluxo (`C13-18`), um por destinatário (o outbox filtra por pessoa),
//!   com os campos de dono só para o dono e para administradores;
//! - auditoria em `servidores_ssh_auditoria` (`C13-28`);
//! - despacho `sp24_*` em `POST /api/v1/permissoes/{pedido}/responder` (`C13-27.3`);
//! - fachada das 6 ferramentas de agente (`C13-29`), usada pelo MCP e pelo Code Mode.

#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use futures_util::{Stream, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::filtros_revisao::{
    EntradaAvaliacaoFiltro, EscopoFluxoFiltro, avaliar_filtro, carregar_config_filtros_pool,
};
use nucleo_fundacao::recusa::Recusa;
use nucleo_servidores::cripto;
use nucleo_servidores::dominio::modelo::{
    Ambiente, AtualizacaoServidorInput, CadastroServidorInput, CapacidadesServidores, EscopoAcesso,
    EstadoServidor, EstadoTarefa, EstadoTerminal, EstadoTunel, ModoInstalacao, ModoTransporte,
    NivelAcao, OperacaoS24, OrigemChave, PapelConta, PedidoS24Ssh, PerfilAcesso,
    PermissaoFuncionario, PermissaoPessoa, RegistroAuditoriaSsh, RegistroSondaSsh,
    ResultadoAuditoria, ServidorSsh, TipoAtor as TipoAtorSsh, TipoBind, VisibilidadePessoas,
    validar_cadastro_servidor,
};
use nucleo_servidores::dominio::politica_comandos::{
    classificar_operacao_comando, validar_comando_somente_leitura,
};
use nucleo_servidores::dominio::redator::{
    ResultadoRedacao, cercar_saida_servidor, detectar_sinais_m73,
};
use nucleo_servidores::dominio::repositorio::{
    DesfechoRespostaS24, NovaTarefaInput, NovoPedidoS24Input, NovoTunelInput,
    RepositorioServidoresSsh, ResumoTeardown,
};
use nucleo_servidores::dominio::sftp_e_tuneis::{
    eh_caminho_sensivel_remoto, normalizar_caminho_posix, validar_caminho_leitura_comando,
};
use nucleo_servidores::execucao::{self, OpcoesExec};
use nucleo_servidores::pool::{EventoPool, LimitesPool, Pool};
use nucleo_servidores::sftp::{ClienteSftp, TipoEntrada};
use nucleo_servidores::ssrf_ssh::{PoliticaDestino, ResolvedorSistema};
use nucleo_servidores::transporte::{
    CofreChaves, Conector, ConfigTransporte, DestinoSsh, ErroSsh, Rota,
};
use nucleo_servidores::tuneis::{BindTunel, OCIOSIDADE_FLUXO, PedidoTunel};
use nucleo_servidores::{sonda, tarefas, terminal as term_ssh, tuneis};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::api::ErroApi;
use crate::autenticacao::Ator;
use crate::navegador::validar_cabecalho_acao;
use crate::seguranca::{CSP_CONTEUDO, Credencial, Identidade};
use crate::{Srv, travar, util};

type HmacSha256 = Hmac<Sha256>;

/// Cabeçalho canônico da prova Nível 3 (`C13-04.2`).
pub const CABECALHO_DESAFIO_N3: &str = "x-nucleo-desafio-n3";
/// TTL do cache de sonda (`C13-17.2`).
pub const TTL_CACHE_SONDA_S: i64 = 30;
/// Sondas forçadas por servidor por minuto (`C13-17.2`).
pub const MAX_SONDAS_FORCADAS_MIN: usize = 6;
/// `testar-chave` por pessoa por minuto (`429`).
pub const MAX_TESTAR_CHAVE_MIN: usize = 10;
/// Entradas de terminal por pessoa por minuto (`C13-19.1`).
pub const MAX_ENTRADAS_TERMINAL_MIN: usize = 600;
/// Tetos de terminal (`C13-08.2`): por pessoa e servidor, por pessoa, global.
pub const MAX_TERMINAIS_PESSOA_SERVIDOR: usize = 4;
pub const MAX_TERMINAIS_PESSOA: usize = 8;
pub const MAX_TERMINAIS_GLOBAL: usize = 32;
/// Ociosidade sem cliente SSE e vida máxima do terminal (`C13-19.2`).
pub const OCIOSIDADE_TERMINAL: Duration = Duration::from_secs(30 * 60);
pub const VIDA_MAXIMA_TERMINAL: Duration = Duration::from_secs(12 * 3600);
/// Tarefas `rodando` por servidor e global (`C13-21.5`).
pub const MAX_TAREFAS_SERVIDOR: i64 = 8;
pub const MAX_TAREFAS_GLOBAL: i64 = 32;
/// TTL do pedido `S-24` (10 anos = sem limite de 10 minutos; migração 119).
pub const TTL_PEDIDO_S24_S: i64 = nucleo_servidores::dominio::modelo::MAX_TTL_PEDIDO_S24_S;
/// Retorno de agente (`C13-23.1`).
pub const MAX_RETORNO_AGENTE_CHARS: usize = 24_000;
/// Upload HTTP (`C13-20.3`).
pub const MAX_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;

// ------------------------------------------------------------------ configuração e estado

/// Configuração da fatia (sem campo novo em `config.rs`: os padrões são os fail-closed da v1).
#[derive(Debug, Clone)]
pub struct ConfigServidores {
    /// `base` (multi-usuário, padrão seguro: túnel só `uds`) ou `sozinho`.
    pub modo_instalacao: ModoInstalacao,
    /// `EP13-02` ativa (transporte `no_ponte`). Sempre `false` na v1.
    pub ep13_02_habilitada: bool,
    /// Diretório dos túneis `uds` em `sozinho` (em `base` vale o runtime do `usuario_so` do dono).
    pub pasta_tuneis_sozinho: PathBuf,
}

impl ConfigServidores {
    fn de(srv: &Srv) -> Self {
        Self {
            modo_instalacao: ModoInstalacao::Base,
            ep13_02_habilitada: false,
            pasta_tuneis_sozinho: srv.cfg.pasta_dados.join("tuneis-ssh"),
        }
    }
}

/// Terminal vivo em memória (o banco guarda só metadados, `C13-19.3`).
struct TerminalVivo {
    servidor_id: String,
    dono: String,
    cols: u16,
    rows: u16,
    criado_em: i64,
    ssh: term_ssh::TerminalSsh,
    /// Clientes SSE ligados (a ociosidade só corre sem nenhum).
    clientes: std::sync::atomic::AtomicUsize,
    ultima_presenca: std::sync::atomic::AtomicI64,
}

/// Túnel vivo: a tarefa vigia é dona do `TunelAtivo`; aqui fica o pedido de fecho.
struct TunelVivo {
    servidor_id: String,
    dono: String,
    sessao_id: String,
    fechar: watch::Sender<bool>,
    fim: watch::Receiver<Option<EstadoTunel>>,
}

/// Estado global da fatia (mesmo padrão de `terminal.rs`).
pub struct EstadoServidores {
    pub repo: RepositorioServidoresSsh,
    pub pool: Arc<Pool>,
    pub cfg: ConfigServidores,
    cofre_ssh: Arc<CofreSsh>,
    terminais: Mutex<HashMap<String, Arc<TerminalVivo>>>,
    tuneis: Mutex<HashMap<String, TunelVivo>>,
    janelas: Mutex<HashMap<String, VecDeque<i64>>>,
    chave_resumo: Zeroizing<[u8; 32]>,
    /// Pedido `sp24_*` → (seq global mínimo do cartão `permissao.pedida`, vence_em). Prova do
    /// `visto_ate` (R1 `A3`); some no reinício, junto com a chave do resumo.
    seq_pedidos: Mutex<HashMap<String, (u64, i64)>>,
}

/// Estado por instância de `Srv` (os testes sobem vários no mesmo processo). A chave é o
/// endereço do `Srv`; o `Weak` impede reaproveitar o estado de um `Srv` que já caiu.
type MapaEstados = Mutex<HashMap<usize, (std::sync::Weak<Srv>, Arc<EstadoServidores>)>>;
static ESTADOS: OnceLock<MapaEstados> = OnceLock::new();

fn chave_srv(srv: &Srv) -> usize {
    std::ptr::from_ref(srv) as usize
}

fn mapa_estados() -> &'static MapaEstados {
    ESTADOS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Monta o estado (pool, conector, cofre) e liga o tradutor de eventos do pool. Chamado uma vez
/// em `montar_app`; uma segunda chamada não troca o estado.
pub fn iniciar(srv: &Arc<Srv>) {
    if estado(srv).is_ok() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        util::registrar("servidores: sem runtime tokio; Servidores SSH ficam desligados");
        return;
    }
    let chave_resumo = match util::aleatorio::<32>() {
        Ok(c) => Zeroizing::new(c),
        Err(e) => {
            util::registrar(&format!(
                "servidores: sem entropia para a chave de resumo: {e}"
            ));
            return;
        }
    };
    let cofre_ssh = Arc::new(CofreSsh {
        cofre: srv.agentes.cofre.clone(),
        cache: Mutex::new(HashMap::new()),
    });
    let cfg = ConfigServidores::de(srv);
    let conector = Arc::new(Conector::novo(
        ConfigTransporte {
            ponte_tcp_disponivel: cfg.ep13_02_habilitada,
            ..ConfigTransporte::default()
        },
        Arc::new(ResolvedorSistema),
        cofre_ssh.clone(),
    ));
    let pool = Pool::novo(conector, LimitesPool::default());
    let est = Arc::new(EstadoServidores {
        repo: RepositorioServidoresSsh::novo(
            srv.banco.pool_nucleo().clone(),
            srv.banco.pool_eventos().clone(),
        ),
        pool,
        cfg,
        cofre_ssh,
        terminais: Mutex::new(HashMap::new()),
        tuneis: Mutex::new(HashMap::new()),
        janelas: Mutex::new(HashMap::new()),
        chave_resumo,
        seq_pedidos: Mutex::new(HashMap::new()),
    });
    {
        let mut m = travar(mapa_estados());
        m.retain(|_, (w, _)| w.strong_count() > 0);
        m.insert(chave_srv(srv), (Arc::downgrade(srv), est.clone()));
    }
    // Terminais e túneis vivem só na memória deste processo: o que ficou `ativo` no banco de uma
    // execução anterior é fechado já (os contadores andam pelos gatilhos de `055`).
    let pool_nucleo = srv.banco.pool_nucleo().clone();
    tokio::spawn(async move {
        let agora = util::agora_unix();
        let r1 = sqlx::query(
            "UPDATE servidores_ssh_terminais SET estado = 'encerrado', \
                    motivo_encerramento = 'reinicio', encerrado_em = ?1, ultima_atividade_em = ?1 \
              WHERE estado = 'ativo'",
        )
        .bind(agora)
        .execute(&pool_nucleo)
        .await;
        let r2 = sqlx::query(
            "UPDATE servidores_ssh_tuneis SET estado = 'encerrado', encerrado_em = ?1 \
              WHERE estado IN ('ativo', 'reconectando')",
        )
        .bind(agora)
        .execute(&pool_nucleo)
        .await;
        if let (Err(e), _) | (_, Err(e)) = (&r1, &r2) {
            util::registrar(&format!("servidores: fechar sobras do reinício: {e}"));
        }
    });
    let mut rx = est.pool.assinar();
    // Os dois `Weak` deixam o estado (e o pool) cair junto com o `Srv`: a tarefa não os segura.
    let srv_ev = Arc::downgrade(srv);
    let est_ev = Arc::downgrade(&est);
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let (Some(srv_ev), Some(est_ev)) = (srv_ev.upgrade(), est_ev.upgrade()) else {
                        break;
                    };
                    traduzir_evento_pool(&srv_ev, &est_ev, ev).await;
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

fn estado(srv: &Srv) -> Result<Arc<EstadoServidores>, ErroApi> {
    let m = travar(mapa_estados());
    m.get(&chave_srv(srv))
        .filter(|(w, _)| w.strong_count() > 0)
        .map(|(_, e)| e.clone())
        .ok_or_else(|| {
            ErroApi::novo(
                503,
                "servidor.indisponivel",
                "Servidores SSH ainda não foram iniciados nesta instalação.",
                true,
            )
        })
}

impl EstadoServidores {
    /// Janela deslizante de 60 s por chave (`true` = cabe).
    fn cabe_na_janela(&self, chave: &str, teto: usize) -> bool {
        let agora = util::agora_unix();
        let mut j = travar(&self.janelas);
        let fila = j.entry(chave.to_owned()).or_default();
        while fila.front().is_some_and(|t| agora - *t >= 60) {
            fila.pop_front();
        }
        if fila.len() >= teto {
            return false;
        }
        fila.push_back(agora);
        true
    }

    fn resumo_hmac(&self, carga: &str) -> Result<String, ErroApi> {
        let mut m = HmacSha256::new_from_slice(self.chave_resumo.as_slice())
            .map_err(|_| ErroApi::interno("hmac do resumo"))?;
        m.update(carga.as_bytes());
        let out = m.finalize().into_bytes();
        // 64 hex, sem prefixo: é o formato do `CHECK (length(resumo_hmac) = 64)` da `055` e
        // de `criar_pedido_s24`; o cartão e o responder usam o mesmo texto (R1 `A1`).
        Ok(out.iter().map(|b| format!("{b:02x}")).collect())
    }
}

// ------------------------------------------------------------------ cofre de chaves do pool

#[derive(Clone)]
struct ChaveCifrada {
    escopo: String,
    dono_ou_app_id: String,
    valor_enc: String,
    rotacionado_em: i64,
}

/// `CofreChaves` sobre `chaves_cofre`: o texto cifrado é lido de forma assíncrona antes de cada
/// empréstimo ([`CofreSsh::preparar`]); o `abrir` síncrono do pool só decifra, em `Zeroizing`.
/// Nada em claro fica em cache (`C13-14.3`).
pub struct CofreSsh {
    cofre: Arc<Cofre>,
    cache: Mutex<HashMap<String, ChaveCifrada>>,
}

impl CofreSsh {
    async fn preparar(&self, srv: &Srv, chave_id: &str) -> Result<i64, ErroApi> {
        let row = sqlx::query(
            "SELECT escopo, dono_ou_app_id, tipo_valor, valor_enc, rotacionado_em \
               FROM chaves_cofre WHERE id = ?1",
        )
        .bind(chave_id)
        .fetch_optional(srv.banco.pool_nucleo())
        .await
        .map_err(|e| ErroApi::interno(&format!("ler chaves_cofre: {e}")))?;
        let Some(r) = row else {
            return Err(erro_codigo(
                422,
                "servidor.chave_cofre_incompativel",
                "A chave do servidor não está mais no Cofre.",
            ));
        };
        let tipo: String = r.try_get("tipo_valor").map_err(erro_sql)?;
        if tipo != "secreto_local" {
            return Err(erro_codigo(
                422,
                "servidor.chave_cofre_incompativel",
                "A chave do servidor precisa ser um segredo local do Cofre.",
            ));
        }
        let c = ChaveCifrada {
            escopo: r.try_get("escopo").map_err(erro_sql)?,
            dono_ou_app_id: r.try_get("dono_ou_app_id").map_err(erro_sql)?,
            valor_enc: r.try_get("valor_enc").map_err(erro_sql)?,
            rotacionado_em: r.try_get("rotacionado_em").map_err(erro_sql)?,
        };
        let rot = c.rotacionado_em;
        travar(&self.cache).insert(chave_id.to_owned(), c);
        Ok(rot)
    }

    fn decifrar(&self, chave_id: &str) -> Option<Zeroizing<String>> {
        let c = travar(&self.cache).get(chave_id).cloned()?;
        let escopo = crate::agentes_contas::escopo_cofre_chave(&c.escopo, &c.dono_ou_app_id);
        self.cofre
            .abrir_no_escopo(&escopo, &c.valor_enc)
            .map(Zeroizing::new)
    }
}

impl CofreChaves for CofreSsh {
    fn abrir(&self, chave_cofre_id: &str) -> Result<Zeroizing<Vec<u8>>, Recusa> {
        let Some(texto) = self.decifrar(chave_cofre_id) else {
            return Err(Recusa::nova(422, "servidor.chave_cofre_incompativel"));
        };
        Ok(Zeroizing::new(texto.as_bytes().to_vec()))
    }
}

// ------------------------------------------------------------------ segredos na redação

/// Teto de segredos do Cofre passados ao redator por chamada.
const MAX_SEGREDOS_REDACAO: i64 = 256;
/// Valores mais curtos que isto não entram (mascarariam texto comum).
const MIN_SEGREDO_REDACAO_BYTES: usize = 8;

/// Segredos locais do Cofre para a redação (`C13-23`, `TC13-16`, R1 `A6`), **só os do alcance
/// de quem chama** (R2 `R2-1`): `time` e `restrito` dos cofres em que a pessoa está em
/// `cofres_acessos`, mais os `pessoal` dela. Segredo de outra pessoa não entra: o marcador
/// `[SEGREDO_REDIGIDO:{nome}]` sobre um palpite gravado no servidor seria um oráculo do valor e
/// do nome. Nada fica em cache; os valores zeram ao cair.
struct SegredosRedacao(Vec<(String, Zeroizing<String>)>);

impl SegredosRedacao {
    fn pares(&self) -> Vec<(&str, &str)> {
        self.0
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect()
    }
    fn pares_donos(&self) -> Vec<(String, String)> {
        self.0
            .iter()
            .map(|(n, v)| (n.clone(), v.as_str().to_owned()))
            .collect()
    }
}

/// `?1` teto, `?2` pessoa em minúsculas. `app` nunca entra.
const SQL_SEGREDOS_REDACAO: &str = "SELECT k.nome, k.escopo, k.dono_ou_app_id, k.valor_enc \
       FROM chaves_cofre k \
      WHERE k.tipo_valor = 'secreto_local' \
        AND ((k.escopo = 'pessoal' AND lower(k.dono_ou_app_id) = ?2) \
          OR (k.escopo IN ('time', 'restrito') AND EXISTS ( \
                SELECT 1 FROM cofres_acessos a \
                 WHERE a.cofre_id = k.cofre_id AND lower(a.pessoa) = ?2))) \
      ORDER BY k.rotacionado_em DESC LIMIT ?1";

async fn segredos_redacao(est: &EstadoServidores, pessoa: &str) -> SegredosRedacao {
    let rows: Result<Vec<(String, String, String, String)>, sqlx::Error> =
        sqlx::query_as(SQL_SEGREDOS_REDACAO)
            .bind(MAX_SEGREDOS_REDACAO)
            .bind(pessoa.trim().to_ascii_lowercase())
            .fetch_all(est.repo.nucleo())
            .await;
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            util::registrar(&format!("servidores: segredos para redação: {e}"));
            Vec::new()
        }
    };
    let mut out = Vec::with_capacity(rows.len());
    for (nome, escopo, dono, enc) in rows {
        let ec = crate::agentes_contas::escopo_cofre_chave(&escopo, &dono);
        if let Some(v) = est.cofre_ssh.cofre.abrir_no_escopo(&ec, &enc)
            && v.len() >= MIN_SEGREDO_REDACAO_BYTES
        {
            if let Ok(tok) =
                nucleo_servidores::dominio::ssrf_e_transporte::parsear_cf_access_service_token(
                    v.as_bytes(),
                )
                && tok.client_secret.len() >= MIN_SEGREDO_REDACAO_BYTES
            {
                out.push((nome.clone(), tok.client_secret));
            }
            out.push((nome, Zeroizing::new(v)));
        }
    }
    SegredosRedacao(out)
}

/// Redige textos com os segredos do Cofre fora do worker do tokio (R1 `A13`).
async fn redigir_fora(
    est: &EstadoServidores,
    pessoa: &str,
    textos: Vec<String>,
) -> Vec<(String, bool)> {
    let seg = segredos_redacao(est, pessoa).await;
    let n = textos.len();
    tokio::task::spawn_blocking(move || {
        let p = seg.pares();
        textos
            .iter()
            .map(|t| nucleo_servidores::dominio::redator::redigir_segredos(t, &p))
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_else(|_| vec![("[redação indisponível]".to_owned(), true); n])
}

// ------------------------------------------------------------------ erros

fn erro_sql(e: sqlx::Error) -> ErroApi {
    ErroApi::interno(&format!("servidores sql: {e}"))
}

fn erro_codigo(status: u16, codigo: &str, mensagem: &str) -> ErroApi {
    ErroApi::novo(status, codigo, mensagem, status == 429 || status >= 502)
}

/// Mensagem pública curta de cada código do domínio (o código vai sempre no envelope `S-44`).
fn mensagem_de(codigo: &str) -> &'static str {
    match codigo {
        "servidor.nao_encontrado" => "Servidor não encontrado.",
        "servidor.sem_permissao" => "Sem permissão neste servidor.",
        "servidor.aguardando_host_key" => "Confirme a chave do servidor antes de usar.",
        "servidor.chave_alterada" => {
            "A chave do servidor mudou. Uso bloqueado até reconfirmar com Nível 3."
        }
        "servidor.chave_divergente" => "A impressão informada não confere com a do servidor.",
        "servidor.pausado" => "Servidor pausado.",
        "servidor.conflito_etag" => "O servidor mudou desde a última leitura. Recarregue.",
        "servidor.em_uso_como_salto" => "Outro servidor usa este como salto.",
        "servidor.somente_leitura" => "Comando recusado em somente leitura.",
        "servidor.destino_bloqueado_ssrf" => "Destino bloqueado pela política de rede.",
        "servidor.tunel_destino_proibido" => "Destino de túnel proibido.",
        "servidor.tunel_tcp_proibido_multiusuario" => {
            "Túnel TCP não é permitido em instalação multiusuário."
        }
        "servidor.porta_local_em_uso" => "Porta local em uso.",
        "servidor.arquivo_ja_existe" => "O arquivo já existe.",
        "servidor.sftp_caminho_proibido" => "Caminho fora das pastas permitidas.",
        "servidor.sftp_symlink_proibido" | "servidor.sftp_symlink_escape" => {
            "Link simbólico não permitido."
        }
        "servidor.sftp_binario" => "Arquivo binário: use baixar.",
        "servidor.sftp_muito_grande" => "Arquivo grande demais.",
        "servidor.limite_terminais" => "Limite de terminais atingido.",
        "servidor.limite_tarefas" => "Limite de tarefas atingido.",
        "servidor.limite_instalacao" => "Limite de servidores da instalação atingido.",
        "servidor.algoritmo_inseguro" => "Algoritmo de chave não aceito.",
        "servidor.chave_cofre_incompativel" => "Chave do Cofre incompatível.",
        "servidor.cf_access_token_invalido" => {
            "Service Token Cloudflare Access inválido no Cofre."
        }
        "servidor.cf_access_token_so_cloudflared" => {
            "Service Token Cloudflare Access só é permitido no transporte cloudflared_access."
        }
        "servidor.transporte_indisponivel_no_contrato" => {
            "Transporte pelo nó ainda não disponível nesta instalação."
        }
        "servidor.dns_falhou" => "Falha ao resolver o endereço do servidor.",
        "servidor.timeout_conexao" => {
            "Tempo esgotado ao conectar no servidor (verifique se a VM está ligada e acessível)."
        }
        "servidor.conexao_falhou" => {
            "Não foi possível conectar ao servidor SSH (VM desligada, porta fechada ou túnel indisponível)."
        }
        "servidor.handshake_falhou" => {
            "Falha no aperto de mão SSH com o servidor remoto."
        }
        "servidor.auth_rejeitada" => {
            "Autenticação SSH recusada pelo servidor (confira a chave pública em authorized_keys)."
        }
        "servidor.cloudflared_ausente" => {
            "Binário cloudflared não encontrado no servidor (/usr/local/bin/cloudflared)."
        }
        "servidor.cloudflared_caminho_invalido" => {
            "Caminho do binário cloudflared inválido."
        }
        "servidor.cloudflared_permissao_insegura" => {
            "Permissões inseguras no binário cloudflared."
        }
        "servidor.cloudflared_falhou" => {
            "Falha ao abrir túnel Cloudflare Access (verifique o túnel e o Service Token)."
        }
        "servidor.salto_invalido" => "Servidor de salto (bastion) inválido ou inoperável.",
        "servidor.salto_recusou_canal" => {
            "O servidor de salto recusou abrir o canal para o destino."
        }
        "servidor.chave_invalida" => {
            "Impressão digital inválida. Use o formato SHA256:<43 caracteres>."
        }
        "servidor.conteudo_alterado_apos_pedido" => "O conteúdo mudou depois do pedido.",
        "servidor.slug_duplicado" => "Já existe servidor com esse slug.",
        "servidor.tag_reservada" => {
            "A marca acesso-livre-agentes só pode ser alterada pela tela, com Nível 3."
        }
        _ => "Operação recusada.",
    }
}

/// Recusa do domínio → envelope `S-44`. A `mensagem` da recusa é um código quando tem forma de
/// código (`servidor.*`, `chave.*`, `cofre.*`); texto livre cai no mapeamento genérico.
pub fn erro_recusa(r: Recusa) -> ErroApi {
    let eh_codigo = !r.mensagem.contains(' ')
        && r.mensagem.contains('.')
        && r.mensagem.len() <= 96
        && r.mensagem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.');
    if !eh_codigo {
        return crate::nucleo::recusa_para_erro(r);
    }
    let status = if (400..=599).contains(&r.status) {
        r.status
    } else {
        500
    };
    if status >= 500 {
        util::registrar(&format!("servidores {status}: {}", r.mensagem));
    }
    let mut e = erro_codigo(status, &r.mensagem, mensagem_de(&r.mensagem));
    if status == 400 && r.mensagem == "servidor.campo_invalido" {
        e.pode_repetir = false;
    }
    e
}

// ------------------------------------------------------------------ chamador e autorização

/// Quem chama, já passado pelos portões comuns de `C13-04.1`.
#[derive(Debug, Clone)]
pub struct Chamador {
    pub ator: Ator,
    /// Credencial da requisição (para a prova de Nível 3 da casa, `i2_comum::exigir_nivel3`).
    pub cred: Option<Credencial>,
    /// `auth_contas.pessoa` (chave estrangeira das tabelas `servidores_ssh_*`).
    pub pessoa: String,
    pub escopo_aparelho: Option<String>,
}

impl Chamador {
    fn admin(&self) -> bool {
        self.ator.admin()
    }

    fn papel(&self) -> PapelConta {
        if self.admin() {
            PapelConta::Administrador
        } else {
            PapelConta::Usuario
        }
    }
}

/// Portões comuns: autenticação, `so_apps`, `servico` em mutação, `X-Nucleo-Acao` e escopo de
/// aparelho `leitura` (`CM-13`).
async fn chamador(
    srv: &Srv,
    ident: &Identidade,
    cred: Option<&Credencial>,
    cab: &HeaderMap,
    mutacao: bool,
) -> Result<Chamador, ErroApi> {
    let ator = ident.ator()?;
    let pessoa_norm = ator.pessoa.trim().to_ascii_lowercase();
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT pessoa, escopo_acesso FROM auth_contas \
          WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(&pessoa_norm)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(erro_sql)?;
    let pessoa = match row {
        Some((_, escopo)) if escopo == "so_apps" => {
            return Err(erro_codigo(
                403,
                "acesso.somente_apps",
                "Conta só de apps não acessa servidores.",
            ));
        }
        Some((p, escopo)) if escopo == "completo" => p,
        None if !ator.humano() || srv.cfg.token_pessoa_teste_permitido() => ator.pessoa.clone(),
        _ => {
            return Err(erro_codigo(
                403,
                "acesso.proibido",
                "Conta sem escopo para servidores.",
            ));
        }
    };
    let escopo_aparelho = cred.and_then(|c| c.escopo_aparelho.clone());
    // R1 `A11`: serviço é agente (`C13-29`/`C13-31`); pelo HTTP ele pularia a interseção com o
    // funcionário e a marca `A4`, então nem leitura: só as ferramentas.
    if !ator.humano() {
        return Err(erro_codigo(
            403,
            "acesso.proibido",
            "Credencial de serviço não usa servidores por HTTP: use as ferramentas.",
        ));
    }
    if mutacao {
        validar_cabecalho_acao(cab)?;
        if escopo_aparelho.as_deref() == Some("leitura") {
            return Err(erro_codigo(
                403,
                "acesso.escopo_aparelho",
                "Aparelho só de leitura.",
            ));
        }
    }
    Ok(Chamador {
        ator,
        cred: cred.cloned(),
        pessoa,
        escopo_aparelho,
    })
}

fn exigir_admin_pessoa(ch: &Chamador) -> Result<(), ErroApi> {
    if ch.admin() && ch.ator.humano() {
        Ok(())
    } else {
        Err(erro_codigo(
            403,
            "acesso.proibido",
            "Só administrador (pessoa) faz isto.",
        ))
    }
}

/// Id do desafio Nível 3: corpo (`desafio_nivel3_id`) ou cabeçalho; os dois divergentes → `400`.
fn id_desafio(cab: &HeaderMap, corpo: Option<&str>) -> Result<Option<String>, ErroApi> {
    let do_cab = cab
        .get(CABECALHO_DESAFIO_N3)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let do_corpo = corpo.map(str::trim).filter(|s| !s.is_empty());
    match (do_cab, do_corpo) {
        (Some(a), Some(b)) if a != b => Err(erro_codigo(
            400,
            "servidor.desafio_divergente",
            "desafio_nivel3_id e X-Nucleo-Desafio-N3 divergem.",
        )),
        (Some(a), _) => Ok(Some(a.to_owned())),
        (None, Some(b)) => Ok(Some(b.to_owned())),
        (None, None) => Ok(None),
    }
}

/// Nível 3 (`CM-27`) pelo padrão da casa (`i2_comum::exigir_nivel3`): administrador pessoa,
/// aparelho `admin` e confirmação de uso único com o `alvo` montado aqui pelo servidor (o
/// desafio é pedido em `POST /api/v1/auth/nivel3/desafios` com a mesma `acao` e o mesmo `alvo`).
/// A conferência barata (`exigir_admin_pessoa`, desafio divergente) vem antes da prova.
async fn exigir_nivel3(
    srv: &Srv,
    ch: &Chamador,
    cab: &HeaderMap,
    desafio_corpo: Option<&str>,
    acao: &str,
    alvo: &Value,
) -> Result<(), ErroApi> {
    exigir_admin_pessoa(ch)?;
    let id = id_desafio(cab, desafio_corpo)?;
    let Some(nucleo) = srv.nucleo() else {
        return Err(erro_codigo(
            503,
            "servidor.indisponivel",
            "Domínio do núcleo indisponível.",
        ));
    };
    let Some(cred) = ch.cred.as_ref() else {
        return Err(erro_codigo(
            403,
            "auth.nivel3_obrigatorio",
            "Esta ação exige confirmação Nível 3.",
        ));
    };
    crate::i2_comum::exigir_nivel3(srv, nucleo, &ch.ator, cred, acao, alvo, id.as_deref())
        .await
        .map(|_| ())
}

/// Campos aceitos no `PATCH /api/v1/servidores/{id}` (espelho de `AtualizacaoServidorInput`).
pub(crate) const TAG_ACESSO_LIVRE_AGENTES: &str = "acesso-livre-agentes";

pub(crate) fn eh_tag_acesso_livre(tag: &str) -> bool {
    tag.trim().eq_ignore_ascii_case(TAG_ACESSO_LIVRE_AGENTES)
}

fn contem_tag_acesso_livre(tags: &[String]) -> bool {
    tags.iter().any(|t| eh_tag_acesso_livre(t))
}

fn servidor_acesso_livre(s: &ServidorSsh) -> bool {
    contem_tag_acesso_livre(&s.tags)
}

fn aplicar_tag_acesso_livre(tags: &mut Vec<String>, ligar: bool) {
    tags.retain(|t| !eh_tag_acesso_livre(t));
    if ligar {
        tags.push(TAG_ACESSO_LIVRE_AGENTES.to_owned());
    }
}

fn recusar_acesso_livre_em_pedido_agente(
    obj: &serde_json::Map<String, Value>,
) -> Result<(), Recusa> {
    if obj.contains_key("acesso_livre_agentes")
        || contem_tag_acesso_livre(&srv_obj_lista(obj, "tags"))
    {
        return Err(Recusa::proibido(
            "servidor.tag_reservada: a marca \"acesso-livre-agentes\" não pode ser pedida por agente. Só a pessoa liga ou desliga \"Acesso livre para agentes\" em Conexões › Servidores (Nível 3).",
        ));
    }
    Ok(())
}

const CAMPOS_PATCH_SERVIDOR: &[&str] = &[
    "etag",
    "nome",
    "descricao",
    "ambiente",
    "transporte",
    "host",
    "porta",
    "usuario_remoto",
    "usuario_restrito_ro",
    "bastion_id",
    "no_ponte_id",
    "hostname_access",
    "cf_access_token_cofre_id",
    "permitir_destino_privado",
    "permitir_loopback",
    "acesso_livre_agentes",
    "chave_cofre_id",
    "chave_publica_openssh",
    "pasta_padrao",
    "pastas_permitidas",
    "tuneis_destinos_permitidos",
    "tags",
    "visibilidade_pessoas",
    "pausado",
    "intervalo_sonda_s",
];

/// R1 `A9`: o Nível 3 de PATCH, permissões e terminal fica preso ao corpo exato. O resumo do
/// desafio leva `corpo_sha256` = SHA-256 de `json_canonico(corpo sem desafio_nivel3_id)`; o
/// desafio emitido para um corpo não serve para outro.
fn corpo_sha256_n3(corpo: &[u8]) -> String {
    let mut v: Value = serde_json::from_slice(corpo).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("desafio_nivel3_id");
    }
    util::sha256_hex(crate::agentes_contas::json_canonico(&v).as_bytes())
}

/// Servidor visível ao chamador (`C13-04.1.9`): sem permissão → `404` sem oráculo.
async fn servidor_visivel(
    est: &EstadoServidores,
    ch: &Chamador,
    id_ou_slug: &str,
) -> Result<(ServidorSsh, PerfilAcesso), ErroApi> {
    let s = buscar_servidor(est, id_ou_slug).await?;
    let nivel = nivel_humano(est, ch, &s.id).await?;
    if nivel == PerfilAcesso::Nenhum {
        return Err(erro_codigo(
            404,
            "servidor.nao_encontrado",
            mensagem_de("servidor.nao_encontrado"),
        ));
    }
    Ok((s, nivel))
}

async fn buscar_servidor(est: &EstadoServidores, id_ou_slug: &str) -> Result<ServidorSsh, ErroApi> {
    let s = if id_ou_slug.starts_with("srv_") {
        est.repo.obter_servidor(id_ou_slug).await
    } else {
        est.repo.obter_servidor_por_slug(id_ou_slug).await
    }
    .map_err(erro_recusa)?;
    s.ok_or_else(|| {
        erro_codigo(
            404,
            "servidor.nao_encontrado",
            mensagem_de("servidor.nao_encontrado"),
        )
    })
}

async fn nivel_humano(
    est: &EstadoServidores,
    ch: &Chamador,
    servidor_id: &str,
) -> Result<PerfilAcesso, ErroApi> {
    if ch.admin() {
        return Ok(PerfilAcesso::Operar);
    }
    est.repo
        .nivel_efetivo(
            servidor_id,
            &ch.pessoa,
            ch.papel(),
            EscopoAcesso::Completo,
            None,
        )
        .await
        .map_err(erro_recusa)
}

fn exigir_operar(nivel: PerfilAcesso) -> Result<(), ErroApi> {
    if nivel >= PerfilAcesso::OperarComAprovacao {
        Ok(())
    } else {
        Err(erro_codigo(
            403,
            "servidor.sem_permissao",
            mensagem_de("servidor.sem_permissao"),
        ))
    }
}

fn eh_critico(s: &ServidorSsh) -> bool {
    s.ambiente.eh_critico()
}

// ------------------------------------------------------------------ idempotência

/// `Idempotency-Key` pelo padrão da casa (`i2_comum::com_idempotencia`, `CM-31`): mesma chave e
/// mesmo corpo devolvem a resposta guardada; mesma chave com outro corpo → `409
/// contrato.conflito_idempotencia`; dois pedidos iguais ao mesmo tempo esperam um ao outro.
struct Idem {
    rota: String,
    chave: Option<String>,
    corpo_resumo: String,
}

impl Idem {
    /// Corpo sem segredo: `sha256` do corpo. Chave opcional: só nas rotas sem prova de Nível 3
    /// e sem efeito externo que a repetição duplique (ver `obrigatoria`).
    fn de(cab: &HeaderMap, rota: String, corpo: &[u8]) -> Self {
        Self::com_resumo(cab, rota, util::sha256_hex(corpo))
    }

    /// Chave **obrigatória** (`400 contrato.campo_invalido` sem ela, como no resto da casa): rota
    /// que queima prova de Nível 3 ou tem efeito externo (SSH, túnel, executar, Cofre).
    fn obrigatoria(cab: &HeaderMap, rota: String, corpo: &[u8]) -> Result<Self, ErroApi> {
        crate::i2_comum::exigir_chave_idempotencia(cab)?;
        Ok(Self::com_resumo(cab, rota, util::sha256_hex(corpo)))
    }

    /// Corpo com segredo (chave privada, passphrase): resumo HMAC da casa, nunca `sha256` puro.
    /// Chave obrigatória.
    fn obrigatoria_secreto(
        srv: &Srv,
        cab: &HeaderMap,
        rota: String,
        corpo: &[u8],
    ) -> Result<Self, ErroApi> {
        crate::i2_comum::exigir_chave_idempotencia(cab)?;
        let r = crate::i2_comum::resumo_corpo_idempotencia(srv, corpo)?;
        Ok(Self::com_resumo(cab, rota, r))
    }

    fn com_resumo(cab: &HeaderMap, rota: String, corpo_resumo: String) -> Self {
        Self {
            rota,
            chave: cab
                .get("idempotency-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            corpo_resumo,
        }
    }

    /// Roda `f` por dentro do `com_idempotencia` quando há chave; sem chave, roda direto.
    async fn rodar<F, Fut>(self, srv: Arc<Srv>, pessoa: String, metodo: &str, f: F) -> Res
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Res>,
    {
        match self.chave {
            Some(k) => {
                crate::i2_comum::com_idempotencia(
                    &srv,
                    &pessoa,
                    metodo,
                    &self.rota,
                    &k,
                    &self.corpo_resumo,
                    f,
                )
                .await
            }
            None => f().await,
        }
    }
}

/// Resposta JSON com os cabeçalhos de `C13-04.4`.
fn resposta(status: StatusCode, v: Value) -> Response {
    let mut r = (status, axum::Json(v)).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

fn json_corpo<T: for<'de> Deserialize<'de>>(corpo: &[u8]) -> Result<T, ErroApi> {
    let bruto = if corpo.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        corpo
    };
    serde_json::from_slice(bruto).map_err(|e| {
        ErroApi::novo(
            400,
            "servidor.campo_invalido",
            &format!("Corpo inválido: {e}"),
            false,
        )
    })
}

fn novo_id(prefixo: &str) -> Result<String, ErroApi> {
    let b = util::aleatorio::<12>().map_err(|e| ErroApi::interno(&e))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{prefixo}{hex}"))
}

// ------------------------------------------------------------------ rota SSH e empréstimo

fn destino_de(s: &ServidorSsh, rotacionado_em: i64, cf_access_rotacionado_em: i64) -> DestinoSsh {
    DestinoSsh {
        servidor_id: s.id.clone(),
        slug: s.slug.clone(),
        transporte: s.transporte,
        host: s.host.clone(),
        porta: s.porta,
        hostname_access: s.hostname_access.clone(),
        cf_access_token_cofre_id: s.cf_access_token_cofre_id.clone(),
        cf_access_token_rotacionado_em: cf_access_rotacionado_em,
        usuario_remoto: s.usuario_remoto.clone(),
        chave_cofre_id: s.chave_cofre_id.clone(),
        chave_rotacionado_em: rotacionado_em,
        politica: PoliticaDestino {
            permitir_destino_privado: s.permitir_destino_privado,
            permitir_loopback: s.permitir_loopback,
        },
        estado: s.estado_conexao,
        host_key: match (&s.host_key_algoritmo, &s.host_key_sha256) {
            (Some(a), Some(h)) => Some(cripto::HostKeyPinada {
                algoritmo: a.clone(),
                sha256: h.clone(),
            }),
            _ => None,
        },
        bastion_id: s.bastion_id.clone(),
        no_ponte_id: s.no_ponte_id.clone(),
    }
}

/// Rota do servidor com os saltos (`bastion_id`, até 2), com as chaves preparadas no cofre.
async fn rota_de(srv: &Srv, est: &EstadoServidores, s: &ServidorSsh) -> Result<Rota, ErroApi> {
    let rot = est.cofre_ssh.preparar(srv, &s.chave_cofre_id).await?;
    let cf_rot = match s.cf_access_token_cofre_id.as_deref() {
        Some(cf_id) => est.cofre_ssh.preparar(srv, cf_id).await?,
        None => 0,
    };
    let mut rota = Rota::direta(destino_de(s, rot, cf_rot));
    let mut proximo = s.bastion_id.clone();
    let mut vistos = vec![s.id.clone()];
    while let Some(bid) = proximo {
        if rota.saltos.len() >= 2 || vistos.contains(&bid) {
            return Err(erro_codigo(
                409,
                "servidor.salto_invalido",
                "Cadeia de saltos inválida.",
            ));
        }
        let b = buscar_servidor(est, &bid).await?;
        let rot_b = est.cofre_ssh.preparar(srv, &b.chave_cofre_id).await?;
        let cf_rot_b = match b.cf_access_token_cofre_id.as_deref() {
            Some(cf_id) => est.cofre_ssh.preparar(srv, cf_id).await?,
            None => 0,
        };
        vistos.push(b.id.clone());
        proximo = b.bastion_id.clone();
        rota.saltos.push(destino_de(&b, rot_b, cf_rot_b));
    }
    Ok(rota)
}

/// Converte a falha SSH; divergência de host key aciona `C13-13` antes de responder.
async fn erro_ssh(srv: &Srv, est: &EstadoServidores, e: ErroSsh) -> ErroApi {
    if let Some(d) = e.divergencia.as_deref() {
        let agora = util::agora_unix();
        match est
            .repo
            .registrar_chave_divergente(
                &d.servidor_id,
                &d.observada.algoritmo,
                &d.observada.impressao_sha256,
                agora,
            )
            .await
        {
            Ok((s, resumo)) => {
                aplicar_teardown(srv, est, &resumo, "chave_alterada").await;
                emitir_servidor(
                    srv,
                    est,
                    &s,
                    "servidor.chave_alterada",
                    json!({
                        "servidor_id": s.id, "slug": s.slug,
                        "algoritmo_anterior": d.anterior.algoritmo,
                        "impressao_digital_anterior_sha256": d.anterior.sha256,
                        "algoritmo_novo": d.observada.algoritmo,
                        "impressao_digital_nova_sha256": d.observada.impressao_sha256,
                        "detectado_em": agora,
                    }),
                    None,
                )
                .await;
                auditar(
                    est,
                    Auditoria::nova(&s.id, "", "chave_alterada")
                        .resultado(ResultadoAuditoria::BloqueadoSeguranca)
                        .detalhe(&format!(
                            "anterior={} nova={}",
                            d.anterior.sha256, d.observada.impressao_sha256
                        )),
                )
                .await;
            }
            Err(r) => util::registrar(&format!("servidores: gravar divergência: {}", r.mensagem)),
        }
    }
    erro_recusa(e.recusa)
}

async fn emprestar(
    srv: &Srv,
    est: &EstadoServidores,
    s: &ServidorSsh,
) -> Result<nucleo_servidores::pool::Emprestimo, ErroApi> {
    let rota = rota_de(srv, est, s).await?;
    match est.pool.emprestar(&rota).await {
        Ok(e) => Ok(e),
        Err(e) => Err(erro_ssh(srv, est, e).await),
    }
}

/// Teardown transitivo local (`C13-10.1`): derruba o pool e fecha terminais e túneis vivos dos
/// servidores afetados.
async fn aplicar_teardown(srv: &Srv, est: &EstadoServidores, r: &ResumoTeardown, motivo: &str) {
    if r.servidores_afetados.is_empty() {
        return;
    }
    est.pool.derrubar_varios(&r.servidores_afetados).await;
    let terms: Vec<(String, Arc<TerminalVivo>)> = travar(&est.terminais)
        .iter()
        .filter(|(_, t)| r.servidores_afetados.contains(&t.servidor_id))
        .map(|(k, t)| (k.clone(), t.clone()))
        .collect();
    for (id, t) in terms {
        encerrar_terminal_vivo(srv, est, &id, &t, motivo).await;
    }
    let tuneis: Vec<watch::Sender<bool>> = travar(&est.tuneis)
        .values()
        .filter(|t| r.servidores_afetados.contains(&t.servidor_id))
        .map(|t| t.fechar.clone())
        .collect();
    for f in tuneis {
        let _ = f.send(true);
    }
}

// ------------------------------------------------------------------ eventos (`C13-18`)

/// Destinatários de `servidor.*`: administradores ativos de escopo completo e pessoas com nível
/// `!= nenhum` no servidor (contas `so_apps` nunca recebem, `C13-04.1.7`).
async fn destinatarios(srv: &Srv, servidor_id: &str) -> Vec<(String, bool)> {
    let rows = sqlx::query(
        "SELECT a.pessoa AS pessoa, a.papel AS papel FROM auth_contas a \
          WHERE a.estado = 'ativa' AND a.escopo_acesso = 'completo' \
            AND (a.papel = 'administrador' OR a.pessoa IN ( \
                 SELECT p.pessoa FROM servidores_ssh_pessoas p \
                  WHERE p.servidor_id = ?1 AND p.nivel_permissao != 'nenhum'))",
    )
    .bind(servidor_id)
    .fetch_all(srv.banco.pool_nucleo())
    .await;
    match rows {
        Ok(rs) => rs
            .iter()
            .filter_map(|r| {
                let p: String = r.try_get("pessoa").ok()?;
                let papel: String = r.try_get("papel").ok()?;
                Some((p, papel == "administrador"))
            })
            .collect(),
        Err(e) => {
            util::registrar(&format!("servidores: destinatários: {e}"));
            Vec::new()
        }
    }
}

/// Emite um evento por destinatário. Com `dono`, quem não é dono nem administrador recebe só
/// `agregado` (contadores, sem `terminal_id`, `comando`, `porta_local`, soquete ou destino).
async fn emitir(
    srv: &Srv,
    servidor_id: &str,
    nome: &str,
    dados: Value,
    dono: Option<(&str, Value)>,
) {
    for (pessoa, admin) in destinatarios(srv, servidor_id).await {
        let carga = match &dono {
            Some((d, agregado)) if !admin && !pessoa.eq_ignore_ascii_case(d) => agregado.clone(),
            _ => dados.clone(),
        };
        srv.avisar_persistido(nome, carga, &pessoa, "");
    }
    // Padrão da casa: depois de gravar no outbox, acorda o dreno.
    crate::i2_manutencao::cutucar_dreno(srv);
}

async fn emitir_servidor(
    srv: &Srv,
    _est: &EstadoServidores,
    s: &ServidorSsh,
    nome: &str,
    dados: Value,
    dono: Option<(&str, Value)>,
) {
    emitir(srv, &s.id, nome, dados, dono).await;
}

async fn emitir_estado(srv: &Srv, s: &ServidorSsh, anterior: Option<EstadoServidor>) {
    emitir(
        srv,
        &s.id,
        "servidor.estado",
        json!({
            "servidor_id": s.id, "slug": s.slug, "tipo_item": "servidor_ssh",
            "estado_anterior": anterior.map(EstadoServidor::as_str),
            "estado_conexao": s.estado_conexao.as_str(),
            "rtt_ms": s.ultimo_rtt_ms,
            "telemetria": s.ultima_telemetria_json.as_deref()
                .and_then(|t| serde_json::from_str::<Value>(t).ok()),
            "ultimo_erro_sanitizado": s.ultimo_erro_sanitizado,
            "verificado_em": s.ultima_sonda_em,
        }),
        None,
    )
    .await;
}

/// Tradução dos eventos do pool (estado do disjuntor, chave alterada, derrubada).
async fn traduzir_evento_pool(srv: &Srv, est: &EstadoServidores, ev: EventoPool) {
    match ev {
        EventoPool::Estado { servidor_id, .. } | EventoPool::Derrubado { servidor_id, .. } => {
            if let Ok(Some(s)) = est.repo.obter_servidor(&servidor_id).await {
                emitir_estado(srv, &s, None).await;
            }
        }
        EventoPool::ChaveAlterada {
            servidor_id,
            anterior_algoritmo,
            anterior_sha256,
            nova,
        } => {
            let e = ErroSsh {
                recusa: Recusa::conflito("servidor.chave_alterada"),
                servidor_id: Some(servidor_id.clone()),
                detalhe: None,
                divergencia: Some(Box::new(
                    nucleo_servidores::transporte::DivergenciaHostKey {
                        servidor_id,
                        anterior: cripto::HostKeyPinada {
                            algoritmo: anterior_algoritmo,
                            sha256: anterior_sha256,
                        },
                        observada: nova,
                    },
                )),
            };
            let _ = erro_ssh(srv, est, e).await;
        }
    }
}

// ------------------------------------------------------------------ auditoria (`C13-28`)

struct Auditoria {
    r: RegistroAuditoriaSsh,
    /// Texto cru de `alvo`/`detalhe`: só o `auditar` redige (com os segredos do Cofre, fora
    /// do worker); o hash do alvo é do texto cru.
    alvo_cru: Option<String>,
    detalhe_cru: Option<String>,
}

impl Auditoria {
    fn nova(servidor_id: &str, pessoa: &str, operacao: &str) -> Self {
        Self {
            alvo_cru: None,
            detalhe_cru: None,
            r: RegistroAuditoriaSsh {
                servidor_id: servidor_id.to_owned(),
                pessoa: pessoa.to_owned(),
                funcionario_id: None,
                sessao_id: String::new(),
                tipo_ator: TipoAtorSsh::Pessoa,
                operacao: operacao.to_owned(),
                alvo_resumo: String::new(),
                comando_ou_caminho_sha256: String::new(),
                exigiu_s24: false,
                exigiu_nivel3: false,
                contaminado_a4: false,
                resultado: ResultadoAuditoria::Ok,
                duracao_ms: 0,
                bytes_transferidos: 0,
                detalhe_sanitizado: String::new(),
                em: util::agora_unix(),
            },
        }
    }
    fn resultado(mut self, r: ResultadoAuditoria) -> Self {
        self.r.resultado = r;
        self
    }
    fn alvo(mut self, alvo: &str) -> Self {
        self.r.comando_ou_caminho_sha256 = util::sha256_hex(alvo.as_bytes());
        self.alvo_cru = Some(alvo.to_owned());
        self
    }
    fn detalhe(mut self, d: &str) -> Self {
        self.detalhe_cru = Some(d.to_owned());
        self
    }
    fn nivel3(mut self, n3: bool) -> Self {
        self.r.exigiu_nivel3 = n3;
        self
    }
    fn agente(mut self, ctx: &ContextoAgente) -> Self {
        self.r.funcionario_id = ctx.funcionario_id;
        self.r.sessao_id = ctx.sessao_id.clone();
        self.r.tipo_ator = if ctx.servico {
            TipoAtorSsh::Servico
        } else {
            TipoAtorSsh::Pessoa
        };
        self.r.contaminado_a4 = ctx.contaminado;
        self
    }
    fn s24(mut self, s24: bool) -> Self {
        self.r.exigiu_s24 = s24;
        self
    }
    fn bytes(mut self, n: u64) -> Self {
        self.r.bytes_transferidos = i64::try_from(n).unwrap_or(i64::MAX);
        self
    }
    fn duracao(mut self, ms: u64) -> Self {
        self.r.duracao_ms = i64::try_from(ms).unwrap_or(i64::MAX);
        self
    }
}

async fn auditar(est: &EstadoServidores, mut a: Auditoria) {
    let (alvo, det) = (a.alvo_cru.take(), a.detalhe_cru.take());
    if alvo.is_some() || det.is_some() {
        let textos: Vec<String> = [alvo.clone(), det.clone()].into_iter().flatten().collect();
        let mut red = redigir_fora(est, &a.r.pessoa, textos)
            .await
            .into_iter()
            .map(|(t, _)| t);
        if alvo.is_some() {
            a.r.alvo_resumo = red.next().unwrap_or_default().chars().take(512).collect();
        }
        if det.is_some() {
            a.r.detalhe_sanitizado = red.next().unwrap_or_default().chars().take(1024).collect();
        }
    }
    if let Err(r) = est.repo.registrar_auditoria(&a.r).await {
        util::registrar(&format!("servidores: auditoria: {}", r.mensagem));
    }
}

fn resultado_de(e: &ErroApi) -> ResultadoAuditoria {
    match e.status {
        403 => ResultadoAuditoria::Negado,
        409 if e.codigo == "servidor.chave_alterada" => ResultadoAuditoria::BloqueadoSeguranca,
        _ => ResultadoAuditoria::Erro,
    }
}

// ------------------------------------------------------------------ rotas

/// Rotas `C13-32` (um bloco só, mesclado em `api_v1::rotas`).
pub(crate) fn rotas() -> Router<Arc<Srv>> {
    Router::new()
        .route("/api/v1/servidores/painel", get(painel))
        .route("/api/v1/servidores", get(listar).post(criar))
        .route("/api/v1/servidores/testar-chave", post(testar_chave))
        .route(
            "/api/v1/servidores/importar-config-local",
            post(importar_config_local),
        )
        .route(
            "/api/v1/servidores/pedidos/limpar-antigos",
            post(limpar_pedidos_s24_antigos),
        )
        .route(
            "/api/v1/servidores/{id}",
            get(detalhe).patch(editar).delete(remover),
        )
        .route(
            "/api/v1/servidores/{id}/confirmar-chave",
            post(confirmar_chave),
        )
        .route("/api/v1/servidores/{id}/sondar", post(sondar))
        .route(
            "/api/v1/servidores/{id}/permissoes",
            get(permissoes_ler).put(permissoes_gravar),
        )
        .route(
            "/api/v1/servidores/{id}/terminais",
            get(terminais_listar).post(terminal_abrir),
        )
        .route(
            "/api/v1/servidores/{id}/terminais/{tid}/fluxo",
            get(terminal_fluxo),
        )
        .route(
            "/api/v1/servidores/{id}/terminais/{tid}/entrada",
            post(terminal_entrada),
        )
        .route(
            "/api/v1/servidores/{id}/terminais/{tid}/redimensionar",
            post(terminal_redimensionar),
        )
        .route(
            "/api/v1/servidores/{id}/terminais/{tid}/fechar",
            post(terminal_fechar),
        )
        .route(
            "/api/v1/servidores/{id}/arquivos/listar",
            get(arquivos_listar),
        )
        .route("/api/v1/servidores/{id}/arquivos/ler", get(arquivos_ler))
        .route(
            "/api/v1/servidores/{id}/arquivos/baixar",
            get(arquivos_baixar),
        )
        .route(
            "/api/v1/servidores/{id}/arquivos/enviar",
            post(arquivos_enviar),
        )
        .route("/api/v1/servidores/{id}/tarefas", get(tarefas_listar))
        .route(
            "/api/v1/servidores/{id}/tarefas/{tarefa_id}/parar",
            post(tarefa_parar),
        )
        .route(
            "/api/v1/servidores/{id}/tuneis",
            get(tuneis_listar).post(tunel_abrir),
        )
        .route(
            "/api/v1/servidores/{id}/tuneis/{tunel_id}",
            axum::routing::delete(tunel_fechar),
        )
}

/// Pares método/rota para `api_v1::ROTAS` (a tabela pública da API).
pub const ROTAS_SERVIDORES: &[(&str, &str)] = &[
    ("GET", "/api/v1/servidores/painel"),
    ("GET", "/api/v1/servidores"),
    ("POST", "/api/v1/servidores"),
    ("POST", "/api/v1/servidores/testar-chave"),
    ("POST", "/api/v1/servidores/importar-config-local"),
    ("POST", "/api/v1/servidores/pedidos/limpar-antigos"),
    ("GET", "/api/v1/servidores/{id}"),
    ("PATCH", "/api/v1/servidores/{id}"),
    ("DELETE", "/api/v1/servidores/{id}"),
    ("POST", "/api/v1/servidores/{id}/confirmar-chave"),
    ("POST", "/api/v1/servidores/{id}/sondar"),
    ("GET", "/api/v1/servidores/{id}/permissoes"),
    ("PUT", "/api/v1/servidores/{id}/permissoes"),
    ("GET", "/api/v1/servidores/{id}/terminais"),
    ("POST", "/api/v1/servidores/{id}/terminais"),
    ("GET", "/api/v1/servidores/{id}/terminais/{tid}/fluxo"),
    ("POST", "/api/v1/servidores/{id}/terminais/{tid}/entrada"),
    (
        "POST",
        "/api/v1/servidores/{id}/terminais/{tid}/redimensionar",
    ),
    ("POST", "/api/v1/servidores/{id}/terminais/{tid}/fechar"),
    ("GET", "/api/v1/servidores/{id}/arquivos/listar"),
    ("GET", "/api/v1/servidores/{id}/arquivos/ler"),
    ("GET", "/api/v1/servidores/{id}/arquivos/baixar"),
    ("POST", "/api/v1/servidores/{id}/arquivos/enviar"),
    ("GET", "/api/v1/servidores/{id}/tarefas"),
    ("POST", "/api/v1/servidores/{id}/tarefas/{tarefa_id}/parar"),
    ("GET", "/api/v1/servidores/{id}/tuneis"),
    ("POST", "/api/v1/servidores/{id}/tuneis"),
    ("DELETE", "/api/v1/servidores/{id}/tuneis/{tunel_id}"),
];

/// Rota de upload que pula o `collect` do corpo em `seguranca.rs` (`C13-20.3`).
pub(crate) fn eh_rota_upload(metodo: &axum::http::Method, caminho: &str) -> bool {
    if metodo != axum::http::Method::POST {
        return false;
    }
    let Some(resto) = caminho.strip_prefix("/api/v1/servidores/") else {
        return false;
    };
    let mut partes = resto.split('/');
    matches!(
        (partes.next(), partes.next(), partes.next(), partes.next()),
        (Some(id), Some("arquivos"), Some("enviar"), None) if !id.is_empty()
    )
}

type Res = Result<Response, ErroApi>;

// ------------------------------------------------------------------ visão de servidor

fn telemetria_de(s: &ServidorSsh) -> Value {
    s.ultima_telemetria_json
        .as_deref()
        .and_then(|t| serde_json::from_str::<Value>(t).ok())
        .unwrap_or(Value::Null)
}

/// Campos de `C13-16.1` (zero chave privada).
fn visao_servidor(s: &ServidorSsh, nivel: PerfilAcesso, terminais_meus: Vec<Value>) -> Value {
    let sinais: Vec<Value> = detectar_sinais_m73(&format!("{} {}", s.nome, s.descricao))
        .into_iter()
        .map(|x| json!({"codigo_hex": x.codigo_hex, "categoria": x.categoria, "offset_char": x.offset_char}))
        .collect();
    json!({
        "id": s.id, "slug": s.slug, "nome": s.nome, "descricao": s.descricao,
        "ambiente": s.ambiente.as_str(), "estado_conexao": s.estado_conexao.as_str(),
        "transporte": s.transporte.as_str(), "host": s.host, "porta": s.porta,
        "usuario_remoto": s.usuario_remoto, "usuario_restrito_ro": s.usuario_restrito_ro,
        "pasta_padrao": s.pasta_padrao, "pastas_permitidas": s.pastas_permitidas,
        "tuneis_destinos_permitidos": s.tuneis_destinos_permitidos,
        "bastion_id": s.bastion_id, "no_ponte_id": s.no_ponte_id,
        "hostname_access": s.hostname_access,
        "cf_access_token_cofre_id": s.cf_access_token_cofre_id,
        "permitir_destino_privado": s.permitir_destino_privado,
        "permitir_loopback": s.permitir_loopback,
        "acesso_livre_agentes": servidor_acesso_livre(s),
        "origem_chave": s.origem_chave.as_str(), "chave_cofre_id": s.chave_cofre_id,
        "chave_publica_openssh": s.chave_publica_openssh,
        "impressao_digital_sha256": s.host_key_sha256,
        "host_key_algoritmo": s.host_key_algoritmo,
        "impressao_digital_divergente_sha256": s.host_key_divergente_sha256,
        "tags": s.tags, "pausado": s.pausado, "intervalo_sonda_s": s.intervalo_sonda_s,
        "visibilidade_pessoas": s.visibilidade_pessoas.as_str(),
        "permissao_efetiva": nivel.as_str(),
        "rtt_ms": s.ultimo_rtt_ms, "verificado_em": s.ultima_sonda_em,
        "telemetria": telemetria_de(s),
        "terminais_ativos": s.terminais_ativos_qtd,
        "terminais_lista": terminais_meus,
        "sessoes_ativas": 0, "sessoes_lista": [],
        "tarefas_ativas": s.tarefas_ativas_qtd, "tuneis_ativos": s.tuneis_ativos_qtd,
        "ultimo_erro_sanitizado": s.ultimo_erro_sanitizado,
        "etag": s.etag, "sinais_texto": sinais,
    })
}

fn terminais_de(est: &EstadoServidores, servidor_id: &str, pessoa: &str) -> Vec<Value> {
    travar(&est.terminais)
        .iter()
        .filter(|(_, t)| t.servidor_id == servidor_id && t.dono.eq_ignore_ascii_case(pessoa))
        .map(|(id, t)| {
            json!({"terminal_id": id, "servidor_id": t.servidor_id, "cols": t.cols,
                   "rows": t.rows, "criado_em": t.criado_em,
                   "encerrado": t.ssh.encerramento().is_some()})
        })
        .collect()
}

/// Servidores visíveis com o nível efetivo (admin vê todos como `operar`).
async fn visiveis(
    est: &EstadoServidores,
    ch: &Chamador,
) -> Result<Vec<(ServidorSsh, PerfilAcesso)>, ErroApi> {
    let todos = est.repo.listar_servidores().await.map_err(erro_recusa)?;
    let mut out = Vec::with_capacity(todos.len());
    for s in todos {
        let n = nivel_humano(est, ch, &s.id).await?;
        if n != PerfilAcesso::Nenhum {
            out.push((s, n));
        }
    }
    Ok(out)
}

#[derive(Debug, Default, Deserialize)]
struct FiltroPainel {
    ambiente: Option<String>,
    estado: Option<String>,
    categoria: Option<String>,
    busca: Option<String>,
}

impl FiltroPainel {
    fn aceita(&self, s: &ServidorSsh) -> bool {
        if let Some(a) = self.ambiente.as_deref().filter(|a| !a.is_empty())
            && s.ambiente.as_str() != a
        {
            return false;
        }
        if let Some(e) = self.estado.as_deref().filter(|e| !e.is_empty())
            && s.estado_conexao.as_str() != e
        {
            return false;
        }
        if let Some(b) = self
            .busca
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty())
        {
            let b = b.to_lowercase();
            let alvo =
                format!("{} {} {} {}", s.nome, s.slug, s.host, s.tags.join(" ")).to_lowercase();
            if !alvo.contains(&b) {
                return false;
            }
        }
        true
    }
}

async fn painel(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    uri: Uri,
    Query(f): Query<FiltroPainel>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let categoria = f.categoria.as_deref().unwrap_or("todos");
    if !matches!(categoria, "todos" | "ssh" | "nos") {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "categoria inválida.",
        ));
    }
    let mut servidores = Vec::new();
    if categoria != "nos" {
        for (s, n) in visiveis(&est, &ch).await? {
            if f.aceita(&s) {
                let t = terminais_de(&est, &s.id, &ch.pessoa);
                servidores.push(visao_servidor(&s, n, t));
            }
        }
    }
    let mut nos: Vec<Value> = Vec::new();
    if categoria != "ssh" {
        let r = crate::api::listar_nos(
            State(srv.clone()),
            cab.clone(),
            uri,
            Extension(ident.clone()),
        )
        .await?;
        let corpo = axum::body::to_bytes(r.into_body(), 4 * 1024 * 1024)
            .await
            .map_err(|e| ErroApi::interno(&format!("ler nós: {e}")))?;
        let v: Value = serde_json::from_slice(&corpo).unwrap_or(Value::Null);
        for n in v["nos"].as_array().cloned().unwrap_or_default() {
            // S-22: só quem usa o nó vê estado e opera (`listar_nos` só preenche `ultimo_seq`
            // para dono e autorizados).
            let pode = n.get("ultimo_seq").is_some();
            nos.push(json!({
                "no": n["no"], "maquina": n["maquina"], "nome": n["nome"], "usuario": n["usuario"], "dono": n["dono"],
                "estado": n["estado"], "estado_conexao": n["estado_conexao"],
                "ultimo_sinal_em": n["sinal_de_vida"],
                "ultimo_estado": if pode { n.get("ultimo_no_estado").cloned().unwrap_or(Value::Null) } else { Value::Null },
                "telemetria": Value::Null, "pode_operar": pode,
                "tem_ajudante_rede": false, "sessoes_ativas": 0, "sessoes_lista": [], "rtt_ms": Value::Null,
            }));
        }
    }
    let totais = if ch.admin()
        && categoria == "todos"
        && f.ambiente.is_none()
        && f.estado.is_none()
        && f.busca.is_none()
    {
        let c = est.repo.obter_contadores().await.map_err(erro_recusa)?;
        let nos_on = nos
            .iter()
            .filter(|n| n["estado_conexao"] == "conectado")
            .count() as i64;
        json!({"total": c.total + nos.len() as i64, "online": c.online + nos_on,
               "degradados": c.degradados, "offline": c.offline + (nos.len() as i64 - nos_on),
               "chave_alterada": c.chave_alterada, "terminais_ativos": c.terminais_ativos,
               "sessoes_ativas": 0})
    } else {
        let conta = |e: &str| {
            servidores
                .iter()
                .filter(|s| s["estado_conexao"] == e)
                .count() as i64
        };
        let nos_on = nos
            .iter()
            .filter(|n| n["estado_conexao"] == "conectado")
            .count() as i64;
        let terms: i64 = servidores
            .iter()
            .map(|s| s["terminais_lista"].as_array().map_or(0, Vec::len) as i64)
            .sum();
        json!({"total": (servidores.len() + nos.len()) as i64, "online": conta("online") + nos_on,
               "degradados": conta("degradado"), "offline": conta("offline") + (nos.len() as i64 - nos_on),
               "chave_alterada": conta("chave_alterada"), "terminais_ativos": terms, "sessoes_ativas": 0})
    };
    let cap =
        CapacidadesServidores::para_instalacao(est.cfg.modo_instalacao, est.cfg.ep13_02_habilitada);
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true,
               "capacidades": {"servidor_no_ponte": cap.servidor_no_ponte, "tunel_tcp_loopback": cap.tunel_tcp_loopback},
               "nos": nos, "servidores_ssh": servidores, "totais": totais}),
    ))
}

async fn listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let lista: Vec<Value> = visiveis(&est, &ch)
        .await?
        .into_iter()
        .map(|(s, n)| {
            let t = terminais_de(&est, &s.id, &ch.pessoa);
            visao_servidor(&s, n, t)
        })
        .collect();
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true, "servidores": lista}),
    ))
}

async fn detalhe(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    let t = terminais_de(&est, &s.id, &ch.pessoa);
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true, "servidor": visao_servidor(&s, n, t)}),
    ))
}

// ------------------------------------------------------------------ cadastro

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoCriar {
    slug: Option<String>,
    nome: String,
    #[serde(default)]
    descricao: String,
    ambiente: Ambiente,
    transporte: ModoTransporte,
    host: String,
    porta: Option<u16>,
    usuario_remoto: String,
    #[serde(default)]
    usuario_restrito_ro: bool,
    bastion_id: Option<String>,
    no_ponte_id: Option<String>,
    hostname_access: Option<String>,
    cf_access_token_cofre_id: Option<String>,
    #[serde(default)]
    permitir_destino_privado: bool,
    #[serde(default)]
    permitir_loopback: bool,
    #[serde(default)]
    acesso_livre_agentes: bool,
    origem_chave: OrigemChave,
    chave_id: Option<String>,
    cofre_destino_id: Option<String>,
    chave_privada: Option<String>,
    passphrase: Option<String>,
    pasta_padrao: Option<String>,
    #[serde(default)]
    pastas_permitidas: Vec<String>,
    #[serde(default)]
    tuneis_destinos_permitidos: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    visibilidade_pessoas: Option<VisibilidadePessoas>,
    #[serde(default)]
    intervalo_sonda_s: i64,
    impressao_digital_sha256: Option<String>,
    host_key_algoritmo: Option<String>,
    desafio_nivel3_id: Option<String>,
}

fn slug_de(nome: &str) -> String {
    let mut s = String::new();
    for c in nome.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            s.push(c);
        } else if !s.ends_with('-') && !s.is_empty() {
            s.push('-');
        }
        if s.len() >= 48 {
            break;
        }
    }
    let s = s.trim_end_matches('-').to_owned();
    if s.is_empty() {
        "servidor".to_owned()
    } else {
        s
    }
}

/// Cofre de destino de chave nova: local (`local_hkdf`), escopo `time` ou `restrito`.
async fn cofre_destino(srv: &Srv, cofre_id: &str) -> Result<(String, String), ErroApi> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT escopo, provedor FROM cofres_externos WHERE id = ?1")
            .bind(cofre_id)
            .fetch_optional(srv.banco.pool_nucleo())
            .await
            .map_err(erro_sql)?;
    match row {
        Some((esc, prov)) if prov == "local_hkdf" && esc == "time" => {
            Ok(("time".to_owned(), "_".to_owned()))
        }
        Some((esc, prov)) if prov == "local_hkdf" && esc == "restrito" => {
            Ok(("restrito".to_owned(), cofre_id.to_owned()))
        }
        _ => Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            "O cofre de destino precisa ser local, de escopo time ou restrito.",
        )),
    }
}

/// Grava a chave privada (já em OpenSSH PEM) cifrada em `chaves_cofre` e devolve o id.
async fn gravar_chave_cofre(
    srv: &Srv,
    pessoa: &str,
    slug: &str,
    cofre_id: &str,
    privada: &str,
) -> Result<String, ErroApi> {
    let (escopo, dono) = cofre_destino(srv, cofre_id).await?;
    let id = novo_id("chv_")?;
    let ec = crate::agentes_contas::escopo_cofre_chave(&escopo, &dono);
    let valor_enc = srv
        .agentes
        .cofre
        .cifrar_no_escopo(&ec, privada)
        .map_err(erro_recusa)?;
    let agora = util::agora_unix();
    let nome = format!(
        "SSH_{}_{}",
        slug.to_ascii_uppercase().replace('-', "_"),
        &id[4..12]
    );
    sqlx::query(
        "INSERT INTO chaves_cofre \
         (id, nome, escopo, dono_ou_app_id, cofre_id, tipo_valor, valor_enc, sufixo_mascarado, \
          servico, finalidade, criado_por, criado_em, rotacionado_em, etag) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'secreto_local', ?6, '…ssh', 'ssh', 'servidor_ssh', ?7, ?8, ?8, ?9)",
    )
    .bind(&id)
    .bind(&nome)
    .bind(&escopo)
    .bind(&dono)
    .bind(cofre_id)
    .bind(&valor_enc)
    .bind(pessoa)
    .bind(agora)
    .bind(novo_id("")?)
    .execute(srv.banco.pool_nucleo())
    .await
    .map_err(|e| {
        if e.to_string().contains("chave.cofre_incompativel") {
            erro_codigo(422, "servidor.chave_cofre_incompativel", mensagem_de("servidor.chave_cofre_incompativel"))
        } else {
            erro_sql(e)
        }
    })?;
    Ok(id)
}

/// `cofre_existente`: segredo local, escopo `time`/`restrito`, material é chave SSH aceita.
async fn chave_existente(srv: &Srv, chave_id: &str) -> Result<String, ErroApi> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT escopo, dono_ou_app_id, tipo_valor, valor_enc FROM chaves_cofre WHERE id = ?1",
    )
    .bind(chave_id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(erro_sql)?;
    let Some((escopo, dono, tipo, enc)) = row else {
        return Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            "Chave não existe no Cofre.",
        ));
    };
    if tipo != "secreto_local" || !matches!(escopo.as_str(), "time" | "restrito") {
        return Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            mensagem_de("servidor.chave_cofre_incompativel"),
        ));
    }
    let ec = crate::agentes_contas::escopo_cofre_chave(&escopo, &dono);
    let Some(claro) = srv
        .agentes
        .cofre
        .abrir_no_escopo(&ec, &enc)
        .map(Zeroizing::new)
    else {
        return Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            "Chave ilegível no Cofre.",
        ));
    };
    let k = cripto::ler_chave_privada(claro.as_bytes(), None).map_err(erro_recusa)?;
    cripto::publica_de(&k).map_err(erro_recusa)
}

/// Valida um Service Token Cloudflare Access no Cofre (`secreto_local`, escopo `time`/`restrito`,
/// formato JSON `{"client_id","client_secret"}` ou duas linhas `CF-Access-Client-Id/Secret`).
/// Nunca devolve nem registra o segredo.
async fn cf_access_token_existente(srv: &Srv, chave_id: &str) -> Result<(), ErroApi> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT escopo, dono_ou_app_id, tipo_valor, valor_enc FROM chaves_cofre WHERE id = ?1",
    )
    .bind(chave_id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(erro_sql)?;
    let Some((escopo, dono, tipo, enc)) = row else {
        return Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            "Service Token não existe no Cofre.",
        ));
    };
    if tipo != "secreto_local" || !matches!(escopo.as_str(), "time" | "restrito") {
        return Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            mensagem_de("servidor.chave_cofre_incompativel"),
        ));
    }
    let ec = crate::agentes_contas::escopo_cofre_chave(&escopo, &dono);
    let Some(claro) = srv
        .agentes
        .cofre
        .abrir_no_escopo(&ec, &enc)
        .map(Zeroizing::new)
    else {
        return Err(erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            "Service Token ilegível no Cofre.",
        ));
    };
    let _token = nucleo_servidores::dominio::ssrf_e_transporte::parsear_cf_access_service_token(
        claro.as_bytes(),
    )
    .map_err(erro_recusa)?;
    Ok(())
}

/// Mesma chave pública OpenSSH: compara tipo e dados, ignora o comentário.
fn mesma_publica_openssh(a: &str, b: &str) -> bool {
    let partes = |x: &str| {
        let mut it = x.split_whitespace();
        (it.next().map(str::to_owned), it.next().map(str::to_owned))
    };
    let (pa, pb) = (partes(a), partes(b));
    pa.0.is_some() && pa.1.is_some() && pa == pb
}

async fn criar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    // O corpo pode levar chave privada e passphrase: resumo HMAC da casa.
    let idem = Idem::obrigatoria_secreto(&srv, &cab, "/api/v1/servidores".to_owned(), &corpo)?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        let mut c: CorpoCriar = json_corpo(&corpo)?;
        let n3 = c.origem_chave == OrigemChave::ImportadaCofre
            || c.permitir_destino_privado
            || c.permitir_loopback
            || c.acesso_livre_agentes
            || c.ambiente.eh_critico()
            || c.cf_access_token_cofre_id.is_some();
        if n3 {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.cadastrar",
                &json!({"alvo": c.host, "operacao": "servidor.cadastrar"}),
            )
            .await?;
        }
        let slug = c.slug.clone().unwrap_or_else(|| slug_de(&c.nome));
        let chave_privada = c.chave_privada.take().map(Zeroizing::new);
        let passphrase = c.passphrase.take().map(Zeroizing::new);
        let (chave_id, publica, criada) = match c.origem_chave {
            OrigemChave::GeradaCofre => {
                let Some(cofre) = c.cofre_destino_id.as_deref() else {
                    return Err(erro_codigo(
                        400,
                        "servidor.campo_invalido",
                        "cofre_destino_id é obrigatório.",
                    ));
                };
                let par = cripto::gerar_par_ed25519(&slug).map_err(erro_recusa)?;
                let id = gravar_chave_cofre(&srv, &ch.pessoa, &slug, cofre, &par.privada_openssh)
                    .await?;
                (id, par.publica_openssh.clone(), true)
            }
            OrigemChave::CofreExistente => {
                let Some(id) = c.chave_id.clone() else {
                    return Err(erro_codigo(
                        400,
                        "servidor.campo_invalido",
                        "chave_id é obrigatório.",
                    ));
                };
                let p = chave_existente(&srv, &id).await?;
                (id, p, false)
            }
            OrigemChave::ImportadaCofre => {
                let (Some(material), Some(cofre)) =
                    (chave_privada.as_ref(), c.cofre_destino_id.as_deref())
                else {
                    return Err(erro_codigo(
                        400,
                        "servidor.campo_invalido",
                        "chave_privada e cofre_destino_id são obrigatórios.",
                    ));
                };
                let k = cripto::ler_chave_privada(
                    material.as_bytes(),
                    passphrase.as_ref().map(|p| p.as_bytes()),
                )
                .map_err(erro_recusa)?;
                let pem = cripto::privada_openssh(&k).map_err(erro_recusa)?;
                let p = cripto::publica_de(&k).map_err(erro_recusa)?;
                let id = gravar_chave_cofre(&srv, &ch.pessoa, &slug, cofre, &pem).await?;
                (id, p, true)
            }
        };
        drop(chave_privada);
        drop(passphrase);
        if let Some(ref cf_id) = c.cf_access_token_cofre_id {
            if c.transporte != ModoTransporte::CloudflaredAccess {
                if criada {
                    let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                        .bind(&chave_id)
                        .execute(srv.banco.pool_nucleo())
                        .await;
                }
                return Err(erro_codigo(
                    400,
                    "servidor.cf_access_token_so_cloudflared",
                    mensagem_de("servidor.cf_access_token_so_cloudflared"),
                ));
            }
            if cf_id == &chave_id {
                if criada {
                    let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                        .bind(&chave_id)
                        .execute(srv.banco.pool_nucleo())
                        .await;
                }
                return Err(erro_codigo(
                    422,
                    "servidor.cf_access_token_invalido",
                    mensagem_de("servidor.cf_access_token_invalido"),
                ));
            }
            if let Err(e) = cf_access_token_existente(&srv, cf_id).await {
                if criada {
                    let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                        .bind(&chave_id)
                        .execute(srv.banco.pool_nucleo())
                        .await;
                }
                return Err(e);
            }
        }
        aplicar_tag_acesso_livre(&mut c.tags, c.acesso_livre_agentes);
        let input = CadastroServidorInput {
            id: novo_id("srv_")?,
            slug,
            nome: c.nome,
            descricao: c.descricao,
            ambiente: c.ambiente,
            transporte: c.transporte,
            host: c.host,
            porta: c.porta.unwrap_or(22),
            usuario_remoto: c.usuario_remoto,
            usuario_restrito_ro: c.usuario_restrito_ro,
            bastion_id: c.bastion_id,
            no_ponte_id: c.no_ponte_id,
            hostname_access: c.hostname_access,
            cf_access_token_cofre_id: c.cf_access_token_cofre_id,
            permitir_destino_privado: c.permitir_destino_privado,
            permitir_loopback: c.permitir_loopback,
            origem_chave: c.origem_chave,
            chave_cofre_id: chave_id.clone(),
            chave_publica_openssh: publica.clone(),
            pasta_padrao: c.pasta_padrao.unwrap_or_else(|| "/".to_owned()),
            pastas_permitidas: c.pastas_permitidas,
            tuneis_destinos_permitidos: c.tuneis_destinos_permitidos,
            tags: c.tags,
            visibilidade_pessoas: c
                .visibilidade_pessoas
                .unwrap_or(VisibilidadePessoas::SomenteAdmin),
            intervalo_sonda_s: c.intervalo_sonda_s,
            impressao_digital_sha256: c.impressao_digital_sha256,
            host_key_algoritmo: c.host_key_algoritmo,
        };
        let s = match est
            .repo
            .criar_servidor(
                &input,
                &ch.pessoa,
                util::agora_unix(),
                est.cfg.ep13_02_habilitada,
            )
            .await
        {
            Ok(s) => s,
            Err(r) => {
                if criada {
                    let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                        .bind(&chave_id)
                        .execute(srv.banco.pool_nucleo())
                        .await;
                }
                return Err(erro_recusa(r));
            }
        };
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "cadastro")
                .alvo(&s.host)
                .nivel3(n3),
        )
        .await;
        srv.banco
            .auditar(json!({"tipo": "servidor.cadastro", "servidor_id": s.id, "por": ch.pessoa}));
        emitir_estado(&srv, &s, None).await;
        let v = json!({"ok": true, "servidor": visao_servidor(&s, PerfilAcesso::Operar, Vec::new()),
                       "chave_publica_openssh": publica});
        Ok(resposta(StatusCode::CREATED, v))
    })
    .await
}

async fn editar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let s0 = buscar_servidor(&est, &id).await?;
    let idem = Idem::obrigatoria(&cab, format!("/api/v1/servidores/{}", s0.id), &corpo)?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "PATCH", || async move {
        let mut v: Value = json_corpo(&corpo)?;
        let desafio = v
            .as_object_mut()
            .and_then(|o| o.remove("desafio_nivel3_id"))
            .and_then(|d| d.as_str().map(str::to_owned));
        // Nit da R1: o tipo do domínio não recusa campo desconhecido; a rota recusa (um erro de
        // digitação em `ambiente` não pode passar calado).
        if let Some(o) = v.as_object()
            && let Some(k) = o
                .keys()
                .find(|k| !CAMPOS_PATCH_SERVIDOR.contains(&k.as_str()))
        {
            return Err(ErroApi::novo(
                400,
                "servidor.campo_invalido",
                &format!("Campo desconhecido: {k}"),
                false,
            ));
        }
        let nulos: Vec<&'static str> = [
            "bastion_id",
            "no_ponte_id",
            "hostname_access",
            "cf_access_token_cofre_id",
        ]
        .into_iter()
        .filter(|k| v.get(*k).is_some_and(Value::is_null))
        .collect();
        let acesso_livre_opt = v
            .as_object_mut()
            .and_then(|o| o.remove("acesso_livre_agentes"))
            .and_then(|x| x.as_bool());
        let mut patch: AtualizacaoServidorInput = serde_json::from_value(v).map_err(|e| {
            ErroApi::novo(
                400,
                "servidor.campo_invalido",
                &format!("Corpo inválido: {e}"),
                false,
            )
        })?;
        if let Some(ligar_livre) = acesso_livre_opt {
            let mut tags = patch.tags.clone().unwrap_or_else(|| s0.tags.clone());
            aplicar_tag_acesso_livre(&mut tags, ligar_livre);
            patch.tags = Some(tags);
        } else if let Some(ref mut tags) = patch.tags {
            // `tags` sozinho nunca liga nem desliga a marca de acesso livre:
            // só `acesso_livre_agentes` (com Nível 3) altera esse estado.
            aplicar_tag_acesso_livre(tags, servidor_acesso_livre(&s0));
        }
        // `null` explícito limpa o campo (`Some(None)`); ausente deixa como está (`None`).
        for k in nulos {
            match k {
                "bastion_id" => patch.bastion_id = Some(None),
                "no_ponte_id" => patch.no_ponte_id = Some(None),
                "hostname_access" => patch.hostname_access = Some(None),
                _ => patch.cf_access_token_cofre_id = Some(None),
            }
        }
        // R1 `A10` + R2: a chave nova passa pela mesma conferência do cadastro, e a pública gravada é
        // sempre a derivada da privada. Pública enviada que não bate → `400`; pública sem chave
        // nova é conferida contra a chave atual do servidor.
        if patch.chave_cofre_id.is_some() || patch.chave_publica_openssh.is_some() {
            let cid = patch
                .chave_cofre_id
                .clone()
                .unwrap_or_else(|| s0.chave_cofre_id.clone());
            let derivada = chave_existente(&srv, &cid).await?;
            if let Some(enviada) = patch.chave_publica_openssh.as_deref()
                && !mesma_publica_openssh(enviada, &derivada)
            {
                return Err(erro_codigo(
                    400,
                    "servidor.chave_publica_divergente",
                    "A chave pública não corresponde à chave privada do Cofre.",
                ));
            }
            patch.chave_publica_openssh = Some(derivada);
        }
        // R1 `A9`: ambiente e usuário remoto também mudam o risco (crítico ↔ comum, outra conta).
        let n3 = patch.host.is_some()
            || patch.ambiente.is_some()
            || patch.usuario_remoto.is_some()
            || patch.usuario_restrito_ro.is_some()
            || patch.porta.is_some()
            || patch.transporte.is_some()
            || patch.bastion_id.is_some()
            || patch.no_ponte_id.is_some()
            || patch.hostname_access.is_some()
            || patch.cf_access_token_cofre_id.is_some()
            || patch.permitir_destino_privado.is_some()
            || patch.permitir_loopback.is_some()
            || acesso_livre_opt.is_some()
            || patch.chave_cofre_id.is_some()
            || patch.chave_publica_openssh.is_some()
            || patch.tuneis_destinos_permitidos.is_some();
        if n3 {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                desafio.as_deref(),
                "servidor.editar",
                &json!({"alvo": s0.id, "operacao": "servidor.editar",
                         "corpo_sha256": corpo_sha256_n3(&corpo)}),
            )
            .await?;
        }
        if let Some(Some(ref cf_id)) = patch.cf_access_token_cofre_id {
            let transporte_efetivo = patch.transporte.unwrap_or(s0.transporte);
            if transporte_efetivo != ModoTransporte::CloudflaredAccess {
                return Err(erro_codigo(
                    400,
                    "servidor.cf_access_token_so_cloudflared",
                    mensagem_de("servidor.cf_access_token_so_cloudflared"),
                ));
            }
            cf_access_token_existente(&srv, cf_id).await?;
        }
        let (s, teardown) = est
            .repo
            .atualizar_servidor(
                &s0.id,
                &patch,
                util::agora_unix(),
                est.cfg.ep13_02_habilitada,
            )
            .await
            .map_err(erro_recusa)?;
        if let Some(t) = teardown.as_ref() {
            aplicar_teardown(&srv, &est, t, "alteracao").await;
        } else if s.pausado {
            est.pool.derrubar(&s.id).await;
        }
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "alteracao").nivel3(n3),
        )
        .await;
        srv.banco
            .auditar(json!({"tipo": "servidor.alteracao", "servidor_id": s.id, "por": ch.pessoa}));
        emitir_estado(&srv, &s, Some(s0.estado_conexao)).await;
        let v = json!({"ok": true, "servidor": visao_servidor(&s, PerfilAcesso::Operar, terminais_de(&est, &s.id, &ch.pessoa))});
        Ok(resposta(StatusCode::OK, v))
    })
    .await
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRemover {
    #[serde(default)]
    revogar_chave_cofre: bool,
    desafio_nivel3_id: Option<String>,
}

async fn remover(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let s = buscar_servidor(&est, &id).await?;
    let idem = Idem::obrigatoria(&cab, format!("/api/v1/servidores/{}", s.id), &corpo)?;
    idem.rodar(
        Arc::clone(&srv),
        ch.pessoa.clone(),
        "DELETE",
        || async move {
            let c: CorpoRemover = json_corpo(&corpo)?;
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.remover",
                &json!({"alvo": s.id, "operacao": "servidor.remover"}),
            )
            .await?;
            let resumo = ResumoTeardown {
                servidores_afetados: vec![s.id.clone()],
                ..ResumoTeardown::default()
            };
            aplicar_teardown(&srv, &est, &resumo, "remocao").await;
            est.repo
                .remover_servidor(&s.id, util::agora_unix())
                .await
                .map_err(erro_recusa)?;
            if c.revogar_chave_cofre {
                let _ = sqlx::query(
                    "DELETE FROM chaves_cofre WHERE id = ?1 \
                  AND NOT EXISTS (SELECT 1 FROM servidores_ssh WHERE chave_cofre_id = ?1 OR cf_access_token_cofre_id = ?1)",
                )
                .bind(&s.chave_cofre_id)
                .execute(srv.banco.pool_nucleo())
                .await;
            }
            auditar(
                &est,
                Auditoria::nova(&s.id, &ch.pessoa, "remocao").nivel3(true),
            )
            .await;
            srv.banco.auditar(
                json!({"tipo": "servidor.remocao", "servidor_id": s.id, "por": ch.pessoa}),
            );
            let v = json!({"ok": true, "removido": true});
            Ok(resposta(StatusCode::OK, v))
        },
    )
    .await
}

// ------------------------------------------------------------------ host key

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTestar {
    servidor_id: Option<String>,
    #[serde(default)]
    transporte: Option<ModoTransporte>,
    #[serde(default)]
    host: String,
    porta: Option<u16>,
    usuario_remoto: Option<String>,
    bastion_id: Option<String>,
    no_ponte_id: Option<String>,
    hostname_access: Option<String>,
    cf_access_token_cofre_id: Option<String>,
    #[serde(default)]
    permitir_destino_privado: bool,
    #[serde(default)]
    permitir_loopback: bool,
    desafio_nivel3_id: Option<String>,
}

async fn testar_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let c: CorpoTestar = json_corpo(&corpo)?;
    // R4: chave obrigatória; prova e sonda SSH rodam uma vez por chave.
    let idem = Idem::obrigatoria(&cab, "/api/v1/servidores/testar-chave".to_owned(), &corpo)?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        if !est.cabe_na_janela(&format!("testar:{}", ch.pessoa), MAX_TESTAR_CHAVE_MIN) {
            return Err(erro_codigo(
                429,
                "acesso.taxa_excedida",
                "Muitos testes de chave. Aguarde.",
            ));
        }
        let rota = if let Some(ref sid) = c.servidor_id {
            let s0 = buscar_servidor(&est, sid).await?;
            rota_de(&srv, &est, &s0).await?
        } else {
            let transporte = c.transporte.ok_or_else(|| {
                erro_codigo(
                    400,
                    "pedido.invalido",
                    "Informe transporte e host, ou servidor_id.",
                )
            })?;
            if c.host.trim().is_empty() {
                return Err(erro_codigo(
                    400,
                    "pedido.invalido",
                    "Host obrigatório para testar chave.",
                ));
            }
            if c.permitir_destino_privado
                || c.permitir_loopback
                || c.cf_access_token_cofre_id.is_some()
            {
                exigir_nivel3(
                    &srv,
                    &ch,
                    &cab,
                    c.desafio_nivel3_id.as_deref(),
                    "servidor.testar_chave",
                    &json!({"alvo": c.host, "operacao": "servidor.testar_chave"}),
                )
                .await?;
            }
            let cf_access_token_rotacionado_em =
                if let Some(ref cf_id) = c.cf_access_token_cofre_id {
                    if transporte != ModoTransporte::CloudflaredAccess {
                        return Err(erro_codigo(
                            400,
                            "servidor.cf_access_token_so_cloudflared",
                            mensagem_de("servidor.cf_access_token_so_cloudflared"),
                        ));
                    }
                    cf_access_token_existente(&srv, cf_id).await?;
                    est.cofre_ssh.preparar(&srv, cf_id).await?
                } else {
                    0
                };
            let destino = DestinoSsh {
                servidor_id: novo_id("srv_teste_")?,
                slug: "teste".to_owned(),
                transporte,
                host: c.host.clone(),
                porta: c.porta.unwrap_or(22),
                hostname_access: c.hostname_access,
                cf_access_token_cofre_id: c.cf_access_token_cofre_id,
                cf_access_token_rotacionado_em,
                usuario_remoto: c.usuario_remoto.unwrap_or_else(|| "root".to_owned()),
                chave_cofre_id: String::new(),
                chave_rotacionado_em: 0,
                politica: PoliticaDestino {
                    permitir_destino_privado: c.permitir_destino_privado,
                    permitir_loopback: c.permitir_loopback,
                },
                estado: EstadoServidor::AguardandoHostKey,
                host_key: None,
                bastion_id: c.bastion_id.clone(),
                no_ponte_id: c.no_ponte_id,
            };
            let mut rota = Rota::direta(destino);
            if let Some(bid) = c.bastion_id.as_deref() {
                let b = buscar_servidor(&est, bid).await?;
                let rb = rota_de(&srv, &est, &b).await?;
                rota.saltos.push(rb.destino);
                rota.saltos.extend(rb.saltos);
            }
            rota
        };
        let sonda = match est.pool.conector().sondar_host_key(&rota).await {
            Ok(s) => s,
            Err(e) => return Err(erro_ssh(&srv, &est, e).await),
        };
        Ok(resposta(
            StatusCode::OK,
            json!({"ok": true, "tipo_chave": sonda.chave.tipo_chave,
                   "impressao_digital_sha256": sonda.chave.impressao_sha256,
                   "algoritmo": sonda.chave.algoritmo,
                   "chave_publica_openssh": sonda.chave.publica_openssh,
                   "rtt_ms": sonda.rtt_ms}),
        ))
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoConfirmar {
    impressao_digital_sha256: String,
    algoritmo: Option<String>,
    motivo_reconfirmacao: Option<String>,
    etag: Option<String>,
    desafio_nivel3_id: Option<String>,
}

async fn confirmar_chave(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let s0 = buscar_servidor(&est, &id).await?;
    let idem = Idem::obrigatoria(
        &cab,
        format!("/api/v1/servidores/{}/confirmar-chave", s0.id),
        &corpo,
    )?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        let c: CorpoConfirmar = json_corpo(&corpo)?;
        let fp_limpa = c.impressao_digital_sha256.trim();
        if !fp_limpa.starts_with("SHA256:") || fp_limpa.len() < 40 || fp_limpa.len() > 80 {
            return Err(erro_codigo(
                400,
                "servidor.chave_invalida",
                mensagem_de("servidor.chave_invalida"),
            ));
        }
        if let Some(e) = c.etag.as_deref()
            && e != s0.etag
        {
            return Err(erro_codigo(
                409,
                "servidor.conflito_etag",
                mensagem_de("servidor.conflito_etag"),
            ));
        }
        let reconfirmacao = s0.estado_conexao == EstadoServidor::ChaveAlterada
            || s0.host_key_divergente_sha256.is_some();
        if reconfirmacao {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.confirmar_chave",
                &json!({"alvo": s0.id, "operacao": "servidor.confirmar_chave",
                        "impressao_digital_sha256": c.impressao_digital_sha256}),
            )
            .await?;
        }
        let rota = rota_de(&srv, &est, &s0).await?;
        let sonda = match est.pool.conector().sondar_host_key(&rota).await {
            Ok(s) => s,
            Err(e) => return Err(erro_ssh(&srv, &est, e).await),
        };
        if cripto::confirmar_impressao(
            &sonda.chave,
            &c.impressao_digital_sha256,
            c.algoritmo.as_deref(),
        )
        .is_err()
        {
            auditar(
                &est,
                Auditoria::nova(&s0.id, &ch.pessoa, "chave_confirmada")
                    .resultado(ResultadoAuditoria::BloqueadoSeguranca)
                    .detalhe(&format!("observada={}", sonda.chave.impressao_sha256)),
            )
            .await;
            return Err(erro_codigo(
                409,
                "servidor.chave_divergente",
                mensagem_de("servidor.chave_divergente"),
            )
            .com_detalhes(
                json!({"impressao_digital_observada_sha256": sonda.chave.impressao_sha256,
                                      "algoritmo_observado": sonda.chave.algoritmo}),
            ));
        }
        let s = est
            .repo
            .confirmar_chave(
                &s0.id,
                &c.impressao_digital_sha256,
                &sonda.chave.impressao_sha256,
                &sonda.chave.algoritmo,
                &sonda.chave.publica_openssh,
                &ch.pessoa,
                reconfirmacao,
                false,
                util::agora_unix(),
            )
            .await
            .map_err(erro_recusa)?;
        est.pool.liberar_bloqueio(&s.id).await;
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "chave_confirmada")
                .nivel3(reconfirmacao)
                .detalhe(&format!(
                    "anterior={} nova={} motivo={}",
                    s0.host_key_sha256.as_deref().unwrap_or("-"),
                    sonda.chave.impressao_sha256,
                    c.motivo_reconfirmacao.as_deref().unwrap_or("-")
                )),
        )
        .await;
        srv.banco.auditar(
            json!({"tipo": "servidor.chave_confirmada", "servidor_id": s.id, "por": ch.pessoa}),
        );
        emitir_estado(&srv, &s, Some(s0.estado_conexao)).await;
        let v =
            json!({"ok": true, "servidor": visao_servidor(&s, PerfilAcesso::Operar, Vec::new())});
        Ok(resposta(StatusCode::OK, v))
    })
    .await
}

// ------------------------------------------------------------------ sonda

#[derive(Debug, Default, Deserialize)]
struct QuerySondar {
    forcar: Option<String>,
}

/// Telemetria no formato de `C13-17.3` (campos textuais redigidos antes de sair).
fn telemetria_json(t: &sonda::Telemetria) -> Value {
    let kib_mib = |k: Option<u64>| k.map(|v| v / 1024);
    let kib_gib = |k: Option<u64>| k.map(|v| (v as f64) / (1024.0 * 1024.0));
    let ram_usada = match (t.memoria_total_kib, t.memoria_disponivel_kib) {
        (Some(tot), Some(disp)) => Some(tot.saturating_sub(disp) / 1024),
        _ => None,
    };
    let pct = match (t.disco_usado_kib, t.disco_total_kib) {
        (Some(u), Some(tot)) if tot > 0 => Some((u as f64) * 100.0 / (tot as f64)),
        _ => None,
    };
    let so = t
        .sistema
        .as_deref()
        .map(|s| nucleo_servidores::dominio::redator::redigir_segredos(s, &[]).0);
    json!({
        "rtt_ms": t.rtt_ms, "so_kernel": so, "uptime_s": t.uptime_s,
        "loadavg": [t.carga_1m, t.carga_5m, t.carga_15m], "cpu_pct": Value::Null, "cpus": t.cpus,
        "ram_usada_mib": ram_usada, "ram_total_mib": kib_mib(t.memoria_total_kib),
        "disco_raiz_usado_gib": kib_gib(t.disco_usado_kib),
        "disco_raiz_total_gib": kib_gib(t.disco_total_kib),
        "disco_raiz_pct": pct, "servicos_conteineres": [],
    })
}

/// Sonda comum (HTTP e agente): cache de 30 s, `6/min` forçadas por servidor.
async fn sondar_comum(
    srv: &Srv,
    est: &EstadoServidores,
    s: &ServidorSsh,
    forcar: bool,
) -> Result<Value, ErroApi> {
    let agora = util::agora_unix();
    match s.estado_conexao {
        EstadoServidor::AguardandoHostKey
        | EstadoServidor::ChaveAlterada
        | EstadoServidor::Pausado => {
            let cod = format!("servidor.{}", s.estado_conexao.as_str());
            return Err(erro_codigo(409, &cod, mensagem_de(&cod)));
        }
        _ => {}
    }
    if !forcar
        && let Some(em) = s.ultima_sonda_em
        && agora - em < TTL_CACHE_SONDA_S
        && s.ultima_telemetria_json.is_some()
    {
        return Ok(json!({"ok": true, "servidor_id": s.id, "slug": s.slug,
                         "estado_conexao": s.estado_conexao.as_str(), "rtt_ms": s.ultimo_rtt_ms,
                         "cache_hit": true, "cache_ttl_s": TTL_CACHE_SONDA_S - (agora - em),
                         "telemetria": telemetria_de(s), "verificado_em": em}));
    }
    if forcar && !est.cabe_na_janela(&format!("sonda:{}", s.id), MAX_SONDAS_FORCADAS_MIN) {
        return Err(erro_codigo(
            429,
            "acesso.taxa_excedida",
            "Limite de 6 sondas por minuto.",
        )
        .com_detalhes(json!({"retry_after_s": 60})));
    }
    let emp = emprestar(srv, est, s).await?;
    let t = match sonda::sondar(&emp).await {
        Ok(t) => t,
        Err(e) => return Err(erro_ssh(srv, est, e).await),
    };
    drop(emp);
    let tel = telemetria_json(&t);
    let rtt = i64::try_from(t.rtt_ms).unwrap_or(i64::MAX);
    let reg = RegistroSondaSsh {
        servidor_id: s.id.clone(),
        estado_conexao: EstadoServidor::Online,
        rtt_ms: Some(rtt),
        so_kernel: tel["so_kernel"].as_str().unwrap_or("").to_owned(),
        uptime_s: t.uptime_s.and_then(|u| i64::try_from(u).ok()),
        load1: t.carga_1m,
        load5: t.carga_5m,
        load15: t.carga_15m,
        cpu_pct: None,
        ram_usada_mib: tel["ram_usada_mib"].as_i64(),
        ram_total_mib: tel["ram_total_mib"].as_i64(),
        disco_raiz_pct: tel["disco_raiz_pct"].as_f64(),
        servicos_resumo_json: "[]".to_owned(),
        erro_sanitizado: None,
        medido_em: agora,
    };
    if let Err(r) = est.repo.registrar_sonda(&reg).await {
        util::registrar(&format!("servidores: sonda_hist: {}", r.mensagem));
    }
    sqlx::query(
        "UPDATE servidores_ssh SET ultimo_rtt_ms = ?1, ultima_sonda_em = ?2, \
                ultima_telemetria_json = ?3, ultimo_erro_sanitizado = NULL, \
                estado_conexao = CASE WHEN estado_conexao IN ('online','degradado','offline') \
                                      THEN 'online' ELSE estado_conexao END \
          WHERE id = ?4",
    )
    .bind(rtt)
    .bind(agora)
    .bind(tel.to_string())
    .bind(&s.id)
    .execute(est.repo.nucleo())
    .await
    .map_err(erro_sql)?;
    if let Ok(Some(s2)) = est.repo.obter_servidor(&s.id).await {
        emitir_estado(srv, &s2, Some(s.estado_conexao)).await;
    }
    Ok(
        json!({"ok": true, "servidor_id": s.id, "slug": s.slug, "estado_conexao": "online",
              "rtt_ms": rtt, "cache_hit": false, "cache_ttl_s": TTL_CACHE_SONDA_S,
              "telemetria": tel, "verificado_em": agora}),
    )
}

async fn sondar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<QuerySondar>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let forcar = matches!(q.forcar.as_deref(), Some("1" | "true"));
    let v = sondar_comum(&srv, &est, &s, forcar).await?;
    Ok(resposta(StatusCode::OK, v))
}

// ------------------------------------------------------------------ permissões

async fn ler_permissoes(
    est: &EstadoServidores,
    servidor_id: &str,
) -> Result<(Vec<Value>, Vec<Value>), ErroApi> {
    let fs = sqlx::query(
        "SELECT funcionario_id, nivel_permissao, pastas_permitidas_json, comandos_negados_extra_json \
           FROM servidores_ssh_permissoes WHERE servidor_id = ?1 ORDER BY funcionario_id",
    )
    .bind(servidor_id)
    .fetch_all(est.repo.nucleo())
    .await
    .map_err(erro_sql)?;
    let mut funcs = Vec::with_capacity(fs.len());
    for r in &fs {
        let fid: i64 = r.try_get("funcionario_id").map_err(erro_sql)?;
        let nivel: String = r.try_get("nivel_permissao").map_err(erro_sql)?;
        let pastas: String = r.try_get("pastas_permitidas_json").map_err(erro_sql)?;
        let negados: String = r.try_get("comandos_negados_extra_json").map_err(erro_sql)?;
        funcs.push(json!({"funcionario_id": fid, "nivel_permissao": nivel,
            "pastas_permitidas": serde_json::from_str::<Value>(&pastas).unwrap_or(json!([])),
            "comandos_negados_extra": serde_json::from_str::<Value>(&negados).unwrap_or(json!([]))}));
    }
    let ps = sqlx::query(
        "SELECT pessoa, nivel_permissao FROM servidores_ssh_pessoas WHERE servidor_id = ?1 ORDER BY pessoa",
    )
    .bind(servidor_id)
    .fetch_all(est.repo.nucleo())
    .await
    .map_err(erro_sql)?;
    let mut pessoas = Vec::with_capacity(ps.len());
    for r in &ps {
        let p: String = r.try_get("pessoa").map_err(erro_sql)?;
        let n: String = r.try_get("nivel_permissao").map_err(erro_sql)?;
        pessoas.push(json!({"pessoa": p, "nivel_permissao": n}));
    }
    Ok((funcs, pessoas))
}

async fn permissoes_ler(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let s = buscar_servidor(&est, &id).await?;
    let (f, p) = ler_permissoes(&est, &s.id).await?;
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true, "etag": s.etag, "permissoes": f, "pessoas": p}),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoPermissoes {
    #[serde(default)]
    permissoes: Vec<PermissaoFuncionario>,
    #[serde(default)]
    pessoas: Vec<PermissaoPessoa>,
    etag: Option<String>,
    desafio_nivel3_id: Option<String>,
}

async fn permissoes_gravar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let s = buscar_servidor(&est, &id).await?;
    let idem = Idem::obrigatoria(
        &cab,
        format!("/api/v1/servidores/{}/permissoes", s.id),
        &corpo,
    )?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "PUT", || async move {
        let c: CorpoPermissoes = json_corpo(&corpo)?;
        if let Some(e) = c.etag.as_deref()
            && e != s.etag
        {
            return Err(erro_codigo(
                409,
                "servidor.conflito_etag",
                mensagem_de("servidor.conflito_etag"),
            ));
        }
        // `C13-24.1`: Nível 3 ao conceder `operar`, escrita em produção/banco ou ampliar pastas lá.
        let (atuais, _) = ler_permissoes(&est, &s.id).await?;
        let pastas_atuais = |fid: i64| -> Vec<String> {
            atuais
                .iter()
                .find(|a| a["funcionario_id"].as_i64() == Some(fid))
                .and_then(|a| {
                    serde_json::from_value::<Vec<String>>(a["pastas_permitidas"].clone()).ok()
                })
                .unwrap_or_default()
        };
        let critico = eh_critico(&s);
        let escrita = |n: PerfilAcesso| n >= PerfilAcesso::OperarComAprovacao;
        let n3 = c.permissoes.iter().any(|p| {
            p.nivel_permissao == PerfilAcesso::Operar
                || (critico && escrita(p.nivel_permissao))
                || (critico && {
                    let antes = pastas_atuais(p.funcionario_id);
                    p.pastas_permitidas.iter().any(|x| !antes.contains(x))
                        || (!antes.is_empty() && p.pastas_permitidas.is_empty())
                })
        }) || c.pessoas.iter().any(|p| {
            p.nivel_permissao == PerfilAcesso::Operar || (critico && escrita(p.nivel_permissao))
        });
        if n3 {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.permissoes",
                &json!({"alvo": s.id, "operacao": "servidor.permissoes",
                         "corpo_sha256": corpo_sha256_n3(&corpo)}),
            )
            .await?;
        }
        let agora = util::agora_unix();
        let mut resumo = est
            .repo
            .definir_permissoes_funcionarios(&s.id, &c.permissoes, &ch.pessoa, agora)
            .await
            .map_err(erro_recusa)?;
        for p in &c.pessoas {
            let r = est
                .repo
                .definir_permissao_pessoa(&s.id, p, &ch.pessoa, agora)
                .await
                .map_err(erro_recusa)?;
            resumo.terminais_encerrados += r.terminais_encerrados;
            resumo.tuneis_encerrados += r.tuneis_encerrados;
            resumo.pedidos_s24_expirados += r.pedidos_s24_expirados;
            // Rebaixou pessoa: fecha os terminais e túneis vivos dela neste servidor (`C13-24.3`).
            if p.nivel_permissao < PerfilAcesso::OperarComAprovacao {
                fechar_vivos_da_pessoa(&srv, &est, &s.id, &p.pessoa).await;
            }
        }
        if !resumo.servidores_afetados.is_empty() {
            aplicar_teardown(&srv, &est, &resumo, "permissao_revogada").await;
        }
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "permissoes").nivel3(n3),
        )
        .await;
        srv.banco
            .auditar(json!({"tipo": "servidor.permissoes", "servidor_id": s.id, "por": ch.pessoa}));
        let (f, p) = ler_permissoes(&est, &s.id).await?;
        let etag = est
            .repo
            .obter_servidor(&s.id)
            .await
            .ok()
            .flatten()
            .map_or(s.etag.clone(), |x| x.etag);
        let v = json!({"ok": true, "permissoes": f, "pessoas": p, "etag": etag});
        Ok(resposta(StatusCode::OK, v))
    })
    .await
}

async fn fechar_vivos_da_pessoa(
    srv: &Srv,
    est: &EstadoServidores,
    servidor_id: &str,
    pessoa: &str,
) {
    let terms: Vec<(String, Arc<TerminalVivo>)> = travar(&est.terminais)
        .iter()
        .filter(|(_, t)| t.servidor_id == servidor_id && t.dono.eq_ignore_ascii_case(pessoa))
        .map(|(k, t)| (k.clone(), t.clone()))
        .collect();
    for (id, t) in terms {
        encerrar_terminal_vivo(srv, est, &id, &t, "permissao_revogada").await;
    }
    let tuneis: Vec<watch::Sender<bool>> = travar(&est.tuneis)
        .values()
        .filter(|t| t.servidor_id == servidor_id && t.dono.eq_ignore_ascii_case(pessoa))
        .map(|t| t.fechar.clone())
        .collect();
    for f in tuneis {
        let _ = f.send(true);
    }
}

// ------------------------------------------------------------------ importar ~/.ssh/config

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoImportar {
    modo: Option<String>,
    caminho_rel: Option<String>,
    desafio_nivel3_id: Option<String>,
}

async fn importar_config_local(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    exigir_admin_pessoa(&ch)?;
    let est = estado(&srv)?;
    let c: CorpoImportar = json_corpo(&corpo)?;
    if c.modo.as_deref().is_some_and(|m| m != "inspecionar") {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "modo aceita só inspecionar.",
        ));
    }
    let rel = c.caminho_rel.clone().unwrap_or_else(|| "config".to_owned());
    nucleo_servidores::dominio::importador_ssh_config::validar_caminho_rel_ssh_config(&rel)
        .map_err(erro_recusa)?;
    // R4: chave obrigatória; prova e auditoria uma vez por chave.
    let idem = Idem::obrigatoria(
        &cab,
        "/api/v1/servidores/importar-config-local".to_owned(),
        &corpo,
    )?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        exigir_nivel3(
            &srv,
            &ch,
            &cab,
            c.desafio_nivel3_id.as_deref(),
            "servidor.importar_config",
            &json!({"alvo": rel, "operacao": "servidor.importar_config"}),
        )
        .await?;
        // `C13-15.2`: em `base` a leitura é do `usuario_so` do admin pelo executor dele (ainda sem
        // canal nesta fatia) → `501`; em `sozinho` lê o `~/.ssh` do próprio usuário local.
        if est.cfg.modo_instalacao != ModoInstalacao::Sozinho {
            return Err(erro_codigo(
                501,
                "servidor.importacao_local_indisponivel",
                "Importação de ~/.ssh/config indisponível nesta instalação.",
            ));
        }
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return Err(erro_codigo(
                501,
                "servidor.importacao_local_indisponivel",
                "Sem pasta pessoal.",
            ));
        };
        let uid = rustix::process::geteuid().as_raw();
        let dir = home.join(".ssh");
        let r = tokio::task::spawn_blocking(move || {
            nucleo_servidores::dominio::importador_ssh_config::importar_ssh_config_de_diretorio_com_uid(
                &dir,
                &rel,
                Some(uid),
            )
        })
        .await
        .map_err(|_| ErroApi::interno("importar ssh config"))?
        .map_err(erro_recusa)?;
        auditar(
            &est,
            Auditoria::nova("", &ch.pessoa, "importar_config").nivel3(true),
        )
        .await;
        srv.banco
            .auditar(json!({"tipo": "servidor.importar_config", "por": ch.pessoa}));
        Ok(resposta(
            StatusCode::OK,
            json!({"ok": true, "entradas": r.entradas, "diretivas_descartadas": r.diretivas_descartadas,
                   "ignorados": r.ignorados}),
        ))
    })
    .await
}

// ------------------------------------------------------------------ terminais (`C13-19`)

async fn terminais_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    if !ch.ator.humano() {
        return Err(erro_codigo(
            403,
            "acesso.proibido",
            "Terminal exige pessoa.",
        ));
    }
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true, "terminais": terminais_de(&est, &s.id, &ch.pessoa)}),
    ))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTerminal {
    cols: Option<u16>,
    rows: Option<u16>,
    pasta_inicial: Option<String>,
    desafio_nivel3_id: Option<String>,
}

async fn terminal_abrir(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    let idem = Idem::obrigatoria(
        &cab,
        format!("/api/v1/servidores/{}/terminais", s.id),
        &corpo,
    )?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        let c: CorpoTerminal = json_corpo(&corpo)?;
        if eh_critico(&s) {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.terminal",
                &json!({"alvo": s.id, "operacao": "servidor.terminal",
                         "corpo_sha256": corpo_sha256_n3(&corpo)}),
            )
            .await?;
        }
        let (cols, rows) = (c.cols.unwrap_or(100), c.rows.unwrap_or(30));
        {
            let mapa = travar(&est.terminais);
            let vivos = mapa.values().filter(|t| t.ssh.encerramento().is_none());
            let (mut global, mut pessoa, mut no_servidor) = (0usize, 0usize, 0usize);
            for t in vivos {
                global += 1;
                if t.dono.eq_ignore_ascii_case(&ch.pessoa) {
                    pessoa += 1;
                    if t.servidor_id == s.id {
                        no_servidor += 1;
                    }
                }
            }
            if global >= MAX_TERMINAIS_GLOBAL
                || pessoa >= MAX_TERMINAIS_PESSOA
                || no_servidor >= MAX_TERMINAIS_PESSOA_SERVIDOR
            {
                return Err(erro_codigo(
                    429,
                    "servidor.limite_terminais",
                    mensagem_de("servidor.limite_terminais"),
                ));
            }
        }
        // `pasta_inicial` confinada às `pastas_permitidas` pelo `realpath` do SFTP (`C13-19.1`).
        if let Some(p) = c.pasta_inicial.as_deref().filter(|p| !p.is_empty()) {
            let emp_sftp = emprestar(&srv, &est, &s).await?;
            let sftp = match ClienteSftp::abrir(emp_sftp, s.pastas_permitidas.clone()).await {
                Ok(x) => x,
                Err(e) => return Err(erro_ssh(&srv, &est, e).await),
            };
            let item = match sftp.stat(p).await {
                Ok(i) => i,
                Err(e) => return Err(erro_ssh(&srv, &est, e).await),
            };
            sftp.fechar(Duration::from_secs(2)).await;
            if item.tipo != TipoEntrada::Diretorio {
                return Err(erro_codigo(
                    400,
                    "servidor.nao_e_diretorio",
                    "pasta_inicial não é diretório.",
                ));
            }
        }
        let tid = novo_id("trm_")?;
        let emp = emprestar(&srv, &est, &s).await?;
        let ssh = match term_ssh::TerminalSsh::abrir(
            emp,
            &tid,
            cols,
            rows,
            c.pasta_inicial.as_deref().filter(|p| !p.is_empty()),
            VIDA_MAXIMA_TERMINAL,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => return Err(erro_ssh(&srv, &est, e).await),
        };
        let agora = util::agora_unix();
        let reg = match est
            .repo
            .abrir_terminal(
                &tid,
                &s.id,
                &ch.pessoa,
                cols,
                rows,
                c.pasta_inicial.as_deref().unwrap_or(""),
                agora,
            )
            .await
        {
            Ok(r) => r,
            Err(r) => {
                let _ = ssh.fechar().await;
                return Err(erro_recusa(r));
            }
        };
        let vivo = Arc::new(TerminalVivo {
            servidor_id: s.id.clone(),
            dono: ch.pessoa.clone(),
            cols,
            rows,
            criado_em: agora,
            ssh,
            clientes: std::sync::atomic::AtomicUsize::new(0),
            ultima_presenca: std::sync::atomic::AtomicI64::new(agora),
        });
        travar(&est.terminais).insert(tid.clone(), vivo.clone());
        vigiar_terminal(srv.clone(), est.clone(), tid.clone(), vivo);
        let ativos = est
            .repo
            .obter_servidor(&s.id)
            .await
            .ok()
            .flatten()
            .map_or(0, |x| x.terminais_ativos_qtd);
        emitir(
            &srv,
            &s.id,
            "servidor.terminal_aberto",
            json!({"servidor_id": s.id, "terminal_id": tid, "dono_pessoa": ch.pessoa, "cols": cols,
                   "rows": rows, "terminais_ativos": ativos, "criado_em": agora}),
            Some((
                &ch.pessoa,
                json!({"servidor_id": s.id, "terminais_ativos": ativos}),
            )),
        )
        .await;
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "terminal_abrir").nivel3(eh_critico(&s)),
        )
        .await;
        let v = json!({"ok": true, "terminal_id": tid, "servidor_id": s.id, "cols": reg.cols,
                       "rows": reg.rows, "criado_em": reg.criado_em});
        Ok(resposta(StatusCode::CREATED, v))
    })
    .await
}

/// Vigia: fim do canal (vida máxima, `exit`, queda) e ociosidade sem cliente SSE (`30 min`).
fn vigiar_terminal(srv: Arc<Srv>, est: Arc<EstadoServidores>, tid: String, t: Arc<TerminalVivo>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            if !travar(&est.terminais).contains_key(&tid) {
                return;
            }
            if t.ssh.encerramento().is_some() {
                encerrar_terminal_vivo(&srv, &est, &tid, &t, "encerrado").await;
                return;
            }
            let sem_cliente = t.clientes.load(std::sync::atomic::Ordering::Acquire) == 0;
            let ociosa = util::agora_unix()
                - t.ultima_presenca.load(std::sync::atomic::Ordering::Acquire)
                >= OCIOSIDADE_TERMINAL.as_secs() as i64;
            if sem_cliente && ociosa {
                encerrar_terminal_vivo(&srv, &est, &tid, &t, "ociosidade").await;
                return;
            }
        }
    });
}

/// Fecha o canal, grava só metadados e avisa (dono e administradores com detalhe).
async fn encerrar_terminal_vivo(
    srv: &Srv,
    est: &EstadoServidores,
    tid: &str,
    t: &Arc<TerminalVivo>,
    motivo: &str,
) -> bool {
    if travar(&est.terminais).remove(tid).is_none() {
        return false;
    }
    let enc = t.ssh.fechar().await;
    let motivo = if enc.motivo.is_empty() || motivo != "encerrado" {
        motivo.to_owned()
    } else {
        enc.motivo.clone()
    };
    let codigo = enc.codigo_saida.and_then(|c| i32::try_from(c).ok());
    let agora = util::agora_unix();
    if let Err(r) = est
        .repo
        .encerrar_terminal(tid, codigo, &motivo, agora)
        .await
    {
        util::registrar(&format!("servidores: encerrar terminal: {}", r.mensagem));
    }
    let ativos = est
        .repo
        .obter_servidor(&t.servidor_id)
        .await
        .ok()
        .flatten()
        .map_or(0, |x| x.terminais_ativos_qtd);
    emitir(
        srv,
        &t.servidor_id,
        "servidor.terminal_fechado",
        json!({"servidor_id": t.servidor_id, "terminal_id": tid, "dono_pessoa": t.dono,
               "codigo_saida": codigo, "motivo": motivo, "terminais_ativos": ativos,
               "encerrado_em": agora}),
        Some((
            &t.dono,
            json!({"servidor_id": t.servidor_id, "terminais_ativos": ativos}),
        )),
    )
    .await;
    true
}

/// Terminal do próprio chamador (`C13-19.3`: administrador também recebe `403` em alheio).
fn terminal_meu(
    est: &EstadoServidores,
    ch: &Chamador,
    servidor_id: &str,
    tid: &str,
) -> Result<Arc<TerminalVivo>, ErroApi> {
    let t = travar(&est.terminais).get(tid).cloned();
    match t {
        Some(t) if t.servidor_id == servidor_id && t.dono.eq_ignore_ascii_case(&ch.pessoa) => Ok(t),
        Some(t) if t.servidor_id == servidor_id => Err(erro_codigo(
            403,
            "acesso.proibido",
            "Terminal de outra pessoa.",
        )),
        _ => Err(erro_codigo(
            404,
            "servidor.terminal_nao_encontrado",
            "Terminal não encontrado.",
        )),
    }
}

#[derive(Debug, Default, Deserialize)]
struct QueryFluxoTerminal {
    desde_seq: Option<u64>,
}

/// Conta o cliente SSE enquanto o fluxo vive (a ociosidade só corre sem nenhum).
struct PresencaSse(Arc<TerminalVivo>);

impl Drop for PresencaSse {
    fn drop(&mut self) {
        self.0
            .clientes
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.0
            .ultima_presenca
            .store(util::agora_unix(), std::sync::atomic::Ordering::Release);
    }
}

async fn terminal_fluxo(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath((id, tid)): AxumPath<(String, String)>,
    Query(q): Query<QueryFluxoTerminal>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    if !ch.ator.humano() {
        return Err(erro_codigo(
            403,
            "acesso.proibido",
            "Terminal exige pessoa.",
        ));
    }
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    let t = terminal_meu(&est, &ch, &s.id, &tid)?;
    let Some(vaga) = srv
        .fluxos
        .pegar(&ch.pessoa, srv.cfg.limites.fluxos_por_pessoa)
    else {
        return Err(erro_codigo(
            429,
            "acesso.taxa_excedida",
            "Limite de fluxos simultâneos atingido.",
        ));
    };
    let desde = cab
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|x| x.saturating_add(1))
        .or(q.desde_seq)
        .unwrap_or(0);
    t.clientes.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let presenca = PresencaSse(t.clone());
    let fluxo = futures_util::stream::unfold(
        (t, desde, false, presenca, vaga),
        |(t, seq, fim, presenca, vaga)| async move {
            if fim {
                return None;
            }
            let mut seq = seq;
            loop {
                let l = t.ssh.ler_desde(seq);
                let mut eventos: Vec<Result<Event, Infallible>> = Vec::new();
                if let Some(ini) = l.truncado_desde {
                    eventos.push(Ok(Event::default()
                        .event("truncado")
                        .data(json!({"seq_inicio": ini}).to_string())));
                }
                for p in &l.pedacos {
                    eventos.push(Ok(Event::default()
                        .event("saida")
                        .id(p.seq.to_string())
                        .data(
                            json!({"seq": p.seq, "dados_b64": B64.encode(&p.dados)}).to_string(),
                        )));
                    seq = p.seq.saturating_add(1);
                }
                if !eventos.is_empty() {
                    return Some((
                        futures_util::stream::iter(eventos),
                        (t, seq, false, presenca, vaga),
                    ));
                }
                if let Some(enc) = t.ssh.encerramento() {
                    let ev = Ok(Event::default().event("encerrado").data(
                        json!({"codigo_saida": enc.codigo_saida, "motivo": enc.motivo}).to_string(),
                    ));
                    return Some((
                        futures_util::stream::iter(vec![ev]),
                        (t, seq, true, presenca, vaga),
                    ));
                }
                t.ssh.esperar_novidade(seq, Duration::from_secs(20)).await;
                t.ultima_presenca
                    .store(util::agora_unix(), std::sync::atomic::Ordering::Release);
            }
        },
    )
    .flatten();
    let mut r = Sse::new(fluxo)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(20)))
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoEntrada {
    dados: Option<String>,
    dados_b64: Option<String>,
}

async fn terminal_entrada(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath((id, tid)): AxumPath<(String, String)>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    let t = terminal_meu(&est, &ch, &s.id, &tid)?;
    if !est.cabe_na_janela(&format!("entrada:{}", ch.pessoa), MAX_ENTRADAS_TERMINAL_MIN) {
        return Err(erro_codigo(
            429,
            "acesso.taxa_excedida",
            "Entrada rápida demais.",
        ));
    }
    let c: CorpoEntrada = json_corpo(&corpo)?;
    let dados: Vec<u8> = match (c.dados, c.dados_b64) {
        (Some(d), None) => d.into_bytes(),
        (None, Some(b)) => B64
            .decode(b.as_bytes())
            .map_err(|_| erro_codigo(400, "servidor.campo_invalido", "dados_b64 inválido."))?,
        _ => {
            return Err(erro_codigo(
                400,
                "servidor.campo_invalido",
                "Envie dados ou dados_b64.",
            ));
        }
    };
    if dados.len() > term_ssh::MAX_ENTRADA_BYTES {
        return Err(erro_codigo(
            413,
            "pedido.grande_demais",
            "Entrada acima de 64 KiB.",
        ));
    }
    if let Err(e) = t.ssh.entrada(&dados).await {
        return Err(erro_ssh(&srv, &est, e).await);
    }
    t.ultima_presenca
        .store(util::agora_unix(), std::sync::atomic::Ordering::Release);
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoRedimensionar {
    cols: u16,
    rows: u16,
}

async fn terminal_redimensionar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath((id, tid)): AxumPath<(String, String)>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    let t = terminal_meu(&est, &ch, &s.id, &tid)?;
    let c: CorpoRedimensionar = json_corpo(&corpo)?;
    nucleo_servidores::dominio::modelo::validar_dimensoes_terminal(c.cols, c.rows)
        .map_err(erro_recusa)?;
    if let Err(e) = t.ssh.redimensionar(c.cols, c.rows).await {
        return Err(erro_ssh(&srv, &est, e).await);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn terminal_fechar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath((id, tid)): AxumPath<(String, String)>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let idem = Idem::de(
        &cab,
        format!("/api/v1/servidores/{}/terminais/{tid}/fechar", s.id),
        &corpo,
    );
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        let vivo = travar(&est.terminais).get(&tid).cloned();
        match vivo {
            Some(t) if t.servidor_id == s.id => {
                let eh_dono = t.dono.eq_ignore_ascii_case(&ch.pessoa);
                if !eh_dono && !ch.admin() {
                    return Err(erro_codigo(
                        403,
                        "acesso.proibido",
                        "Terminal de outra pessoa.",
                    ));
                }
                let motivo = if eh_dono {
                    "manual"
                } else {
                    "encerrado_por_admin"
                };
                // Só a chamada que tirou o terminal do mapa audita; a corrida perdida
                // responde igual, sem linha nova.
                if encerrar_terminal_vivo(&srv, &est, &tid, &t, motivo).await {
                    auditar(
                        &est,
                        Auditoria::nova(&s.id, &ch.pessoa, "terminal_fechar").alvo(&tid),
                    )
                    .await;
                }
            }
            _ => {
                let reg = est.repo.obter_terminal(&tid).await.map_err(erro_recusa)?;
                match reg {
                    Some(r)
                        if r.servidor_id == s.id
                            && (r.dono_pessoa.eq_ignore_ascii_case(&ch.pessoa) || ch.admin()) =>
                    {
                        // Registro órfão ainda `ativo` (o serviço reiniciou): encerra e audita só
                        // quem fez a transição (`UPDATE ... WHERE estado = 'ativo'`; de duas
                        // chamadas simultâneas, uma vê `true`). Já encerrado: responde igual.
                        let mudou = r.estado == EstadoTerminal::Ativo
                            && est
                                .repo
                                .encerrar_terminal_se_ativo(
                                    &tid,
                                    None,
                                    "manual",
                                    util::agora_unix(),
                                )
                                .await
                                .map_err(erro_recusa)?;
                        if mudou {
                            auditar(
                                &est,
                                Auditoria::nova(&s.id, &ch.pessoa, "terminal_fechar").alvo(&tid),
                            )
                            .await;
                        }
                    }
                    _ => {
                        return Err(erro_codigo(
                            404,
                            "servidor.terminal_nao_encontrado",
                            "Terminal não encontrado.",
                        ));
                    }
                }
            }
        }
        let v = json!({"ok": true, "terminal_id": tid, "encerrado": true});
        Ok(resposta(StatusCode::OK, v))
    })
    .await
}

// ------------------------------------------------------------------ arquivos (`C13-20`)

#[derive(Debug, Default, Deserialize)]
struct QueryArquivos {
    caminho: Option<String>,
    limite: Option<usize>,
    cursor: Option<usize>,
    sobrescrever: Option<String>,
    /// `ver=1` no `baixar`: quem pede é o visualizador (tipo conferido por assinatura).
    ver: Option<String>,
}

fn caminho_de(q: &QueryArquivos, s: &ServidorSsh) -> String {
    q.caminho
        .clone()
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| s.pasta_padrao.clone())
}

async fn abrir_sftp(
    srv: &Srv,
    est: &EstadoServidores,
    s: &ServidorSsh,
    pastas: Vec<String>,
) -> Result<ClienteSftp, ErroApi> {
    let emp = emprestar(srv, est, s).await?;
    match ClienteSftp::abrir(emp, pastas).await {
        Ok(c) => Ok(c),
        Err(e) => Err(erro_ssh(srv, est, e).await),
    }
}

fn redacao_json(r: &ResultadoRedacao) -> Value {
    json!({"truncado": r.truncado, "bytes_totais": r.bytes_totais, "mascarado": r.mascarado,
           "anomalia_unicode": r.anomalia_unicode,
           "sinais_texto": r.sinais_texto.iter().map(|x| json!({"codigo_hex": x.codigo_hex,
               "categoria": x.categoria, "offset_char": x.offset_char})).collect::<Vec<_>>()})
}

async fn arquivos_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<QueryArquivos>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let caminho = caminho_de(&q, &s);
    let sftp = abrir_sftp(&srv, &est, &s, s.pastas_permitidas.clone()).await?;
    let r = sftp
        .listar(
            &caminho,
            q.cursor.unwrap_or(0),
            q.limite.unwrap_or(500).clamp(1, 500),
        )
        .await;
    sftp.fechar(Duration::from_secs(2)).await;
    let l = match r {
        Ok(l) => l,
        Err(e) => return Err(erro_ssh(&srv, &est, e).await),
    };
    auditar(
        &est,
        Auditoria::nova(&s.id, &ch.pessoa, "sftp_listar").alvo(&caminho),
    )
    .await;
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true, "caminho": l.caminho, "itens": l.itens, "proximo_cursor": l.proximo_cursor}),
    ))
}

async fn arquivos_ler(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<QueryArquivos>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let caminho = caminho_de(&q, &s);
    let sftp = abrir_sftp(&srv, &est, &s, s.pastas_permitidas.clone()).await?;
    let seg = segredos_redacao(&est, &ch.pessoa).await;
    let r = sftp.ler(&caminho, &seg.pares()).await;
    drop(seg);
    sftp.fechar(Duration::from_secs(2)).await;
    let l = match r {
        Ok(l) => l,
        Err(e) => return Err(erro_ssh(&srv, &est, e).await),
    };
    auditar(
        &est,
        Auditoria::nova(&s.id, &ch.pessoa, "sftp_ler")
            .alvo(&caminho)
            .bytes(l.tamanho),
    )
    .await;
    let mut v = json!({"ok": true, "caminho": l.caminho, "tamanho": l.tamanho,
                       "mime": "text/plain; charset=utf-8", "conteudo": l.conteudo.texto});
    if let (Some(o), Some(extra)) = (v.as_object_mut(), redacao_json(&l.conteudo).as_object()) {
        for (k, x) in extra {
            o.insert(k.clone(), x.clone());
        }
    }
    Ok(resposta(StatusCode::OK, v))
}

fn nome_anexo(caminho: &str) -> String {
    let base = caminho.rsplit('/').next().unwrap_or("arquivo");
    let limpo: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(128)
        .collect();
    if limpo.is_empty() || limpo.chars().all(|c| c == '.') {
        "arquivo".to_owned()
    } else {
        limpo
    }
}

/// Corpo HTTP em fluxo a partir da ponta de leitura de um `duplex`: quando a tarefa que escreve
/// avisa que falhou no meio, o corpo termina com erro (conexão abortada), nunca parece completo.
fn corpo_do_duplex(
    leitura: tokio::io::DuplexStream,
    aviso_rx: tokio::sync::oneshot::Receiver<bool>,
) -> Body {
    let fluxo = futures_util::stream::unfold(
        (Some(leitura), Some(aviso_rx)),
        |(leitor, aviso)| async move {
            let mut leitor = leitor?;
            let mut buf = vec![0u8; 64 * 1024];
            match leitor.read(&mut buf).await {
                Ok(0) => {
                    // Fim: se o `baixar` falhou no meio, o corpo termina com erro (conexão
                    // abortada) em vez de parecer completo.
                    let ok = match aviso {
                        Some(rx) => rx.await.unwrap_or(false),
                        None => true,
                    };
                    if ok {
                        None
                    } else {
                        Some((
                            Err(std::io::Error::other("download interrompido")),
                            (None, None),
                        ))
                    }
                }
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok(Bytes::from(buf)), (Some(leitor), aviso)))
                }
                Err(e) => Some((Err(e), (None, None))),
            }
        },
    );
    Body::from_stream(fluxo)
}

/// Teto de faixas remotas simultâneas da mesma pessoa no mesmo servidor.
const TETO_FAIXAS_SFTP_PESSOA: usize = 2;
/// Teto de faixas remotas simultâneas num servidor (o SSH aguenta 8 canais por conexão; o
/// terminal, os comandos e a árvore de arquivos ficam com o resto).
const TETO_FAIXAS_SFTP_SERVIDOR: usize = 4;
/// Janela da auditoria de leitura por faixa: uma linha por pessoa + arquivo + versão.
const JANELA_AUDITORIA_FAIXA: Duration = Duration::from_secs(600);
/// Teto de chaves lembradas na janela (acima disso a lembrança é descartada: audita de novo).
const MAX_CHAVES_AUDITORIA_FAIXA: usize = 4096;

/// Tipo servido numa faixa remota: só mídia que o navegador toca em `<img>`, `<video>` ou
/// `<audio>`, e só quando a extensão e a assinatura do começo do arquivo concordam. O resto
/// (inclusive SVG, HTML e PDF) sai como binário para baixar.
fn tipo_da_faixa_remota(caminho: &str, prefixo: &[u8]) -> &'static str {
    let nome = caminho.rsplit('/').next().unwrap_or("");
    let mime = crate::arquivos::mime_conteudo_seguro(nome, prefixo);
    let midia = mime.starts_with("video/")
        || mime.starts_with("audio/")
        || matches!(
            mime,
            "image/png" | "image/jpeg" | "image/webp" | "image/gif"
        );
    if midia {
        mime
    } else {
        "application/octet-stream"
    }
}

/// ETag forte da faixa remota (tamanho + data de modificação do `fstat`). Sem data não há
/// ETag: o `If-Range` nunca casa e a pessoa recebe o arquivo do começo.
fn etag_da_faixa_remota(tamanho: u64, modificado_em: Option<u64>) -> Option<String> {
    modificado_em.map(|m| format!("\"sftp-{tamanho}-{m}\""))
}

/// `true` quando esta leitura por faixa precisa de linha de auditoria: a primeira de cada
/// pessoa + servidor + arquivo + versão a cada [`JANELA_AUDITORIA_FAIXA`]. As faixas seguintes
/// do mesmo arquivo (o player pede dezenas) não repetem a linha.
fn faixa_precisa_auditar(chave: &str, agora: std::time::Instant) -> bool {
    static VISTOS: OnceLock<Mutex<HashMap<String, std::time::Instant>>> = OnceLock::new();
    let mut vistos = travar(VISTOS.get_or_init(Default::default));
    if let Some(quando) = vistos.get(chave)
        && agora.saturating_duration_since(*quando) < JANELA_AUDITORIA_FAIXA
    {
        return false;
    }
    if vistos.len() >= MAX_CHAVES_AUDITORIA_FAIXA {
        vistos.retain(|_, q| agora.saturating_duration_since(*q) < JANELA_AUDITORIA_FAIXA);
        if vistos.len() >= MAX_CHAVES_AUDITORIA_FAIXA {
            vistos.clear();
        }
    }
    vistos.insert(chave.to_owned(), agora);
    true
}

async fn arquivos_baixar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<QueryArquivos>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let caminho = caminho_de(&q, &s);
    // Com `Range` a leitura é por faixa: o SFTP lê com deslocamento, então o meio de um vídeo
    // sai sem transferir o começo, e o teto do arquivo sobe para 2 GiB (nada fica na memória).
    let faixa_pedida = cab
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        // `<img>` não manda `Range`: com `ver=1` o pedido passa pela mesma conferência de tipo
        // (extensão + assinatura), com faixa "inteira" e o teto de sempre do download inteiro.
        .or_else(|| (q.ver.as_deref() == Some("1")).then(String::new));
    if let Some(pedida) = faixa_pedida {
        use nucleo_servidores::sftp::{MAX_BAIXAR_BYTES, MAX_FAIXA_BYTES, limitar_fim_da_faixa};
        // As vagas saem antes de abrir o canal SSH e só voltam quando o fluxo termina.
        let Some(vaga_pessoa) = srv.streams_arquivos.pegar(
            &format!("sftp-faixa:p:{}:{}", ch.pessoa, s.id),
            TETO_FAIXAS_SFTP_PESSOA,
        ) else {
            return Ok(crate::arquivos::erro_429(
                "Muitas leituras deste servidor ao mesmo tempo.",
                2,
            ));
        };
        let Some(vaga_servidor) = srv
            .streams_arquivos
            .pegar(&format!("sftp-faixa:s:{}", s.id), TETO_FAIXAS_SFTP_SERVIDOR)
        else {
            return Ok(crate::arquivos::erro_429(
                "Muitas leituras deste servidor ao mesmo tempo.",
                2,
            ));
        };
        let sftp = abrir_sftp(&srv, &est, &s, s.pastas_permitidas.clone()).await?;
        let aberto = match sftp.abrir_para_faixa(&caminho).await {
            Ok(a) => a,
            Err(e) => {
                sftp.fechar(Duration::from_secs(2)).await;
                return Err(erro_ssh(&srv, &est, e).await);
            }
        };
        let total = aberto.tamanho;
        let etag = etag_da_faixa_remota(total, aberto.modificado_em);
        let tipo = tipo_da_faixa_remota(&aberto.caminho, &aberto.prefixo);
        let cabecalhos_comuns = |h: &mut HeaderMap| {
            h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CSP_CONTEUDO),
            );
            if let Some(v) = etag.as_deref().and_then(|e| HeaderValue::from_str(e).ok()) {
                h.insert(header::ETAG, v);
            }
        };
        if let Some(e) = etag.as_deref()
            && crate::arquivos::casa_if_none_match(&cab, e)
        {
            aberto.fechar().await;
            sftp.fechar(Duration::from_secs(2)).await;
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            cabecalhos_comuns(r.headers_mut());
            return Ok(r);
        }
        let vale_a_faixa = crate::arquivos::if_range_permite(&cab, etag.as_deref().unwrap_or(""));
        let analisada = if vale_a_faixa {
            crate::arquivos::analisar_range(&pedida, total)
        } else {
            crate::arquivos::FaixaResultado::Ignorar
        };
        let (status, inicio, tamanho, teto, content_range) = match analisada {
            crate::arquivos::FaixaResultado::Insatisfazivel => {
                aberto.fechar().await;
                sftp.fechar(Duration::from_secs(2)).await;
                let mut r = erro_codigo(
                    416,
                    "recurso.faixa_invalida",
                    "Faixa pedida fora do tamanho do arquivo.",
                )
                .into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    r.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return Ok(r);
            }
            crate::arquivos::FaixaResultado::Parcial { ini, fim } => {
                // Teto por pedido: a faixa servida nunca passa de 8 MiB, peça o que pedir.
                let fim = limitar_fim_da_faixa(ini, fim);
                (
                    StatusCode::PARTIAL_CONTENT,
                    ini,
                    fim - ini + 1,
                    MAX_FAIXA_BYTES,
                    Some(format!("bytes {ini}-{fim}/{total}")),
                )
            }
            crate::arquivos::FaixaResultado::Ignorar => {
                // `Range` que não vale (malformado ou `If-Range` vencido): arquivo inteiro,
                // com o teto de sempre do download inteiro.
                if total > MAX_BAIXAR_BYTES {
                    aberto.fechar().await;
                    sftp.fechar(Duration::from_secs(2)).await;
                    return Err(erro_codigo(
                        413,
                        "servidor.sftp_arquivo_grande",
                        "Arquivo acima de 100 MiB.",
                    ));
                }
                (StatusCode::OK, 0, total, MAX_BAIXAR_BYTES, None)
            }
        };
        let chave_auditoria = format!(
            "{}\n{}\n{}\n{}",
            s.id,
            ch.pessoa,
            aberto.caminho,
            etag.as_deref().unwrap_or("")
        );
        if faixa_precisa_auditar(&chave_auditoria, std::time::Instant::now()) {
            auditar(
                &est,
                Auditoria::nova(&s.id, &ch.pessoa, "sftp_baixar")
                    .alvo(&caminho)
                    .detalhe("leitura por faixa")
                    .bytes(total),
            )
            .await;
        }
        let (mut escrita, leitura) = tokio::io::duplex(64 * 1024);
        let (aviso_tx, aviso_rx) = tokio::sync::oneshot::channel::<bool>();
        tokio::spawn(async move {
            let r = aberto.copiar(inicio, tamanho, teto, &mut escrita).await;
            drop(escrita);
            sftp.fechar(Duration::from_secs(2)).await;
            let _ = aviso_tx.send(matches!(r, Ok(n) if n == tamanho));
            drop((vaga_pessoa, vaga_servidor));
        });
        let mut r = Response::new(corpo_do_duplex(leitura, aviso_rx));
        *r.status_mut() = status;
        let h = r.headers_mut();
        cabecalhos_comuns(h);
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(tipo));
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(tamanho));
        if let Some(v) = content_range.and_then(|c| HeaderValue::from_str(&c).ok()) {
            h.insert(header::CONTENT_RANGE, v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!(
            "attachment; filename=\"{}\"",
            nome_anexo(&caminho)
        )) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
        return Ok(r);
    }
    let sftp = abrir_sftp(&srv, &est, &s, s.pastas_permitidas.clone()).await?;
    // Recusas de caminho, tipo e tamanho saem antes do primeiro byte (`stat` confinado).
    let item = match sftp.stat(&caminho).await {
        Ok(i) => i,
        Err(e) => return Err(erro_ssh(&srv, &est, e).await),
    };
    if item.tipo != TipoEntrada::Arquivo {
        return Err(erro_codigo(
            403,
            "servidor.sftp_tipo_invalido",
            "Só arquivo regular.",
        ));
    }
    // R1 `A12`: grande demais sai como `413` antes do primeiro byte, nunca 200 cortado.
    if item.tamanho > nucleo_servidores::sftp::MAX_BAIXAR_BYTES {
        return Err(erro_codigo(
            413,
            "servidor.sftp_arquivo_grande",
            "Arquivo acima de 100 MiB.",
        ));
    }
    let (mut escrita, leitura) = tokio::io::duplex(64 * 1024);
    let (aviso_tx, aviso_rx) = tokio::sync::oneshot::channel::<bool>();
    let caminho_t = caminho.clone();
    tokio::spawn(async move {
        let r = sftp.baixar(&caminho_t, &mut escrita).await;
        drop(escrita);
        sftp.fechar(Duration::from_secs(2)).await;
        let _ = aviso_tx.send(r.is_ok());
    });
    let corpo = corpo_do_duplex(leitura, aviso_rx);
    auditar(
        &est,
        Auditoria::nova(&s.id, &ch.pessoa, "sftp_baixar")
            .alvo(&caminho)
            .bytes(item.tamanho),
    )
    .await;
    let mut r = Response::new(corpo);
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename=\"{}\"",
        nome_anexo(&caminho)
    )) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_CONTEUDO),
    );
    Ok(r)
}

/// Leitor do corpo HTTP com teto e SHA-256 em streaming: passar do teto ou cair no meio vira
/// erro de leitura, e o `enviar` remove o `.orq-tmp-*` sem promover o arquivo.
struct LeitorCorpo {
    fluxo: std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, axum::Error>> + Send>>,
    atual: Bytes,
    total: u64,
    teto: u64,
    resumo: Sha256,
}

impl AsyncRead for LeitorCorpo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        while self.atual.is_empty() {
            match self.fluxo.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(b))) => {
                    self.total = self.total.saturating_add(b.len() as u64);
                    if self.total > self.teto {
                        return Poll::Ready(Err(std::io::Error::other("teto de upload")));
                    }
                    self.resumo.update(&b);
                    self.atual = b;
                }
                Poll::Ready(Some(Err(_))) => {
                    return Poll::Ready(Err(std::io::Error::other("corpo interrompido")));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = self.atual.len().min(buf.remaining());
        let pedaco = self.atual.split_to(n);
        buf.put_slice(&pedaco);
        Poll::Ready(Ok(()))
    }
}

async fn arquivos_enviar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<QueryArquivos>,
    corpo: Body,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    let Some(caminho) = q.caminho.clone().filter(|c| !c.is_empty()) else {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "caminho é obrigatório.",
        ));
    };
    let idem = Idem::obrigatoria(
        &cab,
        format!("/api/v1/servidores/{}/arquivos/enviar", s.id),
        format!("{caminho}\0{:?}", q.sobrescrever).as_bytes(),
    )?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        if eh_critico(&s) {
            // Upload binário: a prova vem só no cabeçalho (`C13-04.2`).
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                None,
                "servidor.arquivos_enviar",
                &json!({"alvo": s.id, "operacao": "servidor.arquivos_enviar", "caminho": caminho}),
            )
            .await?;
        }
        if let Some(tam) = cab
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && tam > MAX_UPLOAD_BYTES
        {
            return Err(erro_codigo(
                413,
                "servidor.sftp_muito_grande",
                mensagem_de("servidor.sftp_muito_grande"),
            ));
        }
        let sobrescrever = matches!(q.sobrescrever.as_deref(), Some("1" | "true"));
        let sftp = abrir_sftp(&srv, &est, &s, s.pastas_permitidas.clone()).await?;
        let mut leitor = LeitorCorpo {
            fluxo: Box::pin(corpo.into_data_stream()),
            atual: Bytes::new(),
            total: 0,
            teto: MAX_UPLOAD_BYTES,
            resumo: Sha256::new(),
        };
        let r = sftp.enviar(&caminho, &mut leitor, sobrescrever).await;
        sftp.fechar(Duration::from_secs(2)).await;
        let tamanho = match r {
            Ok(t) => t,
            Err(e) => {
                let estourou = leitor.total > MAX_UPLOAD_BYTES;
                let erro = erro_ssh(&srv, &est, e).await;
                auditar(
                    &est,
                    Auditoria::nova(&s.id, &ch.pessoa, "sftp_enviar")
                        .alvo(&caminho)
                        .resultado(resultado_de(&erro)),
                )
                .await;
                if estourou {
                    return Err(erro_codigo(
                        413,
                        "servidor.sftp_muito_grande",
                        mensagem_de("servidor.sftp_muito_grande"),
                    ));
                }
                return Err(erro);
            }
        };
        let sha: String = leitor
            .resumo
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "sftp_enviar")
                .alvo(&caminho)
                .bytes(tamanho)
                .nivel3(eh_critico(&s)),
        )
        .await;
        let v = json!({"ok": true, "caminho": caminho, "tamanho": tamanho, "sha256": sha});
        Ok(resposta(StatusCode::CREATED, v))
    })
    .await
}

// ------------------------------------------------------------------ tarefas (`C13-21`)

#[derive(Debug, Default, Deserialize)]
struct QueryTarefas {
    estado: Option<String>,
    limite: Option<i64>,
}

fn visao_tarefa(t: &nucleo_servidores::dominio::modelo::TarefaSsh) -> Value {
    json!({"tarefa_id": t.tarefa_id, "comando": t.comando, "autor": t.dono_pessoa,
           "conversa_id": t.conversa_id, "funcionario_id": t.funcionario_id,
           "estado": t.estado.as_str(), "iniciado_em": t.iniciado_em,
           "encerrado_em": t.encerrado_em, "codigo_saida": t.codigo_saida,
           "exigiu_aprovacao": t.exigiu_aprovacao})
}

async fn tarefas_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<QueryTarefas>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let lista = est
        .repo
        .listar_tarefas(&s.id, &ch.pessoa, ch.admin(), q.limite.unwrap_or(50))
        .await
        .map_err(erro_recusa)?;
    let v: Vec<Value> = lista
        .iter()
        .filter(|t| q.estado.as_deref().is_none_or(|e| t.estado.as_str() == e))
        .map(visao_tarefa)
        .collect();
    Ok(resposta(StatusCode::OK, json!({"ok": true, "tarefas": v})))
}

/// Linha mínima de uma tarefa (dono, diretório remoto, estado).
async fn tarefa_linha(
    est: &EstadoServidores,
    servidor_id: &str,
    tarefa_id: &str,
) -> Result<Option<(String, String, EstadoTarefa, Option<String>)>, ErroApi> {
    let r = sqlx::query(
        "SELECT dono_pessoa, remote_dir, estado, sessao_id FROM servidores_ssh_tarefas \
          WHERE tarefa_id = ?1 AND servidor_id = ?2",
    )
    .bind(tarefa_id)
    .bind(servidor_id)
    .fetch_optional(est.repo.nucleo())
    .await
    .map_err(erro_sql)?;
    let Some(r) = r else {
        return Ok(None);
    };
    let estado: String = r.try_get("estado").map_err(erro_sql)?;
    Ok(Some((
        r.try_get("dono_pessoa").map_err(erro_sql)?,
        r.try_get("remote_dir").map_err(erro_sql)?,
        EstadoTarefa::parsear(&estado).map_err(erro_recusa)?,
        r.try_get("sessao_id").ok(),
    )))
}

/// Para a tarefa (`rc` + `flock` + `starttime` conferidos na crate) e grava o estado real.
async fn parar_tarefa_comum(
    srv: &Srv,
    est: &EstadoServidores,
    s: &ServidorSsh,
    tarefa_id: &str,
    dono: &str,
    dir: &str,
) -> Result<(EstadoTarefa, Option<i32>), ErroApi> {
    let emp = emprestar(srv, est, s).await?;
    let (estado, rc) = match tarefas::parar(&emp, dir).await {
        Ok(x) => x,
        Err(e) => return Err(erro_ssh(srv, est, e).await),
    };
    drop(emp);
    let t = est
        .repo
        .atualizar_estado_tarefa(tarefa_id, estado, rc, util::agora_unix())
        .await
        .map_err(erro_recusa)?;
    emitir_tarefa(srv, est, &t, dono).await;
    Ok((estado, rc))
}

async fn emitir_tarefa(
    srv: &Srv,
    est: &EstadoServidores,
    t: &nucleo_servidores::dominio::modelo::TarefaSsh,
    dono: &str,
) {
    let ativas = est
        .repo
        .obter_servidor(&t.servidor_id)
        .await
        .ok()
        .flatten()
        .map_or(0, |x| x.tarefas_ativas_qtd);
    emitir(
        srv,
        &t.servidor_id,
        "servidor.tarefa_atualizada",
        json!({"servidor_id": t.servidor_id, "tarefa_id": t.tarefa_id, "dono_pessoa": t.dono_pessoa,
               "estado": t.estado.as_str(), "funcionario_id": t.funcionario_id, "comando": t.comando,
               "codigo_saida": t.codigo_saida, "tarefas_ativas": ativas, "atualizado_em": t.atualizado_em}),
        Some((dono, json!({"servidor_id": t.servidor_id, "tarefas_ativas": ativas}))),
    )
    .await;
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoParar {
    desafio_nivel3_id: Option<String>,
}

async fn tarefa_parar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath((id, tarefa_id)): AxumPath<(String, String)>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let idem = Idem::obrigatoria(
        &cab,
        format!("/api/v1/servidores/{}/tarefas/{tarefa_id}/parar", s.id),
        &corpo,
    )?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        let c: CorpoParar = json_corpo(&corpo)?;
        let Some((dono, dir, estado_atual, _)) = tarefa_linha(&est, &s.id, &tarefa_id).await?
        else {
            return Err(erro_codigo(
                404,
                "servidor.tarefa_nao_encontrada",
                "Tarefa não encontrada.",
            ));
        };
        if !dono.eq_ignore_ascii_case(&ch.pessoa) && !ch.admin() {
            return Err(erro_codigo(
                403,
                "acesso.proibido",
                "Tarefa de outra pessoa.",
            ));
        }
        if eh_critico(&s) {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.tarefa_parar",
                &json!({"alvo": s.id, "operacao": "servidor.tarefa_parar", "tarefa_id": tarefa_id}),
            )
            .await?;
        }
        let (estado_final, _) = if estado_atual.eh_terminal() {
            (estado_atual, None)
        } else {
            parar_tarefa_comum(&srv, &est, &s, &tarefa_id, &dono, &dir).await?
        };
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "tarefa_parar")
                .alvo(&tarefa_id)
                .nivel3(eh_critico(&s)),
        )
        .await;
        let v = json!({"ok": true, "tarefa_id": tarefa_id, "estado": estado_final.as_str()});
        Ok(resposta(StatusCode::OK, v))
    })
    .await
}

// ------------------------------------------------------------------ túneis (`C13-22`)

fn visao_tunel(t: &nucleo_servidores::dominio::modelo::TunelSsh) -> Value {
    json!({"tunel_id": t.tunel_id, "tipo_bind": t.tipo_bind.as_str(), "bind_local": t.bind_local,
           "porta_local": t.porta_local, "caminho_soquete_local": t.caminho_soquete_local,
           "host_remoto": t.host_remoto, "porta_remota": t.porta_remota, "autor": t.dono_pessoa,
           "descricao": t.descricao, "estado": t.estado.as_str(), "ttl_s": t.ttl_s,
           "criado_em": t.criado_em, "expira_em": t.expira_em})
}

async fn tuneis_listar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, false).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let l = est
        .repo
        .listar_tuneis(&s.id, &ch.pessoa, ch.admin())
        .await
        .map_err(erro_recusa)?;
    Ok(resposta(
        StatusCode::OK,
        json!({"ok": true, "tuneis": l.iter().map(visao_tunel).collect::<Vec<_>>()}),
    ))
}

/// UID e diretório privado do dono para `uds` (`C13-22.1`): em `sozinho`, o próprio processo;
/// em `base`, o `usuario_so` fixado no nó do dono (runtime `/run/user/<uid>/orq-tuneis`).
async fn destino_uds(
    srv: &Srv,
    est: &EstadoServidores,
    dono: &str,
) -> Result<(PathBuf, u32), ErroApi> {
    if est.cfg.modo_instalacao == ModoInstalacao::Sozinho {
        return Ok((
            est.cfg.pasta_tuneis_sozinho.clone(),
            rustix::process::geteuid().as_raw(),
        ));
    }
    // R1 `A14`: a fonte da verdade é a conta (`auth_contas.uid_so`, `>= 1000` pelo CHECK da
    // `049`), não o nó nem o `/etc/passwd` lido à mão.
    let uid: Option<i64> = sqlx::query_scalar(
        "SELECT uid_so FROM auth_contas \
          WHERE (lower(pessoa) = ?1 OR lower(email) = ?1) AND uid_so IS NOT NULL LIMIT 1",
    )
    .bind(dono.trim().to_ascii_lowercase())
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(erro_sql)?
    .flatten();
    let Some(uid) = uid
        .and_then(|u| u32::try_from(u).ok())
        .filter(|u| *u >= 1000)
    else {
        return Err(erro_codigo(
            501,
            "servidor.tunel_uds_indisponivel",
            "Sem usuário do sistema associado a esta pessoa para o túnel local. Use orq_servidor_executar (comando direto no servidor, com aprovação) em vez de abrir túnel.",
        ));
    };
    Ok((PathBuf::from(format!("/run/user/{uid}/orq-tuneis")), uid))
}

/// Pedido de túnel comum a HTTP e agente.
struct PedidoTunelComum<'a> {
    dono: &'a str,
    sessao_id: String,
    funcionario_id: Option<i64>,
    tipo_bind: TipoBind,
    porta_local: Option<u16>,
    host_remoto: String,
    porta_remota: u16,
    ttl_s: i64,
    descricao: String,
    eh_agente: bool,
}

async fn abrir_tunel_comum(
    srv: &Arc<Srv>,
    est: &Arc<EstadoServidores>,
    s: &ServidorSsh,
    p: PedidoTunelComum<'_>,
) -> Result<nucleo_servidores::dominio::modelo::TunelSsh, ErroApi> {
    if p.tipo_bind == TipoBind::TcpLoopback && est.cfg.modo_instalacao != ModoInstalacao::Sozinho {
        return Err(erro_codigo(
            403,
            "servidor.tunel_tcp_proibido_multiusuario",
            mensagem_de("servidor.tunel_tcp_proibido_multiusuario"),
        ));
    }
    if p.eh_agente && p.porta_local.is_some_and(|x| x != 0) {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "Agente não escolhe porta local.",
        ));
    }
    let tunel_id = novo_id("tnl_")?;
    let bind = match p.tipo_bind {
        TipoBind::Uds => {
            let (dir, uid) = destino_uds(srv, est, p.dono).await?;
            BindTunel::Uds {
                diretorio_privado: dir,
                uid_dono: uid,
            }
        }
        TipoBind::TcpLoopback => BindTunel::TcpLoopback {
            porta: p.porta_local.unwrap_or(0),
        },
    };
    let emp = emprestar(srv, est, s).await?;
    let ativo = match tuneis::abrir_tunel(
        emp,
        PedidoTunel {
            tunel_id: tunel_id.clone(),
            modo: est.cfg.modo_instalacao,
            bind,
            host_remoto: p.host_remoto.clone(),
            porta_remota: p.porta_remota,
            allowlist: s.tuneis_destinos_permitidos.clone(),
            ttl_s: p.ttl_s,
            eh_agente: p.eh_agente,
            ociosidade_fluxo: OCIOSIDADE_FLUXO,
        },
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return Err(erro_ssh(srv, est, e).await),
    };
    let input = NovoTunelInput {
        tunel_id: tunel_id.clone(),
        servidor_id: s.id.clone(),
        dono_pessoa: p.dono.to_owned(),
        funcionario_id: p.funcionario_id,
        sessao_id: p.sessao_id.clone(),
        tipo_bind: p.tipo_bind,
        bind_local: (p.tipo_bind == TipoBind::TcpLoopback).then(|| "127.0.0.1".to_owned()),
        porta_local_solicitada: p.porta_local,
        porta_local_efetiva: ativo.porta_local,
        caminho_soquete_local: ativo
            .caminho_soquete
            .as_ref()
            .map(|c| c.to_string_lossy().into_owned()),
        host_remoto: p.host_remoto,
        porta_remota: p.porta_remota,
        descricao: p.descricao,
        ttl_s: p.ttl_s,
        eh_agente: p.eh_agente,
    };
    let reg = match est
        .repo
        .criar_tunel(
            &input,
            est.cfg.modo_instalacao,
            &s.tuneis_destinos_permitidos,
            util::agora_unix(),
        )
        .await
    {
        Ok(r) => r,
        Err(r) => {
            let _ = ativo.fechar().await;
            return Err(erro_recusa(r));
        }
    };
    let (fechar_tx, mut fechar_rx) = watch::channel(false);
    let (fim_tx, fim_rx) = watch::channel(None);
    travar(&est.tuneis).insert(
        tunel_id.clone(),
        TunelVivo {
            servidor_id: s.id.clone(),
            dono: p.dono.to_owned(),
            sessao_id: p.sessao_id,
            fechar: fechar_tx,
            fim: fim_rx,
        },
    );
    let (srv2, est2, reg2) = (srv.clone(), est.clone(), reg.clone());
    let ttl = Duration::from_secs(u64::try_from(p.ttl_s).unwrap_or(60));
    tokio::spawn(async move {
        let mut ativo = ativo;
        enum Fim {
            Proprio(EstadoTunel),
            Pedido,
        }
        let fim = tokio::select! {
            e = ativo.aguardar_fim(ttl) => Fim::Proprio(e),
            _ = fechar_rx.changed() => Fim::Pedido,
        };
        let estado_final = match fim {
            Fim::Proprio(e) if !e.eh_ativo() => e,
            Fim::Proprio(_) => {
                let _ = ativo.fechar().await;
                EstadoTunel::Expirado
            }
            Fim::Pedido => {
                let _ = ativo.fechar().await;
                EstadoTunel::Encerrado
            }
        };
        travar(&est2.tuneis).remove(&reg2.tunel_id);
        let t = est2
            .repo
            .encerrar_tunel(&reg2.tunel_id, estado_final, util::agora_unix())
            .await;
        let _ = fim_tx.send(Some(estado_final));
        if let Ok(t) = t {
            emitir_tunel(&srv2, &est2, &t).await;
        }
    });
    emitir_tunel(srv, est, &reg).await;
    Ok(reg)
}

async fn emitir_tunel(
    srv: &Srv,
    est: &EstadoServidores,
    t: &nucleo_servidores::dominio::modelo::TunelSsh,
) {
    let ativos = est
        .repo
        .obter_servidor(&t.servidor_id)
        .await
        .ok()
        .flatten()
        .map_or(0, |x| x.tuneis_ativos_qtd);
    emitir(
        srv,
        &t.servidor_id,
        "servidor.tunel_atualizado",
        json!({"servidor_id": t.servidor_id, "tunel_id": t.tunel_id, "dono_pessoa": t.dono_pessoa,
               "estado": t.estado.as_str(), "tipo_bind": t.tipo_bind.as_str(), "bind_local": t.bind_local,
               "porta_local": t.porta_local, "caminho_soquete_local": t.caminho_soquete_local,
               "host_remoto": t.host_remoto, "porta_remota": t.porta_remota, "expira_em": t.expira_em,
               "tuneis_ativos": ativos, "atualizado_em": util::agora_unix()}),
        Some((&t.dono_pessoa, json!({"servidor_id": t.servidor_id, "tuneis_ativos": ativos}))),
    )
    .await;
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoTunel {
    host_remoto: String,
    porta_remota: u16,
    tipo_bind: Option<TipoBind>,
    porta_local: Option<u16>,
    ttl_s: Option<i64>,
    descricao: Option<String>,
    desafio_nivel3_id: Option<String>,
}

async fn tunel_abrir(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath(id): AxumPath<String>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, n) = servidor_visivel(&est, &ch, &id).await?;
    exigir_operar(n)?;
    let idem = Idem::obrigatoria(&cab, format!("/api/v1/servidores/{}/tuneis", s.id), &corpo)?;
    idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", || async move {
        let c: CorpoTunel = json_corpo(&corpo)?;
        if eh_critico(&s) {
            exigir_nivel3(
                &srv,
                &ch,
                &cab,
                c.desafio_nivel3_id.as_deref(),
                "servidor.tunel_abrir",
                &json!({"alvo": s.id, "operacao": "servidor.tunel_abrir",
                        "destino": format!("{}:{}", c.host_remoto, c.porta_remota)}),
            )
            .await?;
        }
        let padrao_bind = if est.cfg.modo_instalacao == ModoInstalacao::Sozinho {
            TipoBind::TcpLoopback
        } else {
            TipoBind::Uds
        };
        let t = abrir_tunel_comum(
            &srv,
            &est,
            &s,
            PedidoTunelComum {
                dono: &ch.pessoa,
                sessao_id: "http".to_owned(),
                funcionario_id: None,
                tipo_bind: c.tipo_bind.unwrap_or(padrao_bind),
                porta_local: c.porta_local,
                host_remoto: c.host_remoto,
                porta_remota: c.porta_remota,
                ttl_s: c.ttl_s.unwrap_or(900),
                descricao: c.descricao.unwrap_or_default(),
                eh_agente: false,
            },
        )
        .await?;
        auditar(
            &est,
            Auditoria::nova(&s.id, &ch.pessoa, "tunel_abrir")
                .alvo(&format!("{}:{}", t.host_remoto, t.porta_remota))
                .nivel3(eh_critico(&s)),
        )
        .await;
        let v = json!({"ok": true, "tunel": visao_tunel(&t)});
        Ok(resposta(StatusCode::CREATED, v))
    })
    .await
}

/// Pede o fecho e espera o vigia confirmar (`<= 2 s` na crate; `3 s` de folga aqui).
async fn fechar_tunel_vivo(est: &EstadoServidores, tunel_id: &str) -> Option<EstadoTunel> {
    let (tx, mut fim) = {
        let m = travar(&est.tuneis);
        let t = m.get(tunel_id)?;
        (t.fechar.clone(), t.fim.clone())
    };
    let _ = tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while fim.borrow_and_update().is_none() {
            if fim.changed().await.is_err() {
                break;
            }
        }
    })
    .await;
    *fim.borrow()
}

/// Resultado e detalhe da auditoria de `tunel_fechar` a partir do fim que a tarefa do túnel
/// confirmou (`fechar_tunel_vivo`). `None` = a tarefa não confirmou o fim dentro do prazo.
fn resultado_fechar_tunel(fim: Option<EstadoTunel>) -> (ResultadoAuditoria, &'static str) {
    match fim {
        Some(EstadoTunel::Encerrado) => (ResultadoAuditoria::Ok, "fechado"),
        Some(EstadoTunel::Expirado) => (ResultadoAuditoria::Ok, "expirou"),
        Some(EstadoTunel::Erro) => (ResultadoAuditoria::Erro, "falhou"),
        Some(EstadoTunel::Ativo | EstadoTunel::Reconectando) | None => {
            (ResultadoAuditoria::Erro, "sem_confirmacao")
        }
    }
}

async fn tunel_fechar(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    AxumPath((id, tunel_id)): AxumPath<(String, String)>,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let (s, _) = servidor_visivel(&est, &ch, &id).await?;
    let idem = Idem::de(
        &cab,
        format!("/api/v1/servidores/{}/tuneis/{tunel_id}", s.id),
        &corpo,
    );
    idem.rodar(
        Arc::clone(&srv),
        ch.pessoa.clone(),
        "DELETE",
        || async move {
            let vivo = travar(&est.tuneis)
                .get(&tunel_id)
                .filter(|t| t.servidor_id == s.id)
                .map(|t| (t.dono.clone(), t.fechar.clone()));
            // `(auditar, fim)`: `fim = None` quando a linha já estava num estado final (repetição).
            let (auditar_fim, fim): (bool, Option<Option<EstadoTunel>>) = match vivo {
                Some((d, fechar)) => {
                    if !d.eq_ignore_ascii_case(&ch.pessoa) && !ch.admin() {
                        return Err(erro_codigo(
                            403,
                            "acesso.proibido",
                            "Túnel de outra pessoa.",
                        ));
                    }
                    // `send_replace` é o CAS: só quem viu `false` pediu o fechamento. A auditoria
                    // leva o fim que a tarefa do túnel confirmou, não o pedido.
                    // Quem perdeu a corrida não audita, mas responde com o mesmo fim confirmado.
                    let primeiro = !fechar.send_replace(true);
                    let fim = fechar_tunel_vivo(&est, &tunel_id).await;
                    (primeiro, Some(fim))
                }
                None => {
                    let lista = est
                        .repo
                        .listar_tuneis(&s.id, &ch.pessoa, ch.admin())
                        .await
                        .map_err(erro_recusa)?;
                    let Some(t) = lista.iter().find(|t| t.tunel_id == tunel_id) else {
                        return Err(erro_codigo(
                            404,
                            "servidor.tunel_nao_encontrado",
                            "Túnel não encontrado.",
                        ));
                    };
                    // Órfão sem tarefa viva: só quem tirou a linha de `ativo`/`reconectando`
                    // audita (o `UPDATE` condicional decide entre chamadas simultâneas).
                    if t.estado.eh_ativo() {
                        let (_, mudou) = est
                            .repo
                            .encerrar_tunel_se_ativo(
                                &tunel_id,
                                EstadoTunel::Encerrado,
                                util::agora_unix(),
                            )
                            .await
                            .map_err(erro_recusa)?;
                        (mudou, mudou.then_some(Some(EstadoTunel::Encerrado)))
                    } else {
                        (false, None)
                    }
                }
            };
            // Auditoria só na transição de fato; a repetição responde igual, sem linha nova.
            let (resultado, detalhe) = fim.map_or(
                (ResultadoAuditoria::Ok, "ja_encerrado"),
                resultado_fechar_tunel,
            );
            if auditar_fim {
                auditar(
                    &est,
                    Auditoria::nova(&s.id, &ch.pessoa, "tunel_fechar")
                        .alvo(&tunel_id)
                        .resultado(resultado)
                        .detalhe(detalhe),
                )
                .await;
            }
            // `estado` segue `encerrado` (contrato); `resultado` é o fim real e `encerrado` só é
            // `true` com fim confirmado.
            let confirmado = matches!(detalhe, "fechado" | "expirou" | "ja_encerrado");
            let v = json!({"ok": true, "tunel_id": tunel_id, "estado": "encerrado",
                           "resultado": detalhe, "encerrado": confirmado});
            Ok(resposta(StatusCode::OK, v))
        },
    )
    .await
}

// ------------------------------------------------------------------ agentes (`C13-29`..`C13-31`)

/// Contexto de uma chamada de agente. A identidade vem da credencial da sessão (`S-27`), nunca
/// dos argumentos (o MCP já recusa `email`, `funcionario_id`, `como_pessoa` no corpo).
#[derive(Debug, Clone, Default)]
pub struct ContextoAgente {
    /// Dono humano da sessão (`auth_contas.pessoa` ou e-mail).
    pub pessoa: String,
    pub funcionario_id: Option<i64>,
    pub conversa_id: Option<i64>,
    pub sessao_id: String,
    pub turno_id: String,
    pub rotina_id: String,
    /// `tipo_ator == "servico"` (rotina agendada, `C13-31`).
    pub servico: bool,
    /// Turno/script já leu dado externo (`A4`, `C13-26.3`).
    pub contaminado: bool,
}

/// R1 `A7`: a conversa está rodando uma rotina agendada? Devolve `(rotina_id, servico)`.
/// Falha de leitura fecha para o lado mais restrito (`servico = true`, `C13-31`).
async fn rotina_da_conversa(srv: &Srv, conversa_id: i64) -> (String, bool) {
    let r: Result<Option<i64>, sqlx::Error> = sqlx::query_scalar(
        "SELECT rotina_id FROM rotinas_execucoes \
          WHERE conversa_id = ?1 AND estado = 'rodando' ORDER BY id DESC LIMIT 1",
    )
    .bind(conversa_id)
    .fetch_optional(srv.banco.pool_nucleo())
    .await;
    match r {
        Ok(Some(id)) => (id.to_string(), true),
        Ok(None) => (String::new(), false),
        Err(e) => {
            util::registrar(&format!(
                "servidores: rotina da conversa {conversa_id} ilegível: {e}"
            ));
            ("desconhecida".to_owned(), true)
        }
    }
}

/// Resposta de ferramenta: o valor e, quando trouxe dado do servidor, a fonte para o taint `A4`
/// (`servidor:<slug>`, `C13-30.2`).
#[derive(Debug, Clone)]
pub struct RespostaAgente {
    pub valor: Value,
    pub fonte: Option<String>,
}

/// Nomes canônicos das 7 ferramentas (`C13-29` + Fase 2 `servidor_gerenciar`).
pub const FERRAMENTAS_AGENTE: [&str; 7] = [
    "servidores_listar",
    "servidor_sondar",
    "servidor_executar",
    "servidor_tarefa",
    "servidor_arquivos",
    "servidor_tunel",
    "servidor_gerenciar",
];

struct ContaAgente {
    pessoa: String,
    papel: PapelConta,
}

async fn conta_agente(srv: &Srv, ctx: &ContextoAgente) -> Result<ContaAgente, ErroApi> {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT pessoa, papel, escopo_acesso, estado FROM auth_contas \
          WHERE lower(pessoa) = ?1 OR lower(email) = ?1 LIMIT 1",
    )
    .bind(ctx.pessoa.trim().to_ascii_lowercase())
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(erro_sql)?;
    match row {
        Some((_, _, escopo, _)) if escopo == "so_apps" => Err(erro_codigo(
            403,
            "acesso.somente_apps",
            "Conta só de apps não acessa servidores.",
        )),
        Some((pessoa, papel, _, estado)) if estado == "ativa" => Ok(ContaAgente {
            pessoa,
            papel: if papel == "administrador" {
                PapelConta::Administrador
            } else {
                PapelConta::Usuario
            },
        }),
        _ => Err(erro_codigo(
            403,
            "servidor.sem_permissao",
            mensagem_de("servidor.sem_permissao"),
        )),
    }
}

/// Servidor + perfil efetivo pela interseção mínima (`C13-24.2`) + pastas e negações do
/// funcionário (`nenhum` → `403 servidor.sem_permissao`, `C13-25.1`).
struct AlvoAgente {
    s: ServidorSsh,
    perfil: PerfilAcesso,
    pastas: Vec<String>,
    negados: Vec<String>,
    conta: ContaAgente,
}

async fn nivel_efetivo_agente(
    est: &EstadoServidores,
    s: &ServidorSsh,
    conta: &ContaAgente,
    funcionario_id: Option<i64>,
) -> Result<PerfilAcesso, ErroApi> {
    let mut perfil = est
        .repo
        .nivel_efetivo(
            &s.id,
            &conta.pessoa,
            conta.papel,
            EscopoAcesso::Completo,
            funcionario_id,
        )
        .await
        .map_err(erro_recusa)?;
    if servidor_acesso_livre(s)
        && perfil == PerfilAcesso::Nenhum
        && conta.papel == PapelConta::Administrador
    {
        // Se o servidor está marcado em acesso livre para agentes, concede `operar` por padrão
        // salvo quando há restrição explícita para este funcionário em `servidores_ssh_permissoes`.
        let tem_regra_explicita: bool = if let Some(fid) = funcionario_id {
            sqlx::query_scalar::<_, i64>(
                "SELECT 1 FROM servidores_ssh_permissoes WHERE servidor_id = ?1 AND funcionario_id = ?2 LIMIT 1",
            )
            .bind(&s.id)
            .bind(fid)
            .fetch_optional(est.repo.nucleo())
            .await
            .map_err(erro_sql)?
            .is_some()
        } else {
            false
        };
        if !tem_regra_explicita {
            perfil = PerfilAcesso::Operar;
        }
    }
    Ok(perfil)
}

async fn alvo_agente(
    srv: &Srv,
    est: &EstadoServidores,
    ctx: &ContextoAgente,
    args: &Value,
) -> Result<AlvoAgente, ErroApi> {
    let conta = conta_agente(srv, ctx).await?;
    let Some(sel) = args["servidor"].as_str().filter(|x| !x.is_empty()) else {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "servidor é obrigatório.",
        ));
    };
    let sem = || {
        erro_codigo(
            403,
            "servidor.sem_permissao",
            mensagem_de("servidor.sem_permissao"),
        )
    };
    let s = buscar_servidor(est, sel).await.map_err(|_| sem())?;
    let perfil = nivel_efetivo_agente(est, &s, &conta, ctx.funcionario_id).await?;
    if perfil == PerfilAcesso::Nenhum {
        return Err(sem());
    }
    let (mut pastas, mut negados) = (s.pastas_permitidas.clone(), Vec::new());
    if let Some(fid) = ctx.funcionario_id {
        let r: Option<(String, String)> = sqlx::query_as(
            "SELECT pastas_permitidas_json, comandos_negados_extra_json \
               FROM servidores_ssh_permissoes WHERE servidor_id = ?1 AND funcionario_id = ?2",
        )
        .bind(&s.id)
        .bind(fid)
        .fetch_optional(est.repo.nucleo())
        .await
        .map_err(erro_sql)?;
        if let Some((p, n)) = r {
            let pf: Vec<String> = serde_json::from_str(&p).unwrap_or_default();
            if !pf.is_empty() {
                pastas = pf;
            }
            negados = serde_json::from_str(&n).unwrap_or_default();
        }
    }
    Ok(AlvoAgente {
        s,
        perfil,
        pastas,
        negados,
        conta,
    })
}

/// Portões de mutação de agente (`C13-25.3`, `C13-26`): `None` = executa direto.
fn portoes(
    a: &AlvoAgente,
    ctx: &ContextoAgente,
    privilegiado: bool,
) -> Result<Option<(NivelAcao, Vec<String>)>, ErroApi> {
    if a.perfil < PerfilAcesso::OperarComAprovacao {
        return Err(erro_codigo(
            403,
            "servidor.somente_leitura",
            mensagem_de("servidor.somente_leitura"),
        ));
    }
    let livre_autonomo = servidor_acesso_livre(&a.s) && a.perfil == PerfilAcesso::Operar;
    let mut motivos = Vec::new();
    let mut nivel = NivelAcao::Nivel2;
    if a.perfil == PerfilAcesso::OperarComAprovacao {
        motivos.push("operar_com_aprovacao".to_owned());
    }
    if !livre_autonomo && eh_critico(&a.s) {
        motivos.push("ambiente_producao_banco".to_owned());
        nivel = NivelAcao::Nivel3;
    }
    if !livre_autonomo && privilegiado {
        motivos.push("comando_privilegiado".to_owned());
        nivel = NivelAcao::Nivel3;
    }
    if !livre_autonomo && ctx.contaminado {
        motivos.push("contaminado_a4".to_owned());
    }
    Ok(if motivos.is_empty() {
        None
    } else {
        Some((nivel, motivos))
    })
}

/// Retém a ação num pedido `S-24` e projeta o cartão `permissao.pedida` para o dono
/// (`C13-27.1`, `C13-31.3`: rotina nunca se aprova).
#[allow(clippy::too_many_arguments)]
async fn reter_s24(
    srv: &Srv,
    est: &EstadoServidores,
    ctx: &ContextoAgente,
    a: &AlvoAgente,
    operacao: OperacaoS24,
    carga: Value,
    conteudo_cru: String,
    caminhos: Vec<String>,
    nivel: NivelAcao,
    motivos: Vec<String>,
) -> Result<RespostaAgente, ErroApi> {
    let pedido_id = novo_id("sp24_")?;
    let agora = util::agora_unix();
    let vence_em = agora + TTL_PEDIDO_S24_S;
    let carga_txt = carga.to_string();
    let sha = util::sha256_hex(conteudo_cru.as_bytes());
    let resumo = est.resumo_hmac(&format!(
        "{pedido_id}\0{}\0{}\0{carga_txt}\0{sha}\0{}\0{}\0{vence_em}",
        a.s.id,
        operacao.as_str(),
        nivel.como_i64(),
        ctx.contaminado
    ))?;
    let sinais = {
        let t = conteudo_cru.clone();
        tokio::task::spawn_blocking(move || detectar_sinais_m73(&t))
            .await
            .map_err(|_| ErroApi::interno("sinais do pedido"))?
    };
    let sinais_json = serde_json::to_string(&sinais).unwrap_or_else(|_| "[]".to_owned());
    let mascarado = redigir_fora(est, &a.conta.pessoa, vec![conteudo_cru.clone()])
        .await
        .into_iter()
        .next()
        .is_none_or(|(_, m)| m);
    let tamanho = (operacao == OperacaoS24::SftpEscrever)
        .then(|| carga["conteudo"].as_str().map_or(0, str::len));
    let p = est
        .repo
        .criar_pedido_s24(
            &NovoPedidoS24Input {
                pedido_id: pedido_id.clone(),
                servidor_id: a.s.id.clone(),
                dono_sessao: a.conta.pessoa.clone(),
                sessao_id: ctx.sessao_id.clone(),
                turno_id: ctx.turno_id.clone(),
                funcionario_id: ctx.funcionario_id,
                rotina_id: ctx.rotina_id.clone(),
                operacao,
                carga_canonica_json: carga_txt,
                conteudo_cru: conteudo_cru.clone(),
                caminhos,
                conteudo_sha256: sha,
                snapshot_local_rel: String::new(),
                tamanho_payload_sftp_bytes: tamanho,
                motivos: motivos.clone(),
                nivel_acao: nivel,
                contaminado_a4: ctx.contaminado,
                resumo_hmac: resumo.clone(),
                sinais_texto_json: sinais_json,
                mascarado,
                ttl_s: TTL_PEDIDO_S24_S,
            },
            agora,
        )
        .await
        .map_err(erro_recusa)?;
    // O cartão sai com seq > o último publicado agora: é o piso do `visto_ate` (R1 `A3`).
    let seq_min = srv.banco.ultimo_seq_global().unwrap_or(0).saturating_add(1);
    {
        let mut m = travar(&est.seq_pedidos);
        m.retain(|_, (_, vence)| *vence > agora);
        m.insert(p.pedido_id.clone(), (seq_min, p.vence_em));
    }
    srv.avisar_persistido(
        "permissao.pedida",
        json!({
            "pedido": p.pedido_id, "origem": "servidor_ssh", "sessao": p.sessao_id, "turno": p.turno_id,
            "servidor_id": a.s.id, "servidor_slug": a.s.slug, "servidor_nome": a.s.nome,
            "ambiente": a.s.ambiente.as_str(), "transporte": a.s.transporte.as_str(),
            "host": a.s.host, "porta": a.s.porta, "usuario_remoto": a.s.usuario_remoto,
            "operacao": operacao.as_str(), "conteudo_cru": p.conteudo_cru, "caminhos": p.caminhos,
            "motivos": p.motivos, "nivel_acao": p.nivel_acao.como_i64(),
            "contaminado_a4": p.contaminado_a4, "resumo": resumo, "sinais_texto": sinais,
            "mascarado": p.mascarado, "vence_em": p.vence_em, "rotina_id": p.rotina_id,
        }),
        &a.conta.pessoa,
        "",
    );
    crate::i2_manutencao::cutucar_dreno(srv);
    auditar(
        est,
        Auditoria::nova(
            &a.s.id,
            &a.conta.pessoa,
            operacao_s24_para_auditoria(operacao),
        )
        .agente(ctx)
        .s24(true)
        .nivel3(nivel == NivelAcao::Nivel3)
        .alvo(&conteudo_cru)
        .resultado(ResultadoAuditoria::Negado)
        .detalhe("retido_para_aprovacao"),
    )
    .await;
    Ok(RespostaAgente {
        valor: json!({"ok": true, "pendente": true, "pedido_permissao": p.pedido_id,
                      "exigiu_s24": true, "contaminado_a4": ctx.contaminado,
                      "nivel_acao": nivel.como_i64(), "motivos": motivos,
                      "sem_limite_tempo": true, "vence_em": p.vence_em}),
        fonte: None,
    })
}

const fn operacao_s24_para_auditoria(operacao: OperacaoS24) -> &'static str {
    match operacao {
        OperacaoS24::Executar => "exec",
        OperacaoS24::TarefaIniciar => "tarefa_iniciar",
        OperacaoS24::TarefaParar => "tarefa_parar",
        OperacaoS24::SftpEscrever => "sftp_escrever",
        OperacaoS24::SftpEnviar => "sftp_enviar",
        OperacaoS24::TunelAbrir => "tunel_abrir",
        OperacaoS24::TunelFechar => "tunel_fechar",
    }
}

fn cortar_chars(texto: &str, teto: usize) -> (String, bool) {
    if texto.chars().count() <= teto {
        (texto.to_owned(), false)
    } else {
        (texto.chars().take(teto).collect(), true)
    }
}

/// Ponto de entrada das 6 ferramentas (MCP e Code Mode).
pub async fn chamar_ferramenta(
    srv: &Arc<Srv>,
    ctx: &ContextoAgente,
    nome: &str,
    args: &Value,
) -> Result<RespostaAgente, ErroApi> {
    let est = estado(srv)?;
    match nome {
        "servidores_listar" => ferramenta_listar(srv, &est, ctx, args).await,
        "servidor_sondar" => {
            let a = alvo_agente(srv, &est, ctx, args).await?;
            let v =
                sondar_comum(srv, &est, &a.s, args["forcar"].as_bool().unwrap_or(false)).await?;
            auditar(
                &est,
                Auditoria::nova(&a.s.id, &a.conta.pessoa, "sonda").agente(ctx),
            )
            .await;
            Ok(RespostaAgente {
                valor: v,
                fonte: Some(format!("servidor:{}", a.s.slug)),
            })
        }
        "servidor_executar" => ferramenta_executar(srv, &est, ctx, args).await,
        "servidor_tarefa" => ferramenta_tarefa(srv, &est, ctx, args).await,
        "servidor_arquivos" => ferramenta_arquivos(srv, &est, ctx, args).await,
        "servidor_tunel" => ferramenta_tunel(srv, &est, ctx, args).await,
        _ => Err(erro_codigo(
            404,
            "ferramenta.desconhecida",
            "Ferramenta desconhecida.",
        )),
    }
}

/// Vínculo tardio ao `Srv`: o `ServidorMcp` e o `ServicoCodeMode` nascem no `NucleoDominio`,
/// antes do `Srv`; `montar_app` preenche o vínculo (`Weak`, sem ciclo de `Arc`).
pub type VinculoSrv = Arc<OnceLock<std::sync::Weak<Srv>>>;

fn srv_do_vinculo(v: &VinculoSrv) -> Result<Arc<Srv>, Recusa> {
    v.get()
        .and_then(std::sync::Weak::upgrade)
        .ok_or_else(|| Recusa::indisponivel("Servidores SSH ainda não foram iniciados."))
}

/// `ErroApi` → `Recusa` para as portas de agente (MCP e Code Mode): o código estável vai na
/// frente da mensagem, que já é humana e sem segredo.
fn recusa_de(e: ErroApi) -> Recusa {
    Recusa::nova(e.status, format!("{}: {}", e.codigo, e.mensagem))
}

/// Executa a ferramenta administrativa `servidor_gerenciar` (compartilhada entre MCP direto e
/// `orq.servidor.gerenciar` no Code Mode): valida chamador admin local (sem MCP externo nem
/// rotina), atende `sondar_host_key` e despacha mutações via `admin_chat` (S-24 ou direto).
async fn executar_ferramenta_servidor_gerenciar(
    srv: &Srv,
    ctx: &nucleo_mcp::mcp::ContextoChamadaMcp,
    args: &Value,
) -> Result<Value, Recusa> {
    let chamador = crate::admin_chat::verificar_chamador_admin_chat(srv, ctx).await?;
    let obj = args.as_object().ok_or_else(|| {
        Recusa::entrada_invalida("Argumentos de servidor_gerenciar devem ser objeto.")
    })?;
    let acao = obj
        .get("acao")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Recusa::entrada_invalida("Campo \"acao\" obrigatório."))?;
    if acao == "sondar_host_key" {
        let alvo = obj
            .get("servidor")
            .or_else(|| obj.get("slug"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Recusa::entrada_invalida("Informe \"servidor\" (id ou slug)."))?;
        return sondar_host_key_operador(srv, alvo)
            .await
            .map_err(recusa_de);
    }
    let (titulo, previa, params_san, carga) =
        preparar_mutacao_admin_chat_servidor(srv, &chamador, acao, obj).await?;
    crate::admin_chat::despachar_mutacao_admin(
        srv,
        &chamador,
        "servidores",
        acao,
        &titulo,
        &previa,
        &params_san,
        &carga,
    )
    .await
}

/// Porta MCP das 7 ferramentas de servidor (`C13-29` + Fase 2 `servidor_gerenciar`). O servidor
/// MCP não sabe se o turno já leu dado externo, então as ferramentas operacionais entram como
/// contaminadas (`A4`, fail-closed): mutação vira pedido `S-24`; leitura segue livre.
pub struct PortaServidoresMcp {
    pub vinculo: VinculoSrv,
}

impl nucleo_mcp::mcp::PortaFerramentaMcp for PortaServidoresMcp {
    fn chamar<'a>(
        &'a self,
        nome_canonico: &'a str,
        ctx: &'a nucleo_mcp::mcp::ContextoChamadaMcp,
        args: Value,
    ) -> nucleo_mcp::mcp::FutMcp<'a, Result<String, Recusa>> {
        Box::pin(async move {
            let srv = srv_do_vinculo(&self.vinculo)?;
            if nome_canonico == "servidor_gerenciar" {
                let v = executar_ferramenta_servidor_gerenciar(&srv, ctx, &args).await?;
                return Ok(serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".to_owned()));
            }
            let (rotina_id, servico) = rotina_da_conversa(&srv, ctx.conversa_id).await;
            let actx = ContextoAgente {
                pessoa: ctx.email.trim().to_ascii_lowercase(),
                funcionario_id: (ctx.funcionario_id > 0).then_some(ctx.funcionario_id),
                conversa_id: Some(ctx.conversa_id),
                sessao_id: format!("conversa:{}", ctx.conversa_id),
                turno_id: String::new(),
                rotina_id,
                servico,
                contaminado: true,
            };
            let r = chamar_ferramenta(&srv, &actx, nome_canonico, &args)
                .await
                .map_err(recusa_de)?;
            Ok(serde_json::to_string_pretty(&r.valor).unwrap_or_else(|_| "{}".to_owned()))
        })
    }
}

static OPCOES_CODEMODE_SERVIDOR_VAZIAS: nucleo_codemode::codemode::OpcoesChamadaCodeMode =
    nucleo_codemode::codemode::OpcoesChamadaCodeMode {
        externo: None,
        ferramentas_permitidas: None,
    };

/// Despachante do módulo `orq.servidor` do Code Mode (`C13-30` + `gerenciar`). A ponte do Code
/// Mode põe `_contaminado_a4` em `args`; a fonte canônica volta em `_fonte` para `registrar_fonte`.
pub struct DespachanteServidoresCodeMode {
    pub vinculo: VinculoSrv,
}

impl nucleo_codemode::codemode::DespachanteCodeMode for DespachanteServidoresCodeMode {
    fn chamar_modulo<'a>(
        &'a self,
        pessoa: &'a nucleo_conectores::conectores::PessoaConector,
        conversa: &'a nucleo_conectores::conectores::ConversaConector,
        chamada: nucleo_codemode::codemode::ChamadaHostModulo,
    ) -> nucleo_codemode::FuturoHost<'a> {
        self.chamar_modulo_com_opcoes(pessoa, conversa, chamada, &OPCOES_CODEMODE_SERVIDOR_VAZIAS)
    }

    fn chamar_modulo_com_opcoes<'a>(
        &'a self,
        pessoa: &'a nucleo_conectores::conectores::PessoaConector,
        conversa: &'a nucleo_conectores::conectores::ConversaConector,
        chamada: nucleo_codemode::codemode::ChamadaHostModulo,
        opcoes: &'a nucleo_codemode::codemode::OpcoesChamadaCodeMode,
    ) -> nucleo_codemode::FuturoHost<'a> {
        Box::pin(async move {
            let srv = srv_do_vinculo(&self.vinculo)?;
            let mut args = chamada.args;
            // Ausente = contaminado (fail-closed).
            let contaminado = args
                .remove("_contaminado_a4")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if chamada.metodo == "gerenciar" {
                if !conversa.email.eq_ignore_ascii_case(&pessoa.email) {
                    return Err(Recusa::proibido("Esta conversa pertence a outra pessoa."));
                }
                let externo = opcoes.externo.as_ref().map(|e| {
                    let escopos = e
                        .escopos
                        .iter()
                        .filter_map(|s| nucleo_mcp::mcp::EscopoMcpExterno::parse(s).ok())
                        .collect();
                    nucleo_mcp::mcp::ContextoExternoMcp {
                        token_id: e.token_id.clone(),
                        nome_token: e.nome_token.clone(),
                        area_id: e.area_id.clone(),
                        escopos,
                    }
                });
                let ctx = nucleo_mcp::mcp::ContextoChamadaMcp {
                    email: pessoa.email.clone(),
                    nome: pessoa.nome.clone(),
                    usuario: String::new(),
                    conversa_id: conversa.id,
                    funcionario_id: conversa.funcionario_id.unwrap_or(0),
                    externo,
                    ferramentas_permitidas: opcoes.ferramentas_permitidas.clone(),
                };
                let eh_sonda_hk = args
                    .get("acao")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    == Some("sondar_host_key");
                let mut valor =
                    executar_ferramenta_servidor_gerenciar(&srv, &ctx, &Value::Object(args))
                        .await?;
                if eh_sonda_hk
                    && let Some(slug) = valor
                        .get("slug")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                    && let Some(obj) = valor.as_object_mut()
                {
                    obj.insert("_fonte".to_owned(), Value::String(format!("servidor:{slug}")));
                }
                return Ok(valor);
            }
            let nome = match chamada.metodo.as_str() {
                "listar" => "servidores_listar",
                "sondar" => "servidor_sondar",
                "executar" => "servidor_executar",
                "tarefa" => "servidor_tarefa",
                "arquivos" => "servidor_arquivos",
                "tunel" => "servidor_tunel",
                outro => {
                    return Err(Recusa::nao_encontrado(format!(
                        "Método desconhecido em orq.servidor: {outro}"
                    )));
                }
            };
            let (rotina_id, servico) = rotina_da_conversa(&srv, conversa.id).await;
            let actx = ContextoAgente {
                pessoa: pessoa.email.trim().to_ascii_lowercase(),
                funcionario_id: conversa.funcionario_id.filter(|f| *f > 0),
                conversa_id: Some(conversa.id),
                // Mesma sessão nas duas portas (MCP e Code Mode): o dono do pedido `S-24` é a
                // conversa, não o processo da CLI.
                sessao_id: format!("conversa:{}", conversa.id),
                turno_id: String::new(),
                rotina_id,
                servico,
                contaminado,
            };
            let r = chamar_ferramenta(&srv, &actx, nome, &Value::Object(args))
                .await
                .map_err(recusa_de)?;
            let mut valor = r.valor;
            if let (Some(fonte), Some(obj)) = (r.fonte, valor.as_object_mut()) {
                obj.insert("_fonte".to_owned(), Value::String(fonte));
            }
            Ok(valor)
        })
    }
}

async fn ferramenta_listar(
    srv: &Srv,
    est: &EstadoServidores,
    ctx: &ContextoAgente,
    args: &Value,
) -> Result<RespostaAgente, ErroApi> {
    let conta = conta_agente(srv, ctx).await?;
    let filtro = FiltroPainel {
        ambiente: args["ambiente"].as_str().map(str::to_owned),
        estado: args["estado"].as_str().map(str::to_owned),
        categoria: None,
        busca: args["busca"].as_str().map(str::to_owned),
    };
    let mut out = Vec::new();
    for s in est.repo.listar_servidores().await.map_err(erro_recusa)? {
        let n = nivel_efetivo_agente(est, &s, &conta, ctx.funcionario_id).await?;
        if n == PerfilAcesso::Nenhum || !filtro.aceita(&s) {
            continue;
        }
        out.push(
            json!({"id": s.id, "slug": s.slug, "nome": s.nome, "ambiente": s.ambiente.as_str(),
            "estado_conexao": s.estado_conexao.as_str(), "transporte": s.transporte.as_str(),
            "usuario_remoto": s.usuario_remoto, "usuario_restrito_ro": s.usuario_restrito_ro,
            "acesso_livre_agentes": servidor_acesso_livre(&s),
            "nivel_efetivo": n.as_str(), "tags": s.tags, "rtt_ms": s.ultimo_rtt_ms,
            "verificado_em": s.ultima_sonda_em}),
        );
    }
    Ok(RespostaAgente {
        valor: json!({"servidores": out}),
        fonte: None,
    })
}

/// R1 `A5`: o `cwd` passa pelo mesmo validador dos caminhos de leitura (pastas permitidas e
/// lista sensível) e, quando o comando sairia pelo atalho de só-leitura, cada argumento
/// relativo é resolvido contra o `cwd` e conferido também (`cwd=/etc` + `cat shadow`), inclusive o
/// valor colado de uma opção (`--file=shadow`).
fn conferir_cwd(comando: &str, cwd: Option<&str>, pastas: &[String]) -> Result<(), ErroApi> {
    let Some(d) = cwd else {
        return Ok(());
    };
    let recusa = |msg: &str| erro_codigo(403, "servidor.somente_leitura", msg);
    if !d.starts_with('/') || validar_caminho_leitura_comando(d, pastas).is_err() {
        return Err(recusa("cwd fora das pastas permitidas ou sensível."));
    }
    let Ok(estagios) = validar_comando_somente_leitura(comando, pastas) else {
        return Ok(());
    };
    for e in &estagios {
        for arg in &e.args {
            // R2: opção com valor colado (`--file=x`) tem o valor conferido como caminho, relativo
            // ao `cwd` ou absoluto; opção sem `=` segue sem conferência (não é caminho).
            let valor = match arg.strip_prefix('-') {
                Some(op) => match op.split_once('=') {
                    Some((_, v)) if !v.is_empty() => v,
                    _ => continue,
                },
                None if arg.starts_with('/') => continue,
                None => arg.as_str(),
            };
            let junto = if valor.starts_with('/') {
                normalizar_caminho_posix(valor)
            } else {
                normalizar_caminho_posix(&format!("{}/{valor}", d.trim_end_matches('/')))
            };
            if validar_caminho_leitura_comando(&junto, pastas).is_err() {
                return Err(recusa(
                    "Argumento relativo ao cwd cai em caminho sensível ou fora das pastas; use caminho absoluto.",
                ));
            }
        }
    }
    Ok(())
}

/// Consulta as regras de filtro de revisão configuradas na empresa para operações SSH.
/// Nunca eleva `SomenteLeitura` nem sobrepõe `comandos_negados_extra` (já validados antes).
/// Comandos/caminhos do Portão 2 (`privilegiado == true`) continuam retidos, salvo se a regra
/// tiver `permitir_privilegiado == true` (gravada com Nível 3).
async fn checar_filtro_ssh(
    srv: &Srv,
    a: &AlvoAgente,
    ctx: &ContextoAgente,
    operacao: &str,
    texto: &str,
    privilegiado: bool,
) -> Option<String> {
    if a.perfil < PerfilAcesso::OperarComAprovacao {
        return None;
    }
    let cfg = carregar_config_filtros_pool(srv.banco.pool_nucleo()).await;
    if !cfg
        .regras
        .iter()
        .any(|r| r.ativa && r.fluxo == EscopoFluxoFiltro::Ssh)
    {
        return None;
    }
    let alvos = [a.s.id.as_str(), a.s.slug.as_str()];
    let res = avaliar_filtro(
        &cfg.regras,
        &EntradaAvaliacaoFiltro {
            fluxo: EscopoFluxoFiltro::Ssh,
            operacao,
            alvos: &alvos,
            funcionario_id: ctx.funcionario_id,
            texto,
            privilegiado,
            fora_da_pasta: false,
        },
    );
    res.regra.filter(|_| res.dispensado).map(|r| r.id)
}

async fn ferramenta_executar(
    srv: &Srv,
    est: &EstadoServidores,
    ctx: &ContextoAgente,
    args: &Value,
) -> Result<RespostaAgente, ErroApi> {
    let a = alvo_agente(srv, est, ctx, args).await?;
    let Some(comando) = args["comando"].as_str().filter(|c| !c.trim().is_empty()) else {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "comando é obrigatório.",
        ));
    };
    let timeout = args["timeout_s"].as_u64().unwrap_or(120);
    if !(1..=300).contains(&timeout) {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "timeout_s fora de 1..=300.",
        ));
    }
    let cwd = args["cwd"].as_str().filter(|c| !c.is_empty());
    conferir_cwd(comando, cwd, &a.pastas)?;
    let c = classificar_operacao_comando(
        comando,
        a.s.ambiente,
        a.perfil,
        ctx.contaminado,
        &a.pastas,
        &a.negados,
    )
    .map_err(erro_recusa)?;
    let mut detalhe_dispensa: Option<String> = None;
    if c.exige_s24 {
        let livre_autonomo = servidor_acesso_livre(&a.s) && a.perfil == PerfilAcesso::Operar;
        if livre_autonomo {
            detalhe_dispensa = Some("acesso_livre_agentes".to_owned());
        } else {
            let privilegiado = c.motivos.iter().any(|m| m == "comando_privilegiado");
            if let Some(regra_id) =
                checar_filtro_ssh(srv, &a, ctx, "executar", comando, privilegiado).await
            {
                detalhe_dispensa = Some(format!("filtro_revisao:{regra_id}"));
            } else {
                let nivel = c.nivel_acao.unwrap_or(NivelAcao::Nivel2);
                let carga = json!({"operacao": "executar", "servidor_id": a.s.id, "comando": comando,
                                   "cwd": cwd, "timeout_s": timeout, "funcionario_id": ctx.funcionario_id});
                return reter_s24(
                    srv,
                    est,
                    ctx,
                    &a,
                    OperacaoS24::Executar,
                    carga,
                    comando.to_owned(),
                    cwd.map(|x| vec![x.to_owned()]).unwrap_or_default(),
                    nivel,
                    c.motivos,
                )
                .await;
            }
        }
    }
    let somente_leitura = a.perfil == PerfilAcesso::SomenteLeitura;
    if somente_leitura && cwd.is_some() {
        return Err(erro_codigo(
            403,
            "servidor.somente_leitura",
            "cwd não é aceito em somente leitura.",
        ));
    }
    let v = executar_direto(
        srv,
        est,
        &a.conta.pessoa,
        &a.s,
        &a.pastas,
        comando,
        cwd,
        timeout,
        somente_leitura,
    )
    .await;
    let aud = Auditoria::nova(&a.s.id, &a.conta.pessoa, "exec")
        .agente(ctx)
        .alvo(comando);
    match v {
        Ok((v, ms)) => {
            let aud = match detalhe_dispensa.as_deref() {
                Some(d) => aud.duracao(ms).detalhe(d),
                None => aud.duracao(ms),
            };
            auditar(est, aud).await;
            Ok(RespostaAgente {
                valor: v,
                fonte: Some(format!("servidor:{}", a.s.slug)),
            })
        }
        Err(e) => {
            auditar(est, aud.resultado(resultado_de(&e)).detalhe(&e.codigo)).await;
            Err(e)
        }
    }
}

/// `exec` comum (direto ou depois do `S-24`): redigido antes do corte e cercado (`C13-23`).
#[allow(clippy::too_many_arguments)]
async fn executar_direto(
    srv: &Srv,
    est: &EstadoServidores,
    pessoa: &str,
    s: &ServidorSsh,
    pastas: &[String],
    comando: &str,
    cwd: Option<&str>,
    timeout_s: u64,
    somente_leitura: bool,
) -> Result<(Value, u64), ErroApi> {
    let real = match cwd {
        Some(d) => {
            nucleo_servidores::dominio::modelo::validar_pasta_absoluta(d).map_err(erro_recusa)?;
            format!("cd -- {} && {comando}", term_ssh::citar_posix(d))
        }
        None => comando.to_owned(),
    };
    let opcoes = OpcoesExec {
        prazo: Duration::from_secs(timeout_s),
        segredos: segredos_redacao(est, pessoa).await.pares_donos(),
        ..OpcoesExec::default()
    };
    let emp = emprestar(srv, est, s).await?;
    let r = if somente_leitura {
        execucao::executar_somente_leitura(&emp, &real, pastas, &opcoes).await
    } else {
        execucao::executar(&emp, &real, &opcoes).await
    };
    drop(emp);
    let r = match r {
        Ok(r) => r,
        Err(e) => return Err(erro_ssh(srv, est, e).await),
    };
    let (saida, cortou) = cortar_chars(&r.para_agente(&s.slug), MAX_RETORNO_AGENTE_CHARS);
    let mut sinais: Vec<Value> = Vec::new();
    for x in r
        .stdout
        .sinais_texto
        .iter()
        .chain(r.stderr.sinais_texto.iter())
    {
        sinais.push(json!({"codigo_hex": x.codigo_hex, "categoria": x.categoria, "offset_char": x.offset_char}));
    }
    Ok((
        json!({"ok": true, "codigo_saida": r.codigo_saida, "sinal": r.sinal, "duracao_ms": r.duracao_ms,
               "truncado": cortou || r.stdout.truncado || r.stderr.truncado,
               "bytes_totais": r.stdout.bytes_totais + r.stderr.bytes_totais,
               "saida_cercada": saida, "sinais_texto": sinais}),
        r.duracao_ms,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn iniciar_tarefa_direto(
    srv: &Srv,
    est: &EstadoServidores,
    s: &ServidorSsh,
    dono: &str,
    ctx: &ContextoAgente,
    comando: &str,
    cwd: Option<&str>,
    exigiu_aprovacao: bool,
) -> Result<Value, ErroApi> {
    let s_atual = buscar_servidor(est, &s.id).await?;
    let global = est
        .repo
        .obter_contadores()
        .await
        .map_err(erro_recusa)?
        .tarefas_ativas;
    if s_atual.tarefas_ativas_qtd >= MAX_TAREFAS_SERVIDOR || global >= MAX_TAREFAS_GLOBAL {
        return Err(erro_codigo(
            429,
            "servidor.limite_tarefas",
            mensagem_de("servidor.limite_tarefas"),
        ));
    }
    let tid = novo_id("stf_")?;
    let seg = segredos_redacao(est, dono).await;
    let emp = emprestar(srv, est, s).await?;
    let ini = match tarefas::iniciar(&emp, &tid, comando, cwd).await {
        Ok(i) => i,
        Err(e) => return Err(erro_ssh(srv, est, e).await),
    };
    let dir_remoto = ini.diretorio_remoto.clone();
    let criada = est
        .repo
        .criar_tarefa(
            &NovaTarefaInput {
                tarefa_id: tid.clone(),
                servidor_id: s.id.clone(),
                dono_pessoa: dono.to_owned(),
                funcionario_id: ctx.funcionario_id,
                conversa_id: ctx.conversa_id,
                sessao_id: ctx.sessao_id.clone(),
                comando_real: comando.to_owned(),
                remote_dir: ini.diretorio_remoto,
                remote_pgid: None,
                remote_starttime: String::new(),
                exigiu_aprovacao,
            },
            &seg.pares(),
            util::agora_unix(),
        )
        .await;
    // R1 `A4`: se o registro falha (teto do gatilho numa corrida, erro de banco), o processo
    // remoto não pode ficar órfão: para já, com o mesmo empréstimo.
    let t = match criada {
        Ok(t) => t,
        Err(r) => {
            if let Err(e) = tarefas::parar(&emp, &dir_remoto).await {
                util::registrar(&format!(
                    "servidores: tarefa {tid} sem registro e sem parar: {e:?}"
                ));
            }
            return Err(erro_recusa(r));
        }
    };
    drop(emp);
    drop(seg);
    emitir_tarefa(srv, est, &t, dono).await;
    Ok(json!({"ok": true, "tarefa_id": t.tarefa_id, "estado": t.estado.as_str()}))
}

async fn ferramenta_tarefa(
    srv: &Srv,
    est: &EstadoServidores,
    ctx: &ContextoAgente,
    args: &Value,
) -> Result<RespostaAgente, ErroApi> {
    let a = alvo_agente(srv, est, ctx, args).await?;
    let admin = a.conta.papel == PapelConta::Administrador;
    let sem_fonte = |v: Value| RespostaAgente {
        valor: v,
        fonte: None,
    };
    match args["acao"].as_str().unwrap_or("") {
        "listar" => {
            let l = est
                .repo
                .listar_tarefas(&a.s.id, &a.conta.pessoa, admin, 50)
                .await
                .map_err(erro_recusa)?;
            Ok(sem_fonte(
                json!({"tarefas": l.iter().map(visao_tarefa).collect::<Vec<_>>()}),
            ))
        }
        "ver" => {
            let tid = args["tarefa_id"].as_str().unwrap_or("");
            let Some((dono, dir, _, _)) = tarefa_linha(est, &a.s.id, tid).await? else {
                return Err(erro_codigo(
                    404,
                    "servidor.tarefa_nao_encontrada",
                    "Tarefa não encontrada.",
                ));
            };
            if !dono.eq_ignore_ascii_case(&a.conta.pessoa) && !admin {
                return Err(erro_codigo(
                    403,
                    "servidor.sem_permissao",
                    "Tarefa de outra pessoa.",
                ));
            }
            let seg = segredos_redacao(est, &a.conta.pessoa).await;
            let emp = emprestar(srv, est, &a.s).await?;
            let v = match tarefas::ver(&emp, &dir, &seg.pares()).await {
                Ok(v) => v,
                Err(e) => return Err(erro_ssh(srv, est, e).await),
            };
            drop(emp);
            if let Ok(t) = est
                .repo
                .atualizar_estado_tarefa(tid, v.estado, v.codigo_saida, util::agora_unix())
                .await
            {
                emitir_tarefa(srv, est, &t, &dono).await;
            }
            let mut saida = cercar_saida_servidor(&a.s.slug, "tarefa.stdout", &v.stdout.texto);
            if !v.stderr.texto.is_empty() {
                saida.push('\n');
                saida.push_str(&cercar_saida_servidor(
                    &a.s.slug,
                    "tarefa.stderr",
                    &v.stderr.texto,
                ));
            }
            let teto = args["limite_bytes"]
                .as_u64()
                .map_or(MAX_RETORNO_AGENTE_CHARS, |x| {
                    usize::try_from(x.clamp(1, 65_536))
                        .unwrap_or(65_536)
                        .min(MAX_RETORNO_AGENTE_CHARS)
                });
            let (saida, cortou) = cortar_chars(&saida, teto);
            auditar(
                est,
                Auditoria::nova(&a.s.id, &a.conta.pessoa, "tarefa_ver")
                    .agente(ctx)
                    .alvo(tid),
            )
            .await;
            Ok(RespostaAgente {
                valor: json!({"tarefa_id": tid, "estado": v.estado.as_str(), "codigo_saida": v.codigo_saida,
                              "saida_cercada": saida, "truncado": cortou}),
                fonte: Some(format!("servidor:{}", a.s.slug)),
            })
        }
        "iniciar" => {
            let Some(comando) = args["comando"].as_str().filter(|c| !c.trim().is_empty()) else {
                return Err(erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "comando é obrigatório.",
                ));
            };
            let cwd = args["cwd"].as_str().filter(|c| !c.is_empty());
            conferir_cwd(comando, cwd, &a.pastas)?;
            let c = classificar_operacao_comando(
                comando,
                a.s.ambiente,
                a.perfil,
                ctx.contaminado,
                &a.pastas,
                &a.negados,
            )
            .map_err(erro_recusa)?;
            let privilegiado = c.motivos.iter().any(|m| m == "comando_privilegiado");
            let portao = portoes(&a, ctx, privilegiado)?;
            let mut detalhe_dispensa: Option<String> = None;
            if let Some((nivel, motivos)) = portao {
                if let Some(regra_id) =
                    checar_filtro_ssh(srv, &a, ctx, "tarefa_iniciar", comando, privilegiado).await
                {
                    detalhe_dispensa = Some(format!("filtro_revisao:{regra_id}"));
                } else {
                    let nivel = c.nivel_acao.map_or(nivel, |n| n.max(nivel));
                    let carga = json!({"operacao": "tarefa_iniciar", "servidor_id": a.s.id, "comando": comando,
                                       "cwd": cwd, "funcionario_id": ctx.funcionario_id});
                    return reter_s24(
                        srv,
                        est,
                        ctx,
                        &a,
                        OperacaoS24::TarefaIniciar,
                        carga,
                        comando.to_owned(),
                        cwd.map(|x| vec![x.to_owned()]).unwrap_or_default(),
                        nivel,
                        motivos,
                    )
                    .await;
                }
            }
            let pessoa = a.conta.pessoa.clone();
            let v =
                iniciar_tarefa_direto(srv, est, &a.s, &pessoa, ctx, comando, cwd, false).await?;
            let aud = Auditoria::nova(&a.s.id, &pessoa, "tarefa_iniciar")
                .agente(ctx)
                .alvo(comando);
            let aud = match detalhe_dispensa.as_deref() {
                Some(d) => aud.detalhe(d),
                None => aud,
            };
            auditar(est, aud).await;
            Ok(sem_fonte(v))
        }
        "parar" => {
            let tid = args["tarefa_id"].as_str().unwrap_or("").to_owned();
            let Some((dono, dir, estado_atual, sessao)) = tarefa_linha(est, &a.s.id, &tid).await?
            else {
                return Err(erro_codigo(
                    404,
                    "servidor.tarefa_nao_encontrada",
                    "Tarefa não encontrada.",
                ));
            };
            if !dono.eq_ignore_ascii_case(&a.conta.pessoa) {
                return Err(erro_codigo(
                    403,
                    "servidor.sem_permissao",
                    "Tarefa de outra pessoa.",
                ));
            }
            if estado_atual.eh_terminal() {
                return Ok(sem_fonte(
                    json!({"tarefa_id": tid, "estado": estado_atual.as_str()}),
                ));
            }
            let alheia = sessao.as_deref() != Some(ctx.sessao_id.as_str());
            let mut portao = portoes(&a, ctx, false)?;
            if alheia {
                let (n, mut m) = portao.unwrap_or((NivelAcao::Nivel2, Vec::new()));
                m.push("recurso_alheio".to_owned());
                portao = Some((n, m));
            }
            let mut detalhe_dispensa: Option<String> = None;
            if let Some((nivel, motivos)) = portao {
                let dispensado = if !alheia {
                    checar_filtro_ssh(srv, &a, ctx, "tarefa_parar", &tid, false).await
                } else {
                    None
                };
                if let Some(regra_id) = dispensado {
                    detalhe_dispensa = Some(format!("filtro_revisao:{regra_id}"));
                } else {
                    let carga =
                        json!({"operacao": "tarefa_parar", "servidor_id": a.s.id, "tarefa_id": tid});
                    return reter_s24(
                        srv,
                        est,
                        ctx,
                        &a,
                        OperacaoS24::TarefaParar,
                        carga,
                        tid.clone(),
                        Vec::new(),
                        nivel,
                        motivos,
                    )
                    .await;
                }
            }
            let (e, rc) = parar_tarefa_comum(srv, est, &a.s, &tid, &dono, &dir).await?;
            let aud = Auditoria::nova(&a.s.id, &a.conta.pessoa, "tarefa_parar")
                .agente(ctx)
                .alvo(&tid);
            let aud = match detalhe_dispensa.as_deref() {
                Some(d) => aud.detalhe(d),
                None => aud,
            };
            auditar(est, aud).await;
            Ok(sem_fonte(
                json!({"tarefa_id": tid, "estado": e.as_str(), "codigo_saida": rc}),
            ))
        }
        _ => Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "acao: iniciar, ver, parar ou listar.",
        )),
    }
}

async fn ferramenta_arquivos(
    srv: &Srv,
    est: &EstadoServidores,
    ctx: &ContextoAgente,
    args: &Value,
) -> Result<RespostaAgente, ErroApi> {
    let a = alvo_agente(srv, est, ctx, args).await?;
    let acao = args["acao"].as_str().unwrap_or("");
    let caminho = args["caminho"].as_str().unwrap_or("").to_owned();
    if caminho.is_empty() {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "caminho é obrigatório.",
        ));
    }
    let fonte = Some(format!("servidor:{}", a.s.slug));
    match acao {
        "listar" | "stat" | "ler" => {
            let sftp = abrir_sftp(srv, est, &a.s, a.pastas.clone()).await?;
            let seg = segredos_redacao(est, &a.conta.pessoa).await;
            let r: Result<Value, ErroSsh> = match acao {
                "listar" => sftp
                    .listar(
                        &caminho,
                        args["cursor"].as_u64().and_then(|c| usize::try_from(c).ok()).unwrap_or(0),
                        500,
                    )
                    .await
                    .map(|l| json!({"caminho": l.caminho, "itens": l.itens, "proximo_cursor": l.proximo_cursor})),
                "stat" => sftp.stat(&caminho).await.map(|i| json!({"item": i})),
                _ => sftp.ler(&caminho, &seg.pares()).await.map(|l| {
                    let cercado = cercar_saida_servidor(&a.s.slug, "arquivos.ler", &l.conteudo.texto);
                    let (texto, cortou) = cortar_chars(&cercado, MAX_RETORNO_AGENTE_CHARS);
                    let mut v = json!({"caminho": l.caminho, "tamanho": l.tamanho, "conteudo_cercado": texto});
                    if let (Some(o), Some(extra)) = (v.as_object_mut(), redacao_json(&l.conteudo).as_object()) {
                        for (k, x) in extra {
                            o.insert(k.clone(), x.clone());
                        }
                        o.insert("truncado".to_owned(), json!(cortou || l.conteudo.truncado));
                    }
                    v
                }),
            };
            sftp.fechar(Duration::from_secs(2)).await;
            let v = match r {
                Ok(v) => v,
                Err(e) => return Err(erro_ssh(srv, est, e).await),
            };
            auditar(
                est,
                Auditoria::nova(&a.s.id, &a.conta.pessoa, &format!("sftp_{acao}"))
                    .agente(ctx)
                    .alvo(&caminho),
            )
            .await;
            Ok(RespostaAgente { valor: v, fonte })
        }
        "escrever" => {
            let Some(conteudo) = args["conteudo"].as_str() else {
                return Err(erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "conteudo é obrigatório.",
                ));
            };
            if conteudo.len()
                > nucleo_servidores::dominio::modelo::LIMITE_INLINE_SFTP_ESCREVER_BYTES
            {
                // Acima de 512 KiB o `S-24` exige snapshot em staging (`R2-2`), ainda sem canal aqui.
                return Err(erro_codigo(
                    413,
                    "servidor.sftp_muito_grande",
                    "Conteúdo acima de 512 KiB.",
                ));
            }
            let sobrescrever = args["sobrescrever"].as_bool().unwrap_or(false);
            let mut detalhe_dispensa: Option<String> = None;
            if let Some((nivel, motivos)) = portoes(&a, ctx, false)? {
                let sensivel = eh_caminho_sensivel_remoto(&caminho);
                if let Some(regra_id) =
                    checar_filtro_ssh(srv, &a, ctx, "sftp_escrever", &caminho, sensivel).await
                {
                    detalhe_dispensa = Some(format!("filtro_revisao:{regra_id}"));
                } else {
                    let carga = json!({"operacao": "sftp_escrever", "servidor_id": a.s.id, "caminho": caminho,
                                       "conteudo": conteudo, "sobrescrever": sobrescrever,
                                       "funcionario_id": ctx.funcionario_id});
                    return reter_s24(
                        srv,
                        est,
                        ctx,
                        &a,
                        OperacaoS24::SftpEscrever,
                        carga,
                        format!("{caminho}\n{conteudo}"),
                        vec![caminho.clone()],
                        nivel,
                        motivos,
                    )
                    .await;
                }
            }
            let n = escrever_direto(srv, est, &a.s, &a.pastas, &caminho, conteudo, sobrescrever)
                .await?;
            let aud = Auditoria::nova(&a.s.id, &a.conta.pessoa, "sftp_escrever")
                .agente(ctx)
                .alvo(&caminho)
                .bytes(n);
            let aud = match detalhe_dispensa.as_deref() {
                Some(d) => aud.detalhe(d),
                None => aud,
            };
            auditar(est, aud).await;
            Ok(RespostaAgente {
                valor: json!({"ok": true, "caminho": caminho, "tamanho": n}),
                fonte: None,
            })
        }
        "baixar" | "enviar" => Err(erro_codigo(
            501,
            "servidor.transferencia_local_indisponivel",
            "Transferência com a área local ainda não está ligada para agentes.",
        )),
        _ => Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "acao: listar, ler, escrever, baixar, enviar ou stat.",
        )),
    }
}

async fn escrever_direto(
    srv: &Srv,
    est: &EstadoServidores,
    s: &ServidorSsh,
    pastas: &[String],
    caminho: &str,
    conteudo: &str,
    sobrescrever: bool,
) -> Result<u64, ErroApi> {
    let sftp = abrir_sftp(srv, est, s, pastas.to_vec()).await?;
    let r = sftp.escrever(caminho, conteudo, sobrescrever).await;
    sftp.fechar(Duration::from_secs(2)).await;
    match r {
        Ok(n) => Ok(n),
        Err(e) => Err(erro_ssh(srv, est, e).await),
    }
}

async fn ferramenta_tunel(
    srv: &Arc<Srv>,
    est: &Arc<EstadoServidores>,
    ctx: &ContextoAgente,
    args: &Value,
) -> Result<RespostaAgente, ErroApi> {
    let a = alvo_agente(srv, est, ctx, args).await?;
    let admin = a.conta.papel == PapelConta::Administrador;
    match args["acao"].as_str().unwrap_or("") {
        "listar" => {
            let l = est
                .repo
                .listar_tuneis(&a.s.id, &a.conta.pessoa, admin)
                .await
                .map_err(erro_recusa)?;
            Ok(RespostaAgente {
                valor: json!({"tuneis": l.iter().map(visao_tunel).collect::<Vec<_>>()}),
                fonte: None,
            })
        }
        "abrir" => {
            let host = args["host_remoto"].as_str().unwrap_or("").to_owned();
            let Some(porta) = args["porta_remota"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
            else {
                return Err(erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "porta_remota inválida.",
                ));
            };
            let ttl = args["ttl_s"].as_i64().unwrap_or(900);
            let descricao = args["descricao"].as_str().unwrap_or("").to_owned();
            // `corppane-tunel-sem-uid-so-20261225`: em `modo = base`, o túnel de agente usa UDS
            // vinculado a `auth_contas.uid_so`. Conferir ANTES de reter pedido S-24 evita pedir
            // aprovação humana para um túnel fadado a falhar com `servidor.tunel_uds_indisponivel`.
            if est.cfg.modo_instalacao != ModoInstalacao::Sozinho {
                let _ = destino_uds(srv, est, &a.conta.pessoa).await?;
            }
            let mut detalhe_dispensa: Option<String> = None;
            if let Some((nivel, motivos)) = portoes(&a, ctx, false)? {
                let alvo_tunel = format!("{host}:{porta}");
                if let Some(regra_id) =
                    checar_filtro_ssh(srv, &a, ctx, "tunel_abrir", &alvo_tunel, false).await
                {
                    detalhe_dispensa = Some(format!("filtro_revisao:{regra_id}"));
                } else {
                    let carga = json!({"operacao": "tunel_abrir", "servidor_id": a.s.id, "host_remoto": host,
                                       "porta_remota": porta, "ttl_s": ttl, "descricao": descricao,
                                       "funcionario_id": ctx.funcionario_id});
                    return reter_s24(
                        srv,
                        est,
                        ctx,
                        &a,
                        OperacaoS24::TunelAbrir,
                        carga,
                        format!("{host}:{porta} ttl={ttl}"),
                        Vec::new(),
                        nivel,
                        motivos,
                    )
                    .await;
                }
            }
            let t = abrir_tunel_agente(
                srv,
                est,
                &a.s,
                &a.conta.pessoa,
                ctx,
                host,
                porta,
                ttl,
                descricao,
            )
            .await?;
            let aud = Auditoria::nova(&a.s.id, &a.conta.pessoa, "tunel_abrir")
                .agente(ctx)
                .alvo(&format!("{}:{}", t.host_remoto, t.porta_remota));
            let aud = match detalhe_dispensa.as_deref() {
                Some(d) => aud.detalhe(d),
                None => aud,
            };
            auditar(est, aud).await;
            Ok(RespostaAgente {
                valor: visao_tunel(&t),
                fonte: None,
            })
        }
        "fechar" => {
            let tid = args["tunel_id"].as_str().unwrap_or("").to_owned();
            let vivo = travar(&est.tuneis)
                .get(&tid)
                .filter(|t| t.servidor_id == a.s.id)
                .map(|t| (t.dono.clone(), t.sessao_id.clone()));
            let Some((dono, sessao)) = vivo else {
                return Err(erro_codigo(
                    404,
                    "servidor.tunel_nao_encontrado",
                    "Túnel não encontrado.",
                ));
            };
            if !dono.eq_ignore_ascii_case(&a.conta.pessoa) {
                return Err(erro_codigo(
                    403,
                    "servidor.sem_permissao",
                    "Túnel de outra pessoa.",
                ));
            }
            if sessao != ctx.sessao_id {
                let carga =
                    json!({"operacao": "tunel_fechar", "servidor_id": a.s.id, "tunel_id": tid});
                return reter_s24(
                    srv,
                    est,
                    ctx,
                    &a,
                    OperacaoS24::TunelFechar,
                    carga,
                    tid.clone(),
                    Vec::new(),
                    NivelAcao::Nivel2,
                    vec!["recurso_alheio".to_owned()],
                )
                .await;
            }
            let e = fechar_tunel_vivo(est, &tid)
                .await
                .unwrap_or(EstadoTunel::Encerrado);
            auditar(
                est,
                Auditoria::nova(&a.s.id, &a.conta.pessoa, "tunel_fechar")
                    .agente(ctx)
                    .alvo(&tid),
            )
            .await;
            Ok(RespostaAgente {
                valor: json!({"tunel_id": tid, "estado": e.as_str()}),
                fonte: None,
            })
        }
        _ => Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "acao: abrir, listar ou fechar.",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn abrir_tunel_agente(
    srv: &Arc<Srv>,
    est: &Arc<EstadoServidores>,
    s: &ServidorSsh,
    dono: &str,
    ctx: &ContextoAgente,
    host: String,
    porta: u16,
    ttl: i64,
    descricao: String,
) -> Result<nucleo_servidores::dominio::modelo::TunelSsh, ErroApi> {
    let tipo_bind = if est.cfg.modo_instalacao == ModoInstalacao::Sozinho {
        TipoBind::TcpLoopback
    } else {
        TipoBind::Uds
    };
    abrir_tunel_comum(
        srv,
        est,
        s,
        PedidoTunelComum {
            dono,
            sessao_id: ctx.sessao_id.clone(),
            funcionario_id: ctx.funcionario_id,
            tipo_bind,
            porta_local: None,
            host_remoto: host,
            porta_remota: porta,
            ttl_s: ttl,
            descricao,
            eh_agente: true,
        },
    )
    .await
}

// ------------------------------------------------------------------ `S-24` (`C13-27.3`)

/// `true` para pedidos desta fatia (o `api_v1::responder` intercepta antes do motor).
pub fn eh_pedido_s24(pedido: &str) -> bool {
    pedido.starts_with("sp24_")
}

#[derive(Debug, Deserialize)]
struct CorpoResponderS24 {
    opcao: String,
    #[serde(default)]
    resumo: String,
    visto_ate_evento_id: Option<String>,
    origem_entrada: Option<String>,
    desafio_nivel3_id: Option<String>,
    /// Quando `true` e o pedido venceu (`vence_em <= agora` ou `estado = 'expirado'`),
    /// reautoriza atomicamente a carga imutável já inspecionada pelo humano (mesmo `resumo_hmac`,
    /// `origem_entrada = "app"`, `visto_ate_evento_id` e Nível 3 quando aplicável).
    #[serde(default)]
    reemitir_se_expirado: bool,
    /// Dúvida de origem (quando decidido direto no cartão de Dúvida).
    #[serde(default)]
    duvida_id: Option<i64>,
    /// Quando `true` com `duvida_id`, responde a dúvida com o desfecho e saída redigida.
    #[serde(default)]
    responder_duvida: bool,
    /// Observação opcional digitada pela pessoa junto com a decisão na dúvida.
    #[serde(default)]
    texto_duvida: Option<String>,
}

/// Referência de uma dúvida para resolver pedidos `sp24_*` vinculados.
pub(crate) struct RefDuvidaS24 {
    pub duvida_id: i64,
    pub escreve: bool,
    pub conversa_id: i64,
    pub sessao: String,
    pub sp24_mencionados: Vec<String>,
}

fn conversa_id_de_sessao_s24(sessao_id: &str) -> Option<i64> {
    sessao_id
        .strip_prefix("conversa:")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|id| *id > 0)
}

fn rotulo_operacao_s24(op: &str) -> &'static str {
    match op {
        "executar" => "Executar comando",
        "tarefa_iniciar" => "Iniciar tarefa",
        "tarefa_parar" => "Parar tarefa",
        "sftp_escrever" => "Escrever arquivo",
        "sftp_enviar" => "Enviar arquivo",
        "tunel_abrir" => "Abrir túnel",
        "tunel_fechar" => "Fechar túnel",
        _ => "Operação SSH",
    }
}

fn ambiente_eh_critico(amb: &str) -> bool {
    matches!(amb, "producao" | "banco")
}

fn extrair_metadado_expirado(resumo_json: Option<&str>) -> (Option<String>, bool) {
    let Some(raw) = resumo_json.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, false);
    };
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return (None, false);
    };
    let reemitido = v
        .get("reemitido_para")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.starts_with("sp24_"))
        .map(ToOwned::to_owned);
    let negado = v
        .get("negado_apos_expirar")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    (reemitido, negado)
}

fn resumir_resultado_s24_para_tela(resumo_json: Option<&str>) -> Option<String> {
    let raw = resumo_json.map(str::trim).filter(|s| !s.is_empty())?;
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        let (cortado, _) = cortar_chars(raw, 2000);
        return Some(cortado);
    };
    if v.get("reemitido_para").is_some() || v.get("negado_apos_expirar").is_some() {
        return None;
    }
    if let Some(saida) = v.get("saida_cercada").and_then(Value::as_str) {
        let rc = v
            .get("codigo_saida")
            .and_then(Value::as_i64)
            .map(|c| format!("código {c}"))
            .unwrap_or_default();
        let prefixo = if rc.is_empty() {
            String::new()
        } else {
            format!("({rc})\n")
        };
        let (cortado, _) = cortar_chars(&format!("{prefixo}{saida}"), 2000);
        return Some(cortado);
    }
    if let Some(msg) = v.get("mensagem").and_then(Value::as_str) {
        let cod = v.get("codigo").and_then(Value::as_str).unwrap_or("");
        let txt = if cod.is_empty() {
            msg.to_owned()
        } else {
            format!("{cod}: {msg}")
        };
        let (cortado, _) = cortar_chars(&txt, 1000);
        return Some(cortado);
    }
    let pretty = serde_json::to_string(&v).unwrap_or_default();
    if pretty.is_empty() {
        None
    } else {
        let (cortado, _) = cortar_chars(&pretty, 1500);
        Some(cortado)
    }
}

async fn resolver_dono_s24(
    pool: &sqlx::SqlitePool,
    pessoa_casca: &str,
    email: &str,
) -> Result<Option<String>, ErroApi> {
    let p_norm = pessoa_casca.trim().to_ascii_lowercase();
    let e_norm = email.trim().to_ascii_lowercase();
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT pessoa, escopo_acesso FROM auth_contas \
          WHERE lower(pessoa) = ?1 OR lower(email) = ?1 \
             OR lower(pessoa) = ?2 OR lower(email) = ?2 \
          LIMIT 1",
    )
    .bind(&p_norm)
    .bind(&e_norm)
    .fetch_optional(pool)
    .await
    .map_err(erro_sql)?;
    Ok(match row {
        Some((p, escopo)) if escopo == "completo" => Some(p),
        _ => None,
    })
}

async fn carregar_areas_conversas_s24(
    nucleo: &crate::nucleo::NucleoDominio,
    email: &str,
    cids: &[i64],
) -> HashMap<i64, (String, String, Option<String>, String)> {
    let mut mapa = HashMap::new();
    for &cid in cids {
        if cid <= 0 || mapa.contains_key(&cid) {
            continue;
        }
        let row = sqlx::query(
            "SELECT COALESCE(NULLIF(c.area_trabalho, ''), mae.area_trabalho, '') AS area, \
                    COALESCE(c.agente, '') AS agente, c.sessao, \
                    COALESCE(c.estado, 'ativa') AS estado \
               FROM conversas c LEFT JOIN conversas mae ON mae.id = c.mae_id \
              WHERE c.id = ?1 AND c.email = ?2 LIMIT 1",
        )
        .bind(cid)
        .bind(email)
        .fetch_optional(nucleo.pool_nucleo())
        .await
        .ok()
        .flatten();
        if let Some(r) = row {
            let a_raw: String = r.try_get("area").unwrap_or_default();
            let area = if a_raw.trim().is_empty() {
                nucleo.area_casa.clone()
            } else {
                a_raw
            };
            let agente: String = r.try_get("agente").unwrap_or_default();
            let sessao: Option<String> = r.try_get("sessao").ok().flatten();
            let estado: String = r.try_get("estado").unwrap_or_else(|_| "ativa".to_owned());
            mapa.insert(cid, (area, agente, sessao, estado));
        }
    }
    mapa
}

/// Lista pedidos `sp24_*` pendentes (não vencidos) no mesmo formato de `GET /api/v1/por-ti/envios`.
pub(crate) async fn listar_envios_s24(
    nucleo: &crate::nucleo::NucleoDominio,
    pessoa_casca: &str,
    email: &str,
    aparelho_leitura: bool,
    areas: &HashMap<String, bool>,
    filtro_area: Option<&str>,
) -> Result<Vec<Value>, ErroApi> {
    let Some(dono) = resolver_dono_s24(nucleo.pool_nucleo(), pessoa_casca, email).await? else {
        return Ok(Vec::new());
    };
    let agora = util::agora_unix();
    let rows = sqlx::query(
        "SELECT p.pedido_id, p.servidor_id, p.sessao_id, p.operacao, p.conteudo_cru, \
                p.motivos_json, p.nivel_acao, p.resumo_hmac, p.criado_em, p.vence_em, \
                s.slug AS srv_slug, s.nome AS srv_nome, s.ambiente AS srv_ambiente \
           FROM servidores_ssh_pedidos_s24 p \
           JOIN servidores_ssh s ON s.id = p.servidor_id \
          WHERE p.dono_sessao = ?1 AND p.estado = 'pendente' AND p.vence_em > ?2 \
          ORDER BY p.criado_em DESC LIMIT 200",
    )
    .bind(&dono)
    .bind(agora)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(erro_sql)?;

    let cids: Vec<i64> = rows
        .iter()
        .filter_map(|r| {
            let sid: String = r.try_get("sessao_id").unwrap_or_default();
            conversa_id_de_sessao_s24(&sid)
        })
        .collect();
    let conv_info = carregar_areas_conversas_s24(nucleo, email, &cids).await;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let sessao_id: String = r.try_get("sessao_id").unwrap_or_default();
        let cid = conversa_id_de_sessao_s24(&sessao_id);
        let (area, agente, sessao_uuid, estado_conv) = cid
            .and_then(|id| conv_info.get(&id).cloned())
            .unwrap_or_else(|| {
                (
                    nucleo.area_casa.clone(),
                    String::new(),
                    None,
                    "ativa".to_owned(),
                )
            });
        if estado_conv != "ativa" {
            continue;
        }
        let Some(&escreve) = areas.get(&area) else {
            continue;
        };
        if filtro_area.is_some_and(|f| f != area) {
            continue;
        }
        let pedido_id: String = r.try_get("pedido_id").unwrap_or_default();
        let servidor_id: String = r.try_get("servidor_id").unwrap_or_default();
        let srv_slug: String = r.try_get("srv_slug").unwrap_or_default();
        let srv_nome: String = r.try_get("srv_nome").unwrap_or_default();
        let srv_amb: String = r.try_get("srv_ambiente").unwrap_or_default();
        let operacao: String = r.try_get("operacao").unwrap_or_default();
        let conteudo_cru: String = r.try_get("conteudo_cru").unwrap_or_default();
        let motivos_raw: String = r.try_get("motivos_json").unwrap_or_default();
        let motivos: Vec<String> = serde_json::from_str(&motivos_raw).unwrap_or_default();
        let nivel_raw: i64 = r.try_get("nivel_acao").unwrap_or(2);
        let nivel = if ambiente_eh_critico(&srv_amb) {
            nivel_raw.max(3)
        } else {
            nivel_raw
        };
        let resumo: String = r.try_get("resumo_hmac").unwrap_or_default();
        let criado_em: i64 = r.try_get("criado_em").unwrap_or(0);
        let vence_em: i64 = r.try_get("vence_em").unwrap_or(0);
        let destino = if srv_slug.is_empty() {
            srv_nome.clone()
        } else {
            srv_slug.clone()
        };

        out.push(json!({
            "id": pedido_id,
            "titulo": format!("{} em {destino}", rotulo_operacao_s24(&operacao)),
            "canal": "servidor_ssh",
            "destino": destino,
            "servidor_id": servidor_id,
            "servidor_slug": srv_slug,
            "servidor_nome": srv_nome,
            "ambiente": srv_amb,
            "acao": operacao,
            "operacao": operacao,
            "previa": conteudo_cru,
            "conteudo_cru": conteudo_cru,
            "motivos": motivos,
            "nivel_acao": nivel,
            "agente": agente,
            "conversa_id": cid,
            "sessao": sessao_uuid,
            "area": area,
            "criado_em": criado_em,
            "vence_em": vence_em,
            "situacao": "pendente",
            "resumo": resumo,
            "pode_responder": escreve && !aparelho_leitura,
        }));
    }
    Ok(out)
}

/// Conta pedidos `sp24_*` pendentes não vencidos por área para `GET /api/orq/por-ti/resumo`.
pub(crate) async fn contar_pendentes_s24_por_area(
    nucleo: &crate::nucleo::NucleoDominio,
    pessoa_casca: &str,
    email: &str,
) -> Result<Vec<(String, usize)>, ErroApi> {
    let Some(dono) = resolver_dono_s24(nucleo.pool_nucleo(), pessoa_casca, email).await? else {
        return Ok(Vec::new());
    };
    let agora = util::agora_unix();
    let rows = sqlx::query(
        "SELECT sessao_id FROM servidores_ssh_pedidos_s24 \
          WHERE dono_sessao = ?1 AND estado = 'pendente' AND vence_em > ?2 \
          LIMIT 200",
    )
    .bind(&dono)
    .bind(agora)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(erro_sql)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let cids: Vec<i64> = rows
        .iter()
        .filter_map(|r| {
            let sid: String = r.try_get("sessao_id").unwrap_or_default();
            conversa_id_de_sessao_s24(&sid)
        })
        .collect();
    let conv_info = carregar_areas_conversas_s24(nucleo, email, &cids).await;
    let mut por_area: HashMap<String, usize> = HashMap::new();
    for r in rows {
        let sid: String = r.try_get("sessao_id").unwrap_or_default();
        let info = conversa_id_de_sessao_s24(&sid).and_then(|cid| conv_info.get(&cid));
        if info.is_some_and(|(_, _, _, est)| est != "ativa") {
            continue;
        }
        let area = info
            .map(|(a, _, _, _)| a.clone())
            .unwrap_or_else(|| nucleo.area_casa.clone());
        *por_area.entry(area).or_insert(0) += 1;
    }
    Ok(por_area.into_iter().collect())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpoLimparPedidosS24 {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    todos: bool,
    min_idade_horas: Option<i64>,
    servidor_id: Option<String>,
    area: Option<String>,
}

/// `POST /api/v1/servidores/pedidos/limpar-antigos`: prévia (`dry_run: true`) ou limpeza em lote
/// de pedidos S-24 SSH antigos (ou todos os pendentes da própria pessoa), marcando-os como
/// `negado` com auditoria em `servidores_ssh_auditoria` — sem executar nada nos servidores.
async fn limpar_pedidos_s24_antigos(
    State(srv): State<Arc<Srv>>,
    Extension(ident): Extension<Identidade>,
    Extension(cred): Extension<Credencial>,
    cab: HeaderMap,
    corpo: Bytes,
) -> Res {
    let ch = chamador(&srv, &ident, Some(&cred), &cab, true).await?;
    let est = estado(&srv)?;
    let c: CorpoLimparPedidosS24 = json_corpo(&corpo)?;
    let min_idade_horas = if c.todos {
        0
    } else {
        c.min_idade_horas.unwrap_or(24).clamp(0, 8_760)
    };
    let servidor_filtro = c
        .servidor_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let area_filtro = c
        .area
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let executar = || async {
        let agora = util::agora_unix();
        let corte_criado_em = if c.todos {
            None
        } else {
            Some(agora.saturating_sub(min_idade_horas.saturating_mul(3_600)))
        };

        let ids_permitidos: Option<Vec<String>> = if let Some(ref area_alvo) = area_filtro {
            if let Some(nucleo) = srv.nucleo() {
                let email = nucleo
                    .areas_srv
                    .resolver_identidade_sync(&ch.pessoa)
                    .map(|i| i.email)
                    .unwrap_or_else(|_| ch.pessoa.clone());
                let rows = sqlx::query(
                    "SELECT pedido_id, sessao_id FROM servidores_ssh_pedidos_s24 \
                      WHERE lower(dono_sessao) = lower(?1) AND estado = 'pendente' AND vence_em > ?2 \
                      LIMIT 500",
                )
                .bind(&ch.pessoa)
                .bind(agora)
                .fetch_all(nucleo.pool_nucleo())
                .await
                .map_err(erro_sql)?;
                let cids: Vec<i64> = rows
                    .iter()
                    .filter_map(|r| {
                        let sid: String = r.try_get("sessao_id").unwrap_or_default();
                        conversa_id_de_sessao_s24(&sid)
                    })
                    .collect();
                let conv_info = carregar_areas_conversas_s24(nucleo, &email, &cids).await;
                let mut permitidos = Vec::new();
                for r in rows {
                    let pid: String = r.try_get("pedido_id").unwrap_or_default();
                    let sid: String = r.try_get("sessao_id").unwrap_or_default();
                    let info = conversa_id_de_sessao_s24(&sid).and_then(|cid| conv_info.get(&cid));
                    let area = info
                        .map(|(a, _, _, _)| a.as_str())
                        .unwrap_or(nucleo.area_casa.as_str());
                    if area == area_alvo.as_str() {
                        permitidos.push(pid);
                    }
                }
                Some(permitidos)
            } else {
                None
            }
        } else {
            None
        };

        let res = est
            .repo
            .limpar_pedidos_s24_antigos(
                &ch.pessoa,
                corte_criado_em,
                servidor_filtro.as_deref(),
                ids_permitidos.as_deref(),
                c.dry_run,
                agora,
            )
            .await
            .map_err(erro_recusa)?;

        let mut por_servidor = Vec::with_capacity(res.por_servidor.len());
        for (sid, qtd) in &res.por_servidor {
            let slug = buscar_servidor(&est, sid)
                .await
                .map(|s| if s.slug.is_empty() { s.nome } else { s.slug })
                .unwrap_or_else(|_| sid.clone());
            por_servidor.push(json!({
                "servidor_id": sid,
                "slug": slug,
                "quantidade": qtd,
            }));
        }

        if !c.dry_run {
            {
                let mut seq = travar(&est.seq_pedidos);
                for pid in &res.pedidos_ids {
                    seq.remove(pid);
                }
            }
            for (sid, qtd) in &res.por_servidor {
                auditar(
                    &est,
                    Auditoria::nova(sid, &ch.pessoa, "pedido_s24_decidido")
                        .s24(true)
                        .resultado(ResultadoAuditoria::Negado)
                        .detalhe(&format!(
                            "limpeza_antigos:qtd={qtd};todos={};horas={min_idade_horas}",
                            c.todos
                        )),
                )
                .await;
            }
            if res.removidos > 0 || res.expirados_saneados > 0 {
                srv.avisar(
                    "por_ti.envio",
                    json!({ "tipo": "cancelado", "id": "limpeza_ssh", "removidos": res.removidos }),
                    crate::Publico::Pessoa(ch.ator.pessoa.clone()),
                );
                crate::i2_manutencao::cutucar_dreno(&srv);
            }
        }

        Ok(resposta(
            StatusCode::OK,
            json!({
                "ok": true,
                "dry_run": c.dry_run,
                "removidos": res.removidos,
                "expirados_saneados": res.expirados_saneados,
                "total_pendentes_antes": res.total_pendentes_antes,
                "min_idade_horas": min_idade_horas,
                "todos": c.todos,
                "por_servidor": por_servidor,
            }),
        ))
    };

    if c.dry_run {
        executar().await
    } else {
        let idem = Idem::obrigatoria(
            &cab,
            "/api/v1/servidores/pedidos/limpar-antigos".to_owned(),
            &corpo,
        )?;
        idem.rodar(Arc::clone(&srv), ch.pessoa.clone(), "POST", executar)
            .await
    }
}

/// Resolve pedidos `sp24_*` vinculados a cada dúvida (mencionados no texto/opções OU da mesma conversa).
pub(crate) async fn listar_pedidos_s24_para_duvidas(
    nucleo: &crate::nucleo::NucleoDominio,
    pessoa_casca: &str,
    email: &str,
    aparelho_leitura: bool,
    refs: &[RefDuvidaS24],
) -> Result<HashMap<i64, Vec<Value>>, ErroApi> {
    if refs.is_empty() {
        return Ok(HashMap::new());
    }
    let Some(dono) = resolver_dono_s24(nucleo.pool_nucleo(), pessoa_casca, email).await? else {
        return Ok(HashMap::new());
    };
    let agora = util::agora_unix();
    let rows = sqlx::query(
        "SELECT p.pedido_id, p.servidor_id, p.sessao_id, p.operacao, p.conteudo_cru, \
                p.motivos_json, p.nivel_acao, p.resumo_hmac, p.estado, \
                p.resultado_resumo_json, p.criado_em, p.vence_em, p.executado_em, \
                s.slug AS srv_slug, s.nome AS srv_nome, s.ambiente AS srv_ambiente \
           FROM servidores_ssh_pedidos_s24 p \
           JOIN servidores_ssh s ON s.id = p.servidor_id \
          WHERE p.dono_sessao = ?1 \
          ORDER BY p.criado_em DESC LIMIT 300",
    )
    .bind(&dono)
    .fetch_all(nucleo.pool_nucleo())
    .await
    .map_err(erro_sql)?;

    if rows.is_empty() {
        return Ok(HashMap::new());
    }

    struct LinhaS24 {
        pedido_id: String,
        servidor_id: String,
        sessao_id: String,
        operacao: String,
        conteudo_cru: String,
        motivos: Vec<String>,
        nivel_acao: i64,
        resumo_hmac: String,
        estado: String,
        resultado_resumo_json: Option<String>,
        criado_em: i64,
        vence_em: i64,
        srv_slug: String,
        srv_nome: String,
        srv_ambiente: String,
        reemitido_para: Option<String>,
        negado_apos_expirar: bool,
    }

    let mut itens: Vec<LinhaS24> = Vec::with_capacity(rows.len());
    let mut por_id: HashMap<String, usize> = HashMap::with_capacity(rows.len());
    let mut filhos_reemitidos: std::collections::HashSet<String> = std::collections::HashSet::new();

    for r in rows {
        let pedido_id: String = r.try_get("pedido_id").unwrap_or_default();
        let resultado_resumo_json: Option<String> = r.try_get("resultado_resumo_json").ok().flatten();
        let (reemitido_para, negado_apos_expirar) =
            extrair_metadado_expirado(resultado_resumo_json.as_deref());
        if let Some(ref filho) = reemitido_para {
            filhos_reemitidos.insert(filho.clone());
        }
        let srv_ambiente: String = r.try_get("srv_ambiente").unwrap_or_default();
        let nivel_raw: i64 = r.try_get("nivel_acao").unwrap_or(2);
        let nivel_acao = if ambiente_eh_critico(&srv_ambiente) {
            nivel_raw.max(3)
        } else {
            nivel_raw
        };
        let motivos_raw: String = r.try_get("motivos_json").unwrap_or_default();
        let motivos: Vec<String> = serde_json::from_str(&motivos_raw).unwrap_or_default();
        let idx = itens.len();
        por_id.insert(pedido_id.clone(), idx);
        itens.push(LinhaS24 {
            pedido_id,
            servidor_id: r.try_get("servidor_id").unwrap_or_default(),
            sessao_id: r.try_get("sessao_id").unwrap_or_default(),
            operacao: r.try_get("operacao").unwrap_or_default(),
            conteudo_cru: r.try_get("conteudo_cru").unwrap_or_default(),
            motivos,
            nivel_acao,
            resumo_hmac: r.try_get("resumo_hmac").unwrap_or_default(),
            estado: r.try_get("estado").unwrap_or_default(),
            resultado_resumo_json,
            criado_em: r.try_get("criado_em").unwrap_or(0),
            vence_em: r.try_get("vence_em").unwrap_or(0),
            srv_slug: r.try_get("srv_slug").unwrap_or_default(),
            srv_nome: r.try_get("srv_nome").unwrap_or_default(),
            srv_ambiente,
            reemitido_para,
            negado_apos_expirar,
        });
    }

    const MAX_IDADE_REEMISSAO_S: i64 = 30 * 86_400;
    const JANELA_CONVERSA_EXPIRADO_S: i64 = 24 * 3_600;

    let mut mapa: HashMap<i64, Vec<Value>> = HashMap::new();
    for d in refs {
        let chave_conv = if d.conversa_id > 0 {
            Some(format!("conversa:{}", d.conversa_id))
        } else {
            None
        };
        let mut encontrados: Vec<Value> = Vec::new();
        for p in &itens {
            let mencionado = d.sp24_mencionados.iter().any(|m| m == &p.pedido_id);
            let mesma_conversa = chave_conv
                .as_deref()
                .is_some_and(|c| c == p.sessao_id)
                || (!d.sessao.is_empty() && p.sessao_id == d.sessao);
            if !mencionado {
                if !mesma_conversa || filhos_reemitidos.contains(&p.pedido_id) {
                    continue;
                }
                let pendente_ou_expirado_recente = p.estado == "pendente"
                    || (p.estado == "expirado"
                        && p.reemitido_para.is_none()
                        && !p.negado_apos_expirar
                        && agora.saturating_sub(p.criado_em) <= JANELA_CONVERSA_EXPIRADO_S);
                if !pendente_ou_expirado_recente {
                    continue;
                }
            }

            let filho = p
                .reemitido_para
                .as_deref()
                .and_then(|fid| por_id.get(fid).copied())
                .and_then(|idx| itens.get(idx));

            let (estado_efetivo, expirado, pode_aprovar, pode_reexecutar, resultado_resumo) =
                if let Some(f) = filho {
                    (
                        f.estado.as_str(),
                        false,
                        false,
                        false,
                        resumir_resultado_s24_para_tela(f.resultado_resumo_json.as_deref()),
                    )
                } else if p.negado_apos_expirar {
                    ("negado", false, false, false, None)
                } else if p.estado == "pendente" && p.vence_em > agora {
                    ("pendente", false, d.escreve && !aparelho_leitura, false, None)
                } else if p.estado == "pendente" || p.estado == "expirado" {
                    let dentro_prazo = agora.saturating_sub(p.criado_em) <= MAX_IDADE_REEMISSAO_S;
                    (
                        "expirado",
                        true,
                        false,
                        d.escreve && !aparelho_leitura && dentro_prazo,
                        None,
                    )
                } else {
                    (
                        p.estado.as_str(),
                        false,
                        false,
                        false,
                        resumir_resultado_s24_para_tela(p.resultado_resumo_json.as_deref()),
                    )
                };

            let destino = if p.srv_slug.is_empty() {
                p.srv_nome.clone()
            } else {
                p.srv_slug.clone()
            };

            encontrados.push(json!({
                "tipo": "servidor_s24",
                "id": p.pedido_id,
                "titulo": format!("{} em {destino}", rotulo_operacao_s24(&p.operacao)),
                "servidor_id": p.servidor_id,
                "servidor_slug": p.srv_slug,
                "servidor_nome": p.srv_nome,
                "destino": destino,
                "ambiente": p.srv_ambiente,
                "operacao": p.operacao,
                "conteudo_cru": p.conteudo_cru,
                "motivos": p.motivos,
                "nivel_acao": p.nivel_acao,
                "estado": estado_efetivo,
                "expirado": expirado,
                "reemitido_para": p.reemitido_para,
                "criado_em": p.criado_em,
                "vence_em": p.vence_em,
                "resumo": p.resumo_hmac,
                "pode_aprovar": pode_aprovar,
                "pode_reexecutar_expirado": pode_reexecutar,
                "mencionado_na_duvida": mencionado,
                "resultado_resumo": resultado_resumo,
            }));
        }
        if !encontrados.is_empty() {
            mapa.insert(d.duvida_id, encontrados);
        }
    }
    Ok(mapa)
}

#[allow(clippy::too_many_arguments)]
fn formatar_relato_s24(
    servidor_rotulo: &str,
    pedido_original: &str,
    pedido_executado: &str,
    operacao: &str,
    aprovar: bool,
    ok: bool,
    v: &Value,
    obs_pessoa: Option<&str>,
) -> String {
    let marca = if pedido_executado != pedido_original {
        format!("[servidor {servidor_rotulo} · pedido {pedido_original} → {pedido_executado}]")
    } else {
        format!("[servidor {servidor_rotulo} · pedido {pedido_original}]")
    };
    let mut corpo = if !aprovar {
        format!("{marca} Permissão S-24 ({operacao}) NEGADA pela pessoa na tela.")
    } else if ok {
        let rc = v.get("codigo_saida").and_then(Value::as_i64);
        let ms = v.get("duracao_ms").and_then(Value::as_u64);
        let detalhe_meta = match (rc, ms) {
            (Some(c), Some(d)) => format!(" (código de saída {c}, {d} ms)"),
            (Some(c), None) => format!(" (código de saída {c})"),
            _ => String::new(),
        };
        let saida = v
            .get("saida_cercada")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| serde_json::to_string(v).unwrap_or_default());
        let (saida_curta, cortou) = cortar_chars(&saida, 5_500);
        let sufixo = if cortou {
            "\n[saída resumida para caber na resposta]"
        } else {
            ""
        };
        format!(
            "{marca} Permissão S-24 ({operacao}) aprovada e executada na tela{detalhe_meta}.\n\n{saida_curta}{sufixo}"
        )
    } else {
        let cod = v.get("codigo").and_then(Value::as_str).unwrap_or("erro");
        let msg = v
            .get("mensagem")
            .and_then(Value::as_str)
            .unwrap_or("falha na execução");
        format!(
            "{marca} Permissão S-24 ({operacao}) aprovada, mas a execução falhou ({cod}: {msg})."
        )
    };
    if let Some(obs) = obs_pessoa.map(str::trim).filter(|s| !s.is_empty()) {
        let (obs_curta, _) = cortar_chars(obs, 1_500);
        corpo.push_str("\n\nObservação da pessoa: ");
        corpo.push_str(&obs_curta);
    }
    let (final_txt, _) = cortar_chars(&corpo, 7_800);
    final_txt
}

/// Extrai IDs `sp24_*` citados num texto livre, sem duplicatas (mesmo critério de `n3a_por_ti`).
fn extrair_ids_sp24(texto: &str, out: &mut Vec<String>) {
    const PREFIXO: &[u8] = b"sp24_";
    const MIN_LEN: usize = 10;
    let bytes = texto.as_bytes();
    if bytes.len() < MIN_LEN {
        return;
    }
    let mut i = 0usize;
    while i + PREFIXO.len() <= bytes.len() {
        if &bytes[i..i + PREFIXO.len()] == PREFIXO {
            let antes_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            if antes_ok {
                let mut j = i + PREFIXO.len();
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
                {
                    j += 1;
                }
                let len = j - i;
                if (MIN_LEN..=64).contains(&len) {
                    let cand = &texto[i..j];
                    if !out.iter().any(|x| x == cand) {
                        out.push(cand.to_owned());
                    }
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

/// Conta quantas opções válidas uma dúvida possui em `duvidas.opcoes` (JSON array).
fn contar_opcoes_duvida(opcoes_raw: &str) -> usize {
    serde_json::from_str::<Vec<Value>>(opcoes_raw)
        .unwrap_or_default()
        .into_iter()
        .filter(|v| {
            v.as_str().is_some_and(|s| !s.trim().is_empty())
                || v.get("rotulo")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
        })
        .count()
}

/// Verdadeiro quando `titulo`, `pergunta`, `contexto` ou `opcoes` citam explicitamente
/// o pedido S-24 original ou o pedido reemitido executado.
fn duvida_menciona_pedido_s24(
    titulo: &str,
    pergunta: &str,
    contexto: &str,
    opcoes_raw: &str,
    pedido_original: &str,
    pedido_executado: &str,
) -> bool {
    let orig = pedido_original.trim();
    let exec = pedido_executado.trim();
    if orig.is_empty() && exec.is_empty() {
        return false;
    }
    let mut ids = Vec::new();
    for txt in [titulo, pergunta, contexto] {
        if !txt.is_empty() {
            extrair_ids_sp24(txt, &mut ids);
        }
    }
    if !opcoes_raw.is_empty() {
        match serde_json::from_str::<Value>(opcoes_raw) {
            Ok(Value::Array(arr)) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        extrair_ids_sp24(s, &mut ids);
                    } else if let Some(s) = item.get("rotulo").and_then(Value::as_str) {
                        extrair_ids_sp24(s, &mut ids);
                    }
                }
            }
            _ => extrair_ids_sp24(opcoes_raw, &mut ids),
        }
    }
    ids.iter()
        .any(|id| (!orig.is_empty() && id == orig) || (!exec.is_empty() && id == exec))
}

/// Verdadeiro somente quando a execução S-24 concluiu com sucesso de fato:
/// `executar_carga` não falhou, o JSON não marca `ok: false` e, em `Executar`,
/// o comando terminou sem sinal e com `codigo_saida == 0`.
pub fn execucao_s24_bem_sucedida(operacao: OperacaoS24, ok_carga: bool, v: &Value) -> bool {
    if !ok_carga || v.get("ok").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    if operacao == OperacaoS24::Executar {
        let teve_sinal = v
            .get("sinal")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if teve_sinal {
            return false;
        }
        return v.get("codigo_saida").and_then(Value::as_i64) == Some(0);
    }
    true
}

/// Confere no servidor se a dúvida `duvida_id` pode ser fechada por um relatório S-24 deste
/// pedido. Perguntas com 2 ou mais opções que não citam explicitamente o pedido nunca podem
/// fechar pelo relatório da máquina (falha segura em erro de leitura do banco).
async fn verificar_bloqueio_duvida_explicita_s24(
    srv: &Srv,
    ator: &Ator,
    duvida_id: i64,
    pedido_original: &str,
    pedido_executado: &str,
) -> Option<String> {
    let nucleo = srv.nucleo()?;
    let Ok(ident_res) = nucleo.areas_srv.resolver_identidade_sync(&ator.pessoa) else {
        return Some(
            "Não foi possível conferir a pergunta; o relatório foi enviado à conversa."
                .to_owned(),
        );
    };
    let row = match sqlx::query(
        "SELECT COALESCE(titulo, '') AS titulo, COALESCE(pergunta, '') AS pergunta, \
                COALESCE(contexto, '') AS contexto, COALESCE(opcoes, '') AS opcoes \
           FROM duvidas \
          WHERE id = ?1 AND email = ?2 LIMIT 1",
    )
    .bind(duvida_id)
    .bind(&ident_res.email)
    .fetch_optional(nucleo.pool_nucleo())
    .await
    {
        Ok(r) => r,
        Err(_) => {
            return Some(
                "Não foi possível conferir a pergunta; o relatório foi enviado à conversa."
                    .to_owned(),
            );
        }
    };
    let r = row?;
    let titulo: String = r.try_get("titulo").unwrap_or_default();
    let pergunta: String = r.try_get("pergunta").unwrap_or_default();
    let contexto: String = r.try_get("contexto").unwrap_or_default();
    let opcoes: String = r.try_get("opcoes").unwrap_or_default();
    if contar_opcoes_duvida(&opcoes) >= 2
        && !duvida_menciona_pedido_s24(
            &titulo,
            &pergunta,
            &contexto,
            &opcoes,
            pedido_original,
            pedido_executado,
        )
    {
        return Some(
            "Pergunta com múltiplas opções não cita este pedido; o relatório foi enviado à conversa e a pergunta segue aberta."
                .to_owned(),
        );
    }
    None
}

struct DesfechoDuvidaS24 {
    duvida_respondida: Option<bool>,
    duvida_id: Option<i64>,
    duvida_erro: Option<String>,
}

/// Decide se o relatório S-24 pode fechar uma dúvida ou deve seguir apenas para a conversa.
/// Regras aplicadas no servidor (valem para qualquer cliente/tela):
/// 1) Pergunta com 2 ou mais opções que não cita o pedido nunca fecha pelo relatório;
/// 2) Execução aprovada que falhou (incluindo comando com `codigo_saida != 0` ou sinal)
///    nunca fecha pergunta nenhuma;
/// 3) Sempre que a dúvida não fecha, o relatório vai para a conversa via `entregar_relato_s24_conversa`.
#[allow(clippy::too_many_arguments)]
async fn entregar_desfecho_s24_duvida_ou_conversa(
    srv: &Arc<Srv>,
    ch: &Chamador,
    p: &PedidoS24Ssh,
    pedido_original: &str,
    servidor_rotulo: &str,
    aprovar: bool,
    ok_carga: bool,
    v_redigido: &Value,
    vai_negar_expirado: bool,
    duvida_id_req: Option<i64>,
    responder_duvida_req: bool,
    texto_duvida: Option<&str>,
) -> DesfechoDuvidaS24 {
    let relato = formatar_relato_s24(
        servidor_rotulo,
        pedido_original,
        &p.pedido_id,
        p.operacao.as_str(),
        aprovar,
        ok_carga,
        v_redigido,
        texto_duvida,
    );

    if aprovar && !execucao_s24_bem_sucedida(p.operacao, ok_carga, v_redigido) {
        entregar_relato_s24_conversa(srv, ch, p, &relato).await;
        if responder_duvida_req && duvida_id_req.is_some() {
            return DesfechoDuvidaS24 {
                duvida_respondida: Some(false),
                duvida_id: None,
                duvida_erro: Some(
                    "A execução falhou; o relatório foi enviado à conversa e a pergunta segue aberta."
                        .to_owned(),
                ),
            };
        }
        return DesfechoDuvidaS24 {
            duvida_respondida: None,
            duvida_id: None,
            duvida_erro: None,
        };
    }

    let alvo_duvida = if responder_duvida_req && let Some(did) = duvida_id_req {
        if let Some(motivo_bloqueio) = verificar_bloqueio_duvida_explicita_s24(
            srv,
            &ch.ator,
            did,
            pedido_original,
            &p.pedido_id,
        )
        .await
        {
            entregar_relato_s24_conversa(srv, ch, p, &relato).await;
            return DesfechoDuvidaS24 {
                duvida_respondida: Some(false),
                duvida_id: None,
                duvida_erro: Some(motivo_bloqueio),
            };
        }
        Some(did)
    } else if duvida_id_req.is_none() && (aprovar || !vai_negar_expirado) {
        crate::n3a_por_ti::buscar_duvida_aberta_mencionando_pedido(
            srv,
            &ch.ator,
            pedido_original,
            !aprovar,
        )
        .await
    } else {
        None
    };

    if let Some(did) = alvo_duvida {
        match crate::n3a_por_ti::responder_duvida_de_permissao(
            srv,
            &ch.ator,
            ch.escopo_aparelho.as_deref() == Some("leitura"),
            did,
            &relato,
        )
        .await
        {
            Ok(()) => DesfechoDuvidaS24 {
                duvida_respondida: Some(true),
                duvida_id: Some(did),
                duvida_erro: None,
            },
            Err(e) => {
                entregar_relato_s24_conversa(srv, ch, p, &relato).await;
                if duvida_id_req.is_some() {
                    DesfechoDuvidaS24 {
                        duvida_respondida: Some(false),
                        duvida_id: None,
                        duvida_erro: Some(e.mensagem),
                    }
                } else {
                    DesfechoDuvidaS24 {
                        duvida_respondida: None,
                        duvida_id: None,
                        duvida_erro: None,
                    }
                }
            }
        }
    } else {
        entregar_relato_s24_conversa(srv, ch, p, &relato).await;
        DesfechoDuvidaS24 {
            duvida_respondida: None,
            duvida_id: None,
            duvida_erro: None,
        }
    }
}

/// Ponto de entrada auxiliar para os testes de integração (`servidores_wire.rs`) exercitarem
/// a decisão de fechamento de dúvida para resultados de `executar` (ex.: `codigo_saida = 1`)
/// sem servidor SSH real. Delega diretamente para a função de produção.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn aplicar_desfecho_s24_para_teste(
    srv: &Arc<Srv>,
    ator: &Ator,
    p: &PedidoS24Ssh,
    pedido_original: &str,
    servidor_rotulo: &str,
    aprovar: bool,
    ok_carga: bool,
    v_redigido: &Value,
    duvida_id_req: Option<i64>,
    responder_duvida_req: bool,
    texto_duvida: Option<&str>,
) -> (Option<bool>, Option<i64>, Option<String>) {
    let ch = Chamador {
        ator: ator.clone(),
        cred: None,
        pessoa: ator.pessoa.clone(),
        escopo_aparelho: None,
    };
    let d = entregar_desfecho_s24_duvida_ou_conversa(
        srv,
        &ch,
        p,
        pedido_original,
        servidor_rotulo,
        aprovar,
        ok_carga,
        v_redigido,
        false,
        duvida_id_req,
        responder_duvida_req,
        texto_duvida,
    )
    .await;
    (d.duvida_respondida, d.duvida_id, d.duvida_erro)
}

async fn entregar_relato_s24_conversa(
    srv: &Arc<Srv>,
    ch: &Chamador,
    p: &PedidoS24Ssh,
    texto: &str,
) {
    let Some(nucleo) = srv.nucleo() else {
        return;
    };
    let Some(cid) = conversa_id_de_sessao_s24(&p.sessao_id) else {
        return;
    };
    let Ok(ident_res) = nucleo.areas_srv.resolver_identidade_sync(&ch.ator.pessoa) else {
        return;
    };
    let sessao: Option<String> =
        sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?1 AND email = ?2 LIMIT 1")
            .bind(cid)
            .bind(&ident_res.email)
            .fetch_optional(nucleo.pool_nucleo())
            .await
            .ok()
            .flatten()
            .flatten();
    let Some(sessao_uuid) = sessao.filter(|s| !s.trim().is_empty()) else {
        return;
    };
    let mut cab_envio = HeaderMap::new();
    let chave = format!("s24-relato-{}", p.pedido_id);
    if let Ok(hv) = HeaderValue::from_str(&chave) {
        cab_envio.insert("idempotency-key", hv);
    }
    let corpo = json!({ "texto": texto, "origem": "pessoa" });
    if let Err(err) =
        crate::api::enviar_na_sessao(srv, &ch.ator, &sessao_uuid, &corpo, &cab_envio).await
    {
        let _ = err;
        util::registrar(&format!(
            "servidores: entrega do relato S-24 {} à sessão {} não concluída de imediato",
            p.pedido_id, sessao_uuid
        ));
    }
}

/// Executa a carga aprovada exatamente uma vez (o CAS `pendente → aprovado` já correu no banco).
async fn executar_carga(
    srv: &Arc<Srv>,
    est: &Arc<EstadoServidores>,
    p: &PedidoS24Ssh,
) -> Result<Value, ErroApi> {
    let carga: Value = serde_json::from_str(&p.carga_canonica_json)
        .map_err(|_| ErroApi::interno("carga S-24 ilegível"))?;
    let s = buscar_servidor(est, &p.servidor_id).await?;
    let ctx = ContextoAgente {
        pessoa: p.dono_sessao.clone(),
        funcionario_id: p.funcionario_id,
        sessao_id: p.sessao_id.clone(),
        turno_id: p.turno_id.clone(),
        rotina_id: p.rotina_id.clone(),
        ..ContextoAgente::default()
    };
    // Vigência de `min(nivel_pessoa, nivel_funcionario)` no momento da execução.
    let a = alvo_agente(srv, est, &ctx, &json!({"servidor": s.id})).await?;
    if a.perfil < PerfilAcesso::OperarComAprovacao {
        return Err(erro_codigo(
            403,
            "servidor.sem_permissao",
            mensagem_de("servidor.sem_permissao"),
        ));
    }
    match p.operacao {
        OperacaoS24::Executar => {
            let comando = carga["comando"].as_str().unwrap_or("");
            let (v, _) = executar_direto(
                srv,
                est,
                &a.conta.pessoa,
                &s,
                &a.pastas,
                comando,
                carga["cwd"].as_str(),
                carga["timeout_s"].as_u64().unwrap_or(120).clamp(1, 300),
                false,
            )
            .await?;
            Ok(v)
        }
        OperacaoS24::TarefaIniciar => {
            iniciar_tarefa_direto(
                srv,
                est,
                &s,
                &p.dono_sessao,
                &ctx,
                carga["comando"].as_str().unwrap_or(""),
                carga["cwd"].as_str(),
                true,
            )
            .await
        }
        OperacaoS24::TarefaParar => {
            let tid = carga["tarefa_id"].as_str().unwrap_or("");
            let Some((dono, dir, _, _)) = tarefa_linha(est, &s.id, tid).await? else {
                return Err(erro_codigo(
                    404,
                    "servidor.tarefa_nao_encontrada",
                    "Tarefa não encontrada.",
                ));
            };
            let (e, rc) = parar_tarefa_comum(srv, est, &s, tid, &dono, &dir).await?;
            Ok(json!({"tarefa_id": tid, "estado": e.as_str(), "codigo_saida": rc}))
        }
        OperacaoS24::SftpEscrever => {
            let conteudo = carga["conteudo"].as_str().unwrap_or("");
            let caminho = carga["caminho"].as_str().unwrap_or("");
            let esperado = util::sha256_hex(format!("{caminho}\n{conteudo}").as_bytes());
            if !util::iguais(esperado.as_bytes(), p.conteudo_sha256.as_bytes()) {
                return Err(erro_codigo(
                    409,
                    "servidor.conteudo_alterado_apos_pedido",
                    mensagem_de("servidor.conteudo_alterado_apos_pedido"),
                ));
            }
            let n = escrever_direto(
                srv,
                est,
                &s,
                &a.pastas,
                caminho,
                conteudo,
                carga["sobrescrever"].as_bool().unwrap_or(false),
            )
            .await?;
            Ok(json!({"ok": true, "caminho": caminho, "tamanho": n}))
        }
        OperacaoS24::SftpEnviar => Err(erro_codigo(
            501,
            "servidor.transferencia_local_indisponivel",
            "Transferência com a área local ainda não está ligada para agentes.",
        )),
        OperacaoS24::TunelAbrir => {
            let t = abrir_tunel_agente(
                srv,
                est,
                &s,
                &p.dono_sessao,
                &ctx,
                carga["host_remoto"].as_str().unwrap_or("").to_owned(),
                carga["porta_remota"]
                    .as_u64()
                    .and_then(|x| u16::try_from(x).ok())
                    .unwrap_or(0),
                carga["ttl_s"].as_i64().unwrap_or(900),
                carga["descricao"].as_str().unwrap_or("").to_owned(),
            )
            .await?;
            Ok(visao_tunel(&t))
        }
        OperacaoS24::TunelFechar => {
            let tid = carga["tunel_id"].as_str().unwrap_or("");
            let e = fechar_tunel_vivo(est, tid)
                .await
                .unwrap_or(EstadoTunel::Encerrado);
            Ok(json!({"tunel_id": tid, "estado": e.as_str()}))
        }
    }
}

/// `POST /api/v1/permissoes/{pedido}/responder` para `sp24_*` (`C13-27.2`/`.3`): só o dono
/// pessoa responde; Nível 3 quando `nivel_acao == 3`; negar segue sem fricção.
pub(crate) async fn responder_s24(
    srv: Arc<Srv>,
    cab: HeaderMap,
    ident: Identidade,
    cred: Option<Credencial>,
    pedido: String,
    corpo: Bytes,
) -> Response {
    match responder_s24_interno(&srv, &cab, &ident, cred.as_ref(), &pedido, &corpo).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn responder_s24_interno(
    srv: &Arc<Srv>,
    cab: &HeaderMap,
    ident: &Identidade,
    cred: Option<&Credencial>,
    pedido: &str,
    corpo: &[u8],
) -> Res {
    let ch = chamador(srv, ident, cred, cab, false).await?;
    if !ch.ator.humano() {
        return Err(erro_codigo(
            403,
            "acesso.proibido",
            "Credencial de serviço não responde permissão.",
        ));
    }
    if ch.escopo_aparelho.as_deref() == Some("leitura") {
        return Err(erro_codigo(
            403,
            "acesso.escopo_aparelho",
            "Aparelho só de leitura.",
        ));
    }
    let est = estado(srv)?;
    let c: CorpoResponderS24 = json_corpo(corpo)?;
    let aprovar = match c.opcao.as_str() {
        "permitir" => true,
        "negar" => false,
        _ => {
            return Err(erro_codigo(
                400,
                "servidor.campo_invalido",
                "opcao: permitir ou negar.",
            ));
        }
    };
    // R4: decisão, prova de Nível 3 e execução uma vez por chave (obrigatória); a repetição
    // devolve a resposta guardada em vez de `403` do desafio já usado.
    let idem = Idem::obrigatoria(cab, format!("/api/v1/permissoes/{pedido}/responder"), corpo)?;
    idem.rodar(Arc::clone(srv), ch.pessoa.clone(), "POST", || async move {
        let row_opt = sqlx::query(
            "SELECT dono_sessao, nivel_acao, servidor_id, estado, vence_em, \
                    resultado_resumo_json, operacao, carga_canonica_json, \
                    conteudo_sha256, contaminado_a4 \
               FROM servidores_ssh_pedidos_s24 WHERE pedido_id = ?1",
        )
        .bind(pedido)
        .fetch_optional(est.repo.nucleo())
        .await
        .map_err(erro_sql)?;
        let Some(r) = row_opt.filter(|r| {
            r.try_get::<String, _>("dono_sessao")
                .is_ok_and(|d| d.eq_ignore_ascii_case(&ch.pessoa))
        }) else {
            return Err(erro_codigo(
                404,
                "permissao.nao_encontrada",
                "Pedido não encontrado.",
            ));
        };
        let dono: String = r.try_get("dono_sessao").map_err(erro_sql)?;
        let nivel_pedido: i64 = r.try_get("nivel_acao").map_err(erro_sql)?;
        let servidor_id: String = r.try_get("servidor_id").map_err(erro_sql)?;
        let estado_pedido: String = r.try_get("estado").map_err(erro_sql)?;
        let vence_em: i64 = r.try_get("vence_em").map_err(erro_sql)?;
        let resultado_resumo_opt: Option<String> = r.try_get("resultado_resumo_json").ok().flatten();
        let operacao_str: String = r.try_get("operacao").map_err(erro_sql)?;
        let carga_txt: String = r.try_get("carga_canonica_json").map_err(erro_sql)?;
        let conteudo_sha256: String = r.try_get("conteudo_sha256").map_err(erro_sql)?;
        let contaminado_a4_i: i64 = r.try_get("contaminado_a4").map_err(erro_sql)?;
        let agora_check = util::agora_unix();
        // Pedido já decidido ou vencido (sem reemissão pedida): as provas não são conferidas nem
        // o desafio é gasto; o repositório devolve `sem_efeito`.
        let pendente = estado_pedido == "pendente" && vence_em > agora_check;
        let expirado_reautorizavel = ((estado_pedido == "pendente" && vence_em <= agora_check)
            || estado_pedido == "expirado")
            && resultado_resumo_opt
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty();
        let vai_reemitir = aprovar && c.reemitir_se_expirado && expirado_reautorizavel;
        let vai_negar_expirado = !aprovar && c.reemitir_se_expirado && expirado_reautorizavel;
        let mut tem_n3 = false;
        if aprovar && (pendente || vai_reemitir) {
            // `CM-28.4`: resposta pela tela, síncrona, com o último evento visto. O valor é
            // conferido (R1 `A3`): até o último evento entregue a esta pessoa e não antes do
            // cartão deste pedido.
            let visto = c.visto_ate_evento_id.as_deref().unwrap_or("");
            let prova_invalida = || {
                erro_codigo(
                    403,
                    "permissao.prova_humana_invalida",
                    "Aprovação exige a tela do app com o último evento visto.",
                )
            };
            if c.origem_entrada.as_deref() != Some("app") {
                return Err(prova_invalida());
            }
            let Some(seq_visto) = crate::api::parsear_cursor_global(visto) else {
                return Err(prova_invalida());
            };
            crate::api::validar_visto_ate(
                srv,
                &ch.ator,
                &json!({"visto_ate_evento_id": visto, "origem_entrada": "app"}),
            )?;
            let piso = travar(&est.seq_pedidos)
                .get(pedido)
                .map_or(1, |(seq, _)| *seq);
            if seq_visto < piso {
                return Err(prova_invalida());
            }
            // R1 `A9`: o nível do pedido foi calculado na criação; se o servidor virou crítico
            // depois (PATCH de ambiente), a aprovação passa a exigir Nível 3.
            let critico_agora = buscar_servidor(&est, &servidor_id)
                .await
                .map(|s| eh_critico(&s))
                .unwrap_or(true);
            let nivel = if critico_agora {
                nivel_pedido.max(3)
            } else {
                nivel_pedido
            };
            if nivel >= 3 {
                exigir_nivel3(
                    srv,
                    &ch,
                    cab,
                    c.desafio_nivel3_id.as_deref(),
                    "servidor.s24_aprovar",
                    &json!({"alvo": pedido, "operacao": "servidor.s24_aprovar"}),
                )
                .await?;
                tem_n3 = true;
            }
        }
        let agora = util::agora_unix();
        let mut reemitido = false;
        let desfecho = if vai_reemitir {
            let novo_pedido_id = novo_id("sp24_")?;
            let novo_vence_em = agora.saturating_add(TTL_PEDIDO_S24_S);
            let contaminado_a4 = contaminado_a4_i != 0;
            let novo_resumo = est.resumo_hmac(&format!(
                "{novo_pedido_id}\0{servidor_id}\0{operacao_str}\0{carga_txt}\0{conteudo_sha256}\0{nivel_pedido}\0{contaminado_a4}\0{novo_vence_em}"
            ))?;
            reemitido = true;
            est.repo
                .reemitir_e_aprovar_pedido_s24(
                    pedido,
                    &novo_pedido_id,
                    &novo_resumo,
                    &dono,
                    &c.resumo,
                    tem_n3,
                    TTL_PEDIDO_S24_S,
                    agora,
                )
                .await
                .map_err(erro_recusa)?
        } else if vai_negar_expirado {
            est.repo
                .negar_pedido_s24_expirado(pedido, &dono, &c.resumo, agora)
                .await
                .map_err(erro_recusa)?
        } else {
            est.repo
                .responder_pedido_s24(pedido, &dono, &c.resumo, aprovar, tem_n3, agora)
                .await
                .map_err(erro_recusa)?
        };
        travar(&est.seq_pedidos).remove(pedido);
        let servidor_rotulo = buscar_servidor(&est, &servidor_id)
            .await
            .map(|s| if s.slug.is_empty() { s.nome } else { s.slug })
            .unwrap_or_else(|_| servidor_id.clone());
        let mut pedido_executado: Option<String> = None;
        let mut duvida_respondida: Option<bool> = None;
        let mut duvida_id_resp: Option<i64> = None;
        let mut duvida_erro: Option<String> = None;
        let (situacao, resultado, motivo) = match desfecho {
            DesfechoRespostaS24::SemEfeito { motivo } => {
                reemitido = false;
                ("sem_efeito", Value::Null, Some(motivo))
            }
            DesfechoRespostaS24::Negado(p) => {
                auditar(
                    &est,
                    Auditoria::nova(&p.servidor_id, &ch.pessoa, "pedido_s24_decidido")
                        .s24(true)
                        .resultado(ResultadoAuditoria::Negado)
                        .detalhe(&format!("negado_pelo_dono:{}", p.operacao.as_str())),
                )
                .await;
                let desfecho_duv = entregar_desfecho_s24_duvida_ou_conversa(
                    srv,
                    &ch,
                    &p,
                    pedido,
                    &servidor_rotulo,
                    false,
                    false,
                    &Value::Null,
                    vai_negar_expirado,
                    c.duvida_id,
                    c.responder_duvida,
                    c.texto_duvida.as_deref(),
                )
                .await;
                duvida_respondida = desfecho_duv.duvida_respondida;
                duvida_id_resp = desfecho_duv.duvida_id;
                duvida_erro = desfecho_duv.duvida_erro;
                ("negada", Value::Null, None)
            }
            DesfechoRespostaS24::Aprovado(p) => {
                pedido_executado = Some(p.pedido_id.clone());
                let r = executar_carga(srv, &est, &p).await;
                let (ok, v) = match &r {
                    Ok(v) => (true, v.clone()),
                    Err(e) => (
                        false,
                        json!({"ok": false, "codigo": e.codigo, "mensagem": e.mensagem}),
                    ),
                };
                let resumo_txt = redigir_fora(&est, &dono, vec![v.to_string()])
                    .await
                    .into_iter()
                    .next()
                    .map(|(t, _)| t)
                    .unwrap_or_default();
                let v_redigido: Value =
                    serde_json::from_str(&resumo_txt).unwrap_or_else(|_| v.clone());
                if let Err(e) = est
                    .repo
                    .concluir_pedido_s24(&p.pedido_id, ok, &resumo_txt, util::agora_unix())
                    .await
                {
                    util::registrar(&format!("servidores: concluir S-24: {}", e.mensagem));
                }
                auditar(
                    &est,
                    Auditoria::nova(&p.servidor_id, &ch.pessoa, "pedido_s24_decidido")
                        .s24(true)
                        .nivel3(tem_n3)
                        .resultado(if ok {
                            ResultadoAuditoria::Ok
                        } else {
                            ResultadoAuditoria::Erro
                        })
                        .alvo(&p.conteudo_cru)
                        .detalhe(&format!("aprovado:{}", p.operacao.as_str())),
                )
                .await;
                // Devolve o resultado à conversa: evento para o dono, já redigido e cercado.
                srv.avisar_persistido(
                    "servidor.pedido_executado",
                    json!({"pedido": p.pedido_id, "pedido_original": pedido, "sessao": p.sessao_id,
                           "turno": p.turno_id, "servidor_id": p.servidor_id,
                           "operacao": p.operacao.as_str(), "ok": ok, "resultado": v_redigido}),
                    &dono,
                    "",
                );
                crate::i2_manutencao::cutucar_dreno(srv);
                let desfecho_duv = entregar_desfecho_s24_duvida_ou_conversa(
                    srv,
                    &ch,
                    &p,
                    pedido,
                    &servidor_rotulo,
                    true,
                    ok,
                    &v_redigido,
                    false,
                    c.duvida_id,
                    c.responder_duvida,
                    c.texto_duvida.as_deref(),
                )
                .await;
                duvida_respondida = desfecho_duv.duvida_respondida;
                duvida_id_resp = desfecho_duv.duvida_id;
                duvida_erro = desfecho_duv.duvida_erro;
                ("aplicada", v_redigido, None)
            }
        };
        srv.avisar_persistido(
            "permissao.encerrada",
            json!({"pedido": pedido, "situacao": situacao, "motivo": motivo}),
            &dono,
            "",
        );
        if situacao != "sem_efeito" {
            srv.avisar(
                "por_ti.envio",
                json!({ "tipo": if aprovar { "confirmado" } else { "cancelado" }, "id": pedido }),
                crate::Publico::Pessoa(ch.ator.pessoa.clone()),
            );
        }
        crate::i2_manutencao::cutucar_dreno(srv);
        let mut v = json!({"ok": true, "situacao": situacao});
        if let Some(m) = motivo {
            v["motivo"] = json!(m);
        }
        if let Some(pe) = pedido_executado {
            v["pedido_executado"] = json!(pe);
        }
        if reemitido {
            v["reemitido"] = json!(true);
        }
        if !resultado.is_null() {
            v["resultado"] = resultado;
        }
        if let Some(dr) = duvida_respondida {
            v["duvida_respondida"] = json!(dr);
        }
        if let Some(did) = duvida_id_resp {
            v["duvida_id"] = json!(did);
        }
        if let Some(de) = duvida_erro {
            v["duvida_erro"] = json!(de);
        }
        Ok(resposta(StatusCode::OK, v))
    })
    .await
}

#[cfg(test)]
mod testes_faixa_remota {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn tipo_so_e_midia_quando_extensao_e_assinatura_concordam() {
        let mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x00\x00";
        assert_eq!(tipo_da_faixa_remota("/srv/v/aula.mp4", mp4), "video/mp4");
        assert_eq!(
            tipo_da_faixa_remota("/srv/f/foto.png", b"\x89PNG\r\n\x1a\nxxxx"),
            "image/png"
        );
        // Extensão de vídeo com conteúdo de página, SVG, HTML e PDF: sempre binário para baixar.
        for (caminho, prefixo) in [
            ("/srv/v/aula.mp4", &b"<html><script>alert(1)</script>"[..]),
            (
                "/srv/f/desenho.svg",
                &b"<svg xmlns=\"http://www.w3.org/2000/svg\">"[..],
            ),
            ("/srv/f/pagina.html", &b"<!doctype html>"[..]),
            ("/srv/f/doc.pdf", &b"%PDF-1.7\n"[..]),
            ("/srv/f/sem-extensao", &b"\x89PNG\r\n\x1a\nxxxx"[..]),
            ("/srv/f/foto.png", &b""[..]),
        ] {
            assert_eq!(
                tipo_da_faixa_remota(caminho, prefixo),
                "application/octet-stream",
                "{caminho}"
            );
        }
    }

    #[test]
    fn etag_muda_com_tamanho_e_data_e_some_sem_data() {
        let a = etag_da_faixa_remota(10, Some(1_700_000_000)).unwrap();
        assert!(a.starts_with('"') && a.ends_with('"'), "ETag forte: {a}");
        assert_ne!(a, etag_da_faixa_remota(11, Some(1_700_000_000)).unwrap());
        assert_ne!(a, etag_da_faixa_remota(10, Some(1_700_000_001)).unwrap());
        assert_eq!(etag_da_faixa_remota(10, None), None);
    }

    #[test]
    fn auditoria_da_faixa_e_uma_linha_por_janela() {
        let t0 = std::time::Instant::now();
        let chave = "srv_teste_janela\npes_a\n/srv/v/aula.mp4\n\"sftp-10-1\"";
        assert!(faixa_precisa_auditar(chave, t0));
        // As dezenas de faixas seguintes do player não repetem a linha.
        for s in [1, 30, 599] {
            assert!(!faixa_precisa_auditar(chave, t0 + Duration::from_secs(s)));
        }
        // Outra pessoa, outro arquivo ou outra versão do arquivo: linha própria.
        for outra in [
            "srv_teste_janela\npes_b\n/srv/v/aula.mp4\n\"sftp-10-1\"",
            "srv_teste_janela\npes_a\n/srv/v/outra.mp4\n\"sftp-10-1\"",
            "srv_teste_janela\npes_a\n/srv/v/aula.mp4\n\"sftp-10-2\"",
        ] {
            assert!(faixa_precisa_auditar(outra, t0 + Duration::from_secs(1)));
        }
        // Passada a janela, a mesma leitura volta a ser auditada.
        assert!(faixa_precisa_auditar(chave, t0 + Duration::from_secs(600)));
        assert!(!faixa_precisa_auditar(chave, t0 + Duration::from_secs(601)));
    }

    #[test]
    fn simultaneas_nunca_passam_do_teto_por_pessoa_nem_por_servidor() {
        let vagas: Arc<crate::seguranca::Vagas> = Arc::default();
        let pessoa = |p: &str| format!("sftp-faixa:p:{p}:srv_1");
        let a: Vec<_> = (0..TETO_FAIXAS_SFTP_PESSOA)
            .map(|_| vagas.pegar(&pessoa("pes_a"), TETO_FAIXAS_SFTP_PESSOA))
            .collect();
        assert!(a.iter().all(Option::is_some));
        assert!(
            vagas
                .pegar(&pessoa("pes_a"), TETO_FAIXAS_SFTP_PESSOA)
                .is_none(),
            "a terceira faixa da mesma pessoa espera"
        );
        // Outra pessoa tem as vagas dela, mas o servidor tem teto próprio.
        assert!(
            vagas
                .pegar(&pessoa("pes_b"), TETO_FAIXAS_SFTP_PESSOA)
                .is_some()
        );
        let s: Vec<_> = (0..TETO_FAIXAS_SFTP_SERVIDOR)
            .map(|_| vagas.pegar("sftp-faixa:s:srv_1", TETO_FAIXAS_SFTP_SERVIDOR))
            .collect();
        assert!(s.iter().all(Option::is_some));
        assert!(
            vagas
                .pegar("sftp-faixa:s:srv_1", TETO_FAIXAS_SFTP_SERVIDOR)
                .is_none()
        );
        // O teto do servidor cabe com folga nos 8 canais da conexão SSH.
        const { assert!(TETO_FAIXAS_SFTP_SERVIDOR < 8) };
        // Vaga devolvida ao terminar o fluxo: a próxima faixa entra.
        drop(s);
        assert!(
            vagas
                .pegar("sftp-faixa:s:srv_1", TETO_FAIXAS_SFTP_SERVIDOR)
                .is_some()
        );
    }
}

#[cfg(test)]
mod testes_r3 {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// : a auditoria do `tunel_fechar` leva o fim confirmado, não o pedido.
    #[test]
    fn fechar_tunel_audita_o_fim_confirmado() {
        let casos = [
            (
                Some(EstadoTunel::Encerrado),
                ResultadoAuditoria::Ok,
                "fechado",
            ),
            (
                Some(EstadoTunel::Expirado),
                ResultadoAuditoria::Ok,
                "expirou",
            ),
            (Some(EstadoTunel::Erro), ResultadoAuditoria::Erro, "falhou"),
            (None, ResultadoAuditoria::Erro, "sem_confirmacao"),
            (
                Some(EstadoTunel::Reconectando),
                ResultadoAuditoria::Erro,
                "sem_confirmacao",
            ),
        ];
        for (fim, r, d) in casos {
            let (r2, d2) = resultado_fechar_tunel(fim);
            assert_eq!((r2.as_str(), d2), (r.as_str(), d), "{fim:?}");
        }
    }

    /// R2 `R2-1`: o redator só recebe segredos do alcance de quem chama; o pessoal de outra
    /// pessoa e o `restrito` de cofre sem acesso não entram (sem oráculo de valor nem de nome).
    #[tokio::test]
    async fn r2_1_segredos_do_redator_so_no_alcance_de_quem_chama() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::raw_sql(
            "CREATE TABLE cofres_acessos (cofre_id TEXT, pessoa TEXT);
             CREATE TABLE chaves_cofre (nome TEXT, escopo TEXT, dono_ou_app_id TEXT,
               cofre_id TEXT, tipo_valor TEXT, valor_enc TEXT, rotacionado_em INTEGER);
             INSERT INTO cofres_acessos VALUES ('cf_time', 'ana@x'), ('cf_r1', 'ana@x'),
               ('cf_time', 'bob@x'), ('cf_r2', 'bob@x');
             INSERT INTO chaves_cofre VALUES
               ('TIME_OK', 'time', '_', 'cf_time', 'secreto_local', 'e', 1),
               ('RESTRITO_ANA', 'restrito', 'cf_r1', 'cf_r1', 'secreto_local', 'e', 2),
               ('RESTRITO_BOB', 'restrito', 'cf_r2', 'cf_r2', 'secreto_local', 'e', 3),
               ('PESSOAL_ANA', 'pessoal', 'Ana@X', 'cf_p', 'secreto_local', 'e', 4),
               ('PESSOAL_BOB', 'pessoal', 'bob@x', 'cf_p', 'secreto_local', 'e', 5),
               ('APP', 'app', 'app-x', 'cf_p', 'secreto_local', 'e', 6),
               ('REF_ANA', 'pessoal', 'ana@x', 'cf_p', 'referencia_externa', 'e', 7);",
        )
        .execute(&pool)
        .await
        .unwrap();
        let nomes = |pessoa: &'static str| {
            let pool = pool.clone();
            async move {
                let mut v: Vec<String> =
                    sqlx::query_as::<_, (String, String, String, String)>(SQL_SEGREDOS_REDACAO)
                        .bind(MAX_SEGREDOS_REDACAO)
                        .bind(pessoa)
                        .fetch_all(&pool)
                        .await
                        .unwrap()
                        .into_iter()
                        .map(|r| r.0)
                        .collect();
                v.sort();
                v
            }
        };
        assert_eq!(
            nomes("ana@x").await,
            ["PESSOAL_ANA", "RESTRITO_ANA", "TIME_OK"]
        );
        assert_eq!(
            nomes("bob@x").await,
            ["PESSOAL_BOB", "RESTRITO_BOB", "TIME_OK"]
        );
        assert!(nomes("eva@x").await.is_empty(), "sem acesso a nenhum cofre");
    }

    #[test]
    fn r2_a10_publica_compara_tipo_e_dados_sem_comentario() {
        let a = "ssh-ed25519 AAAAC3Nza1 ana@pc";
        assert!(mesma_publica_openssh(a, "ssh-ed25519 AAAAC3Nza1"));
        assert!(mesma_publica_openssh(a, "ssh-ed25519  AAAAC3Nza1  outro"));
        assert!(!mesma_publica_openssh(a, "ssh-ed25519 AAAAC3Nza2"));
        assert!(!mesma_publica_openssh(a, "ssh-rsa AAAAC3Nza1"));
        assert!(!mesma_publica_openssh("", ""));
    }

    #[test]
    fn r2_a5_cwd_e_valor_colado_de_opcao_conferidos() {
        // cwd fora das pastas ou relativo.
        let pastas = vec!["/srv/app".to_owned()];
        assert!(conferir_cwd("ls", Some("/etc"), &pastas).is_err());
        assert!(conferir_cwd("ls", Some("srv/app"), &pastas).is_err());
        // Sem pastas o parser aceita caminho relativo; o `cwd` é que decide para onde ele vai.
        let livre: Vec<String> = Vec::new();
        assert!(conferir_cwd("grep --regexp=erro log.txt", Some("/srv/app"), &livre).is_ok());
        // Relativo que cai em caminho sensível pelo `cwd` (`cwd=/etc` + `cat shadow`).
        assert!(conferir_cwd("cat shadow", Some("/etc"), &livre).is_err());
        // Valor colado de opção: o parser não confere (`--regexp=` é padrão), o `cwd` confere.
        assert!(
            conferir_cwd(
                "grep --regexp=../../etc/shadow log.txt",
                Some("/srv/app"),
                &livre
            )
            .is_err()
        );
        assert!(
            conferir_cwd(
                "grep --regexp=/etc/shadow log.txt",
                Some("/srv/app"),
                &livre
            )
            .is_err()
        );
        assert!(conferir_cwd("ls -la", None, &pastas).is_ok());
    }
}

// ------------------------------------------------------------------ Fase 2: operador local e admin_chat

fn srv_obj_str(obj: &serde_json::Map<String, Value>, k: &str) -> Option<String> {
    obj.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn srv_obj_bool(obj: &serde_json::Map<String, Value>, k: &str) -> Option<bool> {
    match obj.get(k)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "sim" => Some(true),
            "false" | "0" | "nao" | "não" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn srv_obj_u16(obj: &serde_json::Map<String, Value>, k: &str) -> Result<Option<u16>, ErroApi> {
    match obj.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| *v >= 1)
            .map(Some)
            .ok_or_else(|| {
                erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "porta deve estar entre 1 e 65535.",
                )
            }),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|v| *v >= 1)
            .map(Some)
            .ok_or_else(|| {
                erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "porta deve estar entre 1 e 65535.",
                )
            }),
        Some(_) => Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "porta inválida.",
        )),
    }
}

fn srv_obj_lista(obj: &serde_json::Map<String, Value>, k: &str) -> Vec<String> {
    match obj.get(k) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

async fn resolver_cofre_destino_padrao(
    srv: &Srv,
    cofre_id: Option<&str>,
) -> Result<String, ErroApi> {
    if let Some(raw) = cofre_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "time")
    {
        let _ = cofre_destino(srv, raw).await?;
        return Ok(raw.to_owned());
    }
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM cofres_externos \
         WHERE provedor = 'local_hkdf' AND escopo = 'time' \
         ORDER BY rowid ASC LIMIT 1",
    )
    .fetch_optional(srv.banco.pool_nucleo())
    .await
    .map_err(erro_sql)?;
    id.ok_or_else(|| {
        erro_codigo(
            422,
            "servidor.chave_cofre_incompativel",
            "Nenhum cofre local do time encontrado para guardar a chave SSH.",
        )
    })
}

fn parse_ambiente(raw: &str) -> Result<Ambiente, ErroApi> {
    serde_json::from_value(Value::String(raw.trim().to_ascii_lowercase()))
        .map_err(|_| erro_codigo(400, "servidor.campo_invalido", "ambiente inválido."))
}

fn parse_transporte(raw: &str) -> Result<ModoTransporte, ErroApi> {
    serde_json::from_value(Value::String(raw.trim().to_ascii_lowercase()))
        .map_err(|_| erro_codigo(400, "servidor.campo_invalido", "transporte inválido."))
}

fn parse_origem_chave(raw: &str) -> Result<OrigemChave, ErroApi> {
    serde_json::from_value(Value::String(raw.trim().to_ascii_lowercase()))
        .map_err(|_| erro_codigo(400, "servidor.campo_invalido", "origem_chave inválida."))
}

fn parse_visibilidade(raw: &str) -> Result<VisibilidadePessoas, ErroApi> {
    serde_json::from_value(Value::String(raw.trim().to_ascii_lowercase())).map_err(|_| {
        erro_codigo(
            400,
            "servidor.campo_invalido",
            "visibilidade_pessoas inválida.",
        )
    })
}

fn parse_perfil_acesso(raw: &str) -> Result<PerfilAcesso, ErroApi> {
    serde_json::from_value(Value::String(raw.trim().to_ascii_lowercase())).map_err(|_| {
        erro_codigo(
            400,
            "servidor.campo_invalido",
            "perfil deve ser nenhum, somente_leitura, operar_com_aprovacao ou operar.",
        )
    })
}

pub(crate) async fn listar_servidores_operador(srv: &Srv) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let todos = est.repo.listar_servidores().await.map_err(erro_recusa)?;
    let lista: Vec<Value> = todos
        .iter()
        .map(|s| visao_servidor(s, PerfilAcesso::Operar, Vec::new()))
        .collect();
    Ok(json!({"ok": true, "servidores": lista}))
}

struct CadastroOperadorLido {
    input: CadastroServidorInput,
    impressao_digital_sha256: Option<String>,
    host_key_algoritmo: Option<String>,
}

async fn recusar_slug_duplicado(est: &EstadoServidores, slug: &str) -> Result<(), ErroApi> {
    if est
        .repo
        .obter_servidor_por_slug(slug)
        .await
        .map_err(erro_recusa)?
        .is_some()
    {
        return Err(erro_codigo(
            409,
            "servidor.slug_duplicado",
            &format!("Já existe servidor com slug \"{slug}\"."),
        ));
    }
    Ok(())
}

/// Lê e valida o cadastro de servidor antes de abrir o Cofre ou gerar cartão em Por ti › Envios.
/// Preserva o fluxo em 2 passos (`a33c8ca9`): `impressao_digital_sha256` e `host_key_algoritmo`
/// são validados quanto ao formato e devolvidos à parte para a confirmação pós-cadastro.
fn ler_cadastro_operador(
    obj: &serde_json::Map<String, Value>,
    permitir_no_ponte: bool,
) -> Result<CadastroOperadorLido, ErroApi> {
    let nome = srv_obj_str(obj, "nome")
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "nome é obrigatório."))?;
    let slug = srv_obj_str(obj, "slug").unwrap_or_else(|| slug_de(&nome));
    let descricao = srv_obj_str(obj, "descricao").unwrap_or_default();
    let ambiente = match srv_obj_str(obj, "ambiente") {
        Some(a) => parse_ambiente(&a)?,
        None => Ambiente::Outro,
    };
    let transporte = match srv_obj_str(obj, "transporte") {
        Some(t) => parse_transporte(&t)?,
        None => ModoTransporte::Direto,
    };
    let host = srv_obj_str(obj, "host")
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "host é obrigatório."))?;
    let porta = srv_obj_u16(obj, "porta")?.unwrap_or(22);
    let usuario_remoto = srv_obj_str(obj, "usuario_remoto").ok_or_else(|| {
        erro_codigo(
            400,
            "servidor.campo_invalido",
            "usuario_remoto é obrigatório.",
        )
    })?;
    let usuario_restrito_ro = srv_obj_bool(obj, "usuario_restrito_ro").unwrap_or(false);
    let bastion_id = srv_obj_str(obj, "bastion_id");
    let no_ponte_id = srv_obj_str(obj, "no_ponte_id");
    let hostname_access = srv_obj_str(obj, "hostname_access");
    let cf_access_token_cofre_id = srv_obj_str(obj, "cf_access_token_cofre_id");
    let permitir_destino_privado = srv_obj_bool(obj, "permitir_destino_privado").unwrap_or(false);
    let permitir_loopback = srv_obj_bool(obj, "permitir_loopback").unwrap_or(false);
    let origem_chave = match srv_obj_str(obj, "origem_chave") {
        Some(o) => parse_origem_chave(&o)?,
        None => OrigemChave::GeradaCofre,
    };
    let pasta_padrao = srv_obj_str(obj, "pasta_padrao").unwrap_or_else(|| "/".to_owned());
    let pastas_permitidas = srv_obj_lista(obj, "pastas_permitidas");
    let tuneis_destinos_permitidos = srv_obj_lista(obj, "tuneis_destinos_permitidos");
    let tags = srv_obj_lista(obj, "tags");
    let visibilidade_pessoas = match srv_obj_str(obj, "visibilidade_pessoas") {
        Some(v) => parse_visibilidade(&v)?,
        None => VisibilidadePessoas::SomenteAdmin,
    };
    let intervalo_sonda_s = obj
        .get("intervalo_sonda_s")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let impressao_digital_sha256 = srv_obj_str(obj, "impressao_digital_sha256");
    let host_key_algoritmo = srv_obj_str(obj, "host_key_algoritmo");
    if let Some(ref fp) = impressao_digital_sha256 {
        nucleo_servidores::dominio::modelo::validar_host_key_sha256(fp).map_err(erro_recusa)?;
    }
    if let Some(ref alg) = host_key_algoritmo {
        nucleo_servidores::dominio::modelo::validar_algoritmo_host_key(alg, false)
            .map_err(erro_recusa)?;
    }

    if transporte == ModoTransporte::CloudflaredAccess && hostname_access.is_none() {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "cloudflared_access exige hostname_access.",
        ));
    }
    if cf_access_token_cofre_id.is_some() && transporte != ModoTransporte::CloudflaredAccess {
        return Err(erro_codigo(
            400,
            "servidor.cf_access_token_so_cloudflared",
            mensagem_de("servidor.cf_access_token_so_cloudflared"),
        ));
    }

    let chave_cofre_id = match origem_chave {
        OrigemChave::CofreExistente => srv_obj_str(obj, "chave_id").ok_or_else(|| {
            erro_codigo(400, "servidor.campo_invalido", "chave_id é obrigatório.")
        })?,
        OrigemChave::GeradaCofre | OrigemChave::ImportadaCofre => novo_id("chv_")?,
    };
    let provisoria = cripto::gerar_par_ed25519(&slug).map_err(erro_recusa)?;

    let input = CadastroServidorInput {
        id: novo_id("srv_")?,
        slug,
        nome,
        descricao,
        ambiente,
        transporte,
        host,
        porta,
        usuario_remoto,
        usuario_restrito_ro,
        bastion_id,
        no_ponte_id,
        hostname_access,
        cf_access_token_cofre_id,
        permitir_destino_privado,
        permitir_loopback,
        origem_chave,
        chave_cofre_id,
        chave_publica_openssh: provisoria.publica_openssh,
        pasta_padrao,
        pastas_permitidas,
        tuneis_destinos_permitidos,
        tags,
        visibilidade_pessoas,
        intervalo_sonda_s,
        // C13-12.2: o cadastro sempre nasce em `aguardando_host_key` (sem pin inline no repositório);
        // se a pessoa aprovou também a impressão digital, confirmamos no passo 2 com sonda real.
        impressao_digital_sha256: None,
        host_key_algoritmo: None,
    };
    validar_cadastro_servidor(&input, permitir_no_ponte).map_err(erro_recusa)?;
    Ok(CadastroOperadorLido {
        input,
        impressao_digital_sha256,
        host_key_algoritmo,
    })
}

pub(crate) async fn criar_servidor_operador(
    srv: &Srv,
    pessoa: &str,
    dados: &Value,
    ensaiar: bool,
    nivel3_auditado: bool,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let obj = dados
        .as_object()
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "Dados devem ser objeto."))?;
    let CadastroOperadorLido {
        mut input,
        impressao_digital_sha256,
        host_key_algoritmo,
    } = ler_cadastro_operador(obj, est.cfg.ep13_02_habilitada)?;

    if let Some(ref cf_id) = input.cf_access_token_cofre_id {
        cf_access_token_existente(srv, cf_id).await?;
    }
    recusar_slug_duplicado(&est, &input.slug).await?;

    let cofre_id_resolvido = match input.origem_chave {
        OrigemChave::GeradaCofre | OrigemChave::ImportadaCofre => Some(
            resolver_cofre_destino_padrao(srv, srv_obj_str(obj, "cofre_destino_id").as_deref())
                .await?,
        ),
        OrigemChave::CofreExistente => None,
    };

    if ensaiar {
        if input.origem_chave == OrigemChave::CofreExistente {
            let _ = chave_existente(srv, &input.chave_cofre_id).await?;
        }
        if input.origem_chave == OrigemChave::ImportadaCofre {
            let mat = srv_obj_str(obj, "chave_privada")
                .map(Zeroizing::new)
                .ok_or_else(|| {
                    erro_codigo(
                        400,
                        "servidor.campo_invalido",
                        "chave_privada é obrigatória.",
                    )
                })?;
            let pp = srv_obj_str(obj, "passphrase").map(Zeroizing::new);
            let _ = cripto::ler_chave_privada(mat.as_bytes(), pp.as_ref().map(|p| p.as_bytes()))
                .map_err(erro_recusa)?;
        }
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "acao": "criar",
            "slug": input.slug,
            "nome": input.nome,
            "ambiente": input.ambiente,
            "transporte": input.transporte,
            "host": input.host,
            "porta": input.porta,
            "usuario_remoto": input.usuario_remoto,
            "hostname_access": input.hostname_access,
            "cf_access_token_cofre_id": input.cf_access_token_cofre_id,
            "origem_chave": input.origem_chave,
            "cofre_destino_id": cofre_id_resolvido,
        }));
    }

    let (chave_id, publica, criada) = match input.origem_chave {
        OrigemChave::GeradaCofre => {
            let cofre = cofre_id_resolvido.as_deref().ok_or_else(|| {
                erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "cofre_destino_id é obrigatório.",
                )
            })?;
            let par = cripto::gerar_par_ed25519(&input.slug).map_err(erro_recusa)?;
            let id =
                gravar_chave_cofre(srv, pessoa, &input.slug, cofre, &par.privada_openssh).await?;
            (id, par.publica_openssh.clone(), true)
        }
        OrigemChave::CofreExistente => {
            let id = input.chave_cofre_id.clone();
            let p = chave_existente(srv, &id).await?;
            (id, p, false)
        }
        OrigemChave::ImportadaCofre => {
            let material = srv_obj_str(obj, "chave_privada")
                .map(Zeroizing::new)
                .ok_or_else(|| {
                    erro_codigo(
                        400,
                        "servidor.campo_invalido",
                        "chave_privada é obrigatória.",
                    )
                })?;
            let passphrase = srv_obj_str(obj, "passphrase").map(Zeroizing::new);
            let cofre = cofre_id_resolvido.as_deref().ok_or_else(|| {
                erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "cofre_destino_id é obrigatório.",
                )
            })?;
            let k = cripto::ler_chave_privada(
                material.as_bytes(),
                passphrase.as_ref().map(|p| p.as_bytes()),
            )
            .map_err(erro_recusa)?;
            let pem = cripto::privada_openssh(&k).map_err(erro_recusa)?;
            let p = cripto::publica_de(&k).map_err(erro_recusa)?;
            let id = gravar_chave_cofre(srv, pessoa, &input.slug, cofre, &pem).await?;
            (id, p, true)
        }
    };
    input.chave_cofre_id = chave_id.clone();
    input.chave_publica_openssh = publica.clone();

    let s = match est
        .repo
        .criar_servidor(
            &input,
            pessoa,
            util::agora_unix(),
            est.cfg.ep13_02_habilitada,
        )
        .await
    {
        Ok(s) => s,
        Err(r) => {
            if criada {
                let _ = sqlx::query("DELETE FROM chaves_cofre WHERE id = ?1")
                    .bind(&chave_id)
                    .execute(srv.banco.pool_nucleo())
                    .await;
            }
            return Err(erro_recusa(r));
        }
    };

    auditar(
        &est,
        Auditoria::nova(&s.id, pessoa, "cadastro")
            .alvo(&s.host)
            .nivel3(nivel3_auditado),
    )
    .await;
    srv.banco
        .auditar(json!({"tipo": "servidor.cadastro", "servidor_id": s.id, "por": pessoa}));
    emitir_estado(srv, &s, None).await;

    if let Some(ref fp) = impressao_digital_sha256 {
        match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            confirmar_chave_operador(
                srv,
                pessoa,
                &s.id,
                fp,
                host_key_algoritmo.as_deref(),
                Some("confirmada no cadastro aprovado"),
                false,
            ),
        )
        .await
        {
            Ok(Ok(conf)) => {
                return Ok(json!({
                    "ok": true,
                    "servidor": conf["servidor"],
                    "chave_publica_openssh": publica,
                    "host_key_confirmada": true,
                }));
            }
            Ok(Err(e)) => {
                return Ok(json!({
                    "ok": true,
                    "servidor": visao_servidor(&s, PerfilAcesso::Operar, Vec::new()),
                    "chave_publica_openssh": publica,
                    "host_key_confirmada": false,
                    "aviso_host_key": e.mensagem,
                }));
            }
            Err(_) => {
                return Ok(json!({
                    "ok": true,
                    "servidor": visao_servidor(&s, PerfilAcesso::Operar, Vec::new()),
                    "chave_publica_openssh": publica,
                    "host_key_confirmada": false,
                    "aviso_host_key": "Servidor cadastrado, mas a verificação automática da host key excedeu 15 s; confirme a chave quando o servidor estiver acessível.",
                }));
            }
        }
    }

    Ok(json!({
        "ok": true,
        "servidor": visao_servidor(&s, PerfilAcesso::Operar, Vec::new()),
        "chave_publica_openssh": publica,
    }))
}

pub(crate) async fn atualizar_servidor_operador(
    srv: &Srv,
    pessoa: &str,
    id_ou_slug: &str,
    patch_val: &Value,
    ensaiar: bool,
    preservar_acesso_livre: bool,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let s0 = buscar_servidor(&est, id_ou_slug).await?;
    let obj_in = patch_val
        .as_object()
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "Patch deve ser objeto."))?;
    let mut limpo = serde_json::Map::new();
    for k in CAMPOS_PATCH_SERVIDOR {
        if *k == "etag" || (preservar_acesso_livre && *k == "acesso_livre_agentes") {
            continue;
        }
        if let Some(v) = obj_in.get(*k) {
            if *k == "porta" {
                if let Some(p) = srv_obj_u16(obj_in, "porta")? {
                    limpo.insert((*k).to_owned(), json!(p));
                }
            } else if matches!(
                *k,
                "usuario_restrito_ro"
                    | "permitir_destino_privado"
                    | "permitir_loopback"
                    | "pausado"
            ) {
                if let Some(b) = srv_obj_bool(obj_in, k) {
                    limpo.insert((*k).to_owned(), json!(b));
                }
            } else if matches!(
                *k,
                "pastas_permitidas" | "tuneis_destinos_permitidos" | "tags"
            ) {
                limpo.insert((*k).to_owned(), json!(srv_obj_lista(obj_in, k)));
            } else {
                limpo.insert((*k).to_owned(), v.clone());
            }
        }
    }
    if limpo.is_empty() {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "Nenhum campo válido informado para atualizar.",
        ));
    }
    let etag_alvo = srv_obj_str(obj_in, "etag").unwrap_or_else(|| s0.etag.clone());
    limpo.insert("etag".to_owned(), json!(etag_alvo));
    let nulos: Vec<&'static str> = [
        "bastion_id",
        "no_ponte_id",
        "hostname_access",
        "cf_access_token_cofre_id",
    ]
    .into_iter()
    .filter(|k| limpo.get(*k).is_some_and(Value::is_null))
    .collect();
    let mut patch: AtualizacaoServidorInput = serde_json::from_value(Value::Object(limpo.clone()))
        .map_err(|e| {
            erro_codigo(
                400,
                "servidor.campo_invalido",
                &format!("Patch inválido: {e}"),
            )
        })?;
    for k in nulos {
        match k {
            "bastion_id" => patch.bastion_id = Some(None),
            "no_ponte_id" => patch.no_ponte_id = Some(None),
            "hostname_access" => patch.hostname_access = Some(None),
            _ => patch.cf_access_token_cofre_id = Some(None),
        }
    }
    if preservar_acesso_livre && let Some(ref mut tags) = patch.tags {
        aplicar_tag_acesso_livre(tags, servidor_acesso_livre(&s0));
    }
    if patch.chave_cofre_id.is_some() || patch.chave_publica_openssh.is_some() {
        let cid = patch
            .chave_cofre_id
            .clone()
            .unwrap_or_else(|| s0.chave_cofre_id.clone());
        let derivada = chave_existente(srv, &cid).await?;
        if let Some(enviada) = patch.chave_publica_openssh.as_deref()
            && !mesma_publica_openssh(enviada, &derivada)
        {
            return Err(erro_codigo(
                400,
                "servidor.chave_publica_divergente",
                "A chave pública não corresponde à chave privada do Cofre.",
            ));
        }
        patch.chave_publica_openssh = Some(derivada);
    }
    if let Some(Some(ref cf_id)) = patch.cf_access_token_cofre_id {
        let transporte_efetivo = patch.transporte.unwrap_or(s0.transporte);
        if transporte_efetivo != ModoTransporte::CloudflaredAccess {
            return Err(erro_codigo(
                400,
                "servidor.cf_access_token_so_cloudflared",
                mensagem_de("servidor.cf_access_token_so_cloudflared"),
            ));
        }
        cf_access_token_existente(srv, cf_id).await?;
    }
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "acao": "atualizar",
            "servidor_id": s0.id,
            "slug": s0.slug,
            "campos": Value::Object(limpo),
        }));
    }
    let (s, teardown) = est
        .repo
        .atualizar_servidor(
            &s0.id,
            &patch,
            util::agora_unix(),
            est.cfg.ep13_02_habilitada,
        )
        .await
        .map_err(erro_recusa)?;
    if let Some(t) = teardown.as_ref() {
        aplicar_teardown(srv, &est, t, "alteracao").await;
    } else if s.pausado {
        est.pool.derrubar(&s.id).await;
    }
    auditar(
        &est,
        Auditoria::nova(&s.id, pessoa, "alteracao").nivel3(true),
    )
    .await;
    srv.banco
        .auditar(json!({"tipo": "servidor.alteracao", "servidor_id": s.id, "por": pessoa}));
    emitir_estado(srv, &s, Some(s0.estado_conexao)).await;
    Ok(json!({
        "ok": true,
        "servidor": visao_servidor(&s, PerfilAcesso::Operar, terminais_de(&est, &s.id, pessoa)),
    }))
}

pub(crate) async fn remover_servidor_operador(
    srv: &Srv,
    pessoa: &str,
    id_ou_slug: &str,
    revogar_chave_cofre: bool,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let s = buscar_servidor(&est, id_ou_slug).await?;
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "acao": "remover",
            "servidor_id": s.id,
            "slug": s.slug,
            "revogar_chave_cofre": revogar_chave_cofre,
        }));
    }
    let resumo = ResumoTeardown {
        servidores_afetados: vec![s.id.clone()],
        ..ResumoTeardown::default()
    };
    aplicar_teardown(srv, &est, &resumo, "remocao").await;
    est.repo
        .remover_servidor(&s.id, util::agora_unix())
        .await
        .map_err(erro_recusa)?;
    if revogar_chave_cofre {
        let _ = sqlx::query(
            "DELETE FROM chaves_cofre WHERE id = ?1 \
             AND NOT EXISTS (SELECT 1 FROM servidores_ssh WHERE chave_cofre_id = ?1 OR cf_access_token_cofre_id = ?1)",
        )
        .bind(&s.chave_cofre_id)
        .execute(srv.banco.pool_nucleo())
        .await;
    }
    auditar(&est, Auditoria::nova(&s.id, pessoa, "remocao").nivel3(true)).await;
    srv.banco
        .auditar(json!({"tipo": "servidor.remocao", "servidor_id": s.id, "por": pessoa}));
    Ok(json!({"ok": true, "removido": true, "servidor_id": s.id, "slug": s.slug}))
}

pub(crate) async fn sondar_host_key_operador(
    srv: &Srv,
    id_ou_slug: &str,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let s0 = buscar_servidor(&est, id_ou_slug).await?;
    let rota = rota_de(srv, &est, &s0).await?;
    let sonda = match est.pool.conector().sondar_host_key(&rota).await {
        Ok(s) => s,
        Err(e) => return Err(erro_ssh(srv, &est, e).await),
    };
    Ok(json!({
        "ok": true,
        "servidor_id": s0.id,
        "slug": s0.slug,
        "tipo_chave": sonda.chave.tipo_chave,
        "impressao_digital_sha256": sonda.chave.impressao_sha256,
        "algoritmo": sonda.chave.algoritmo,
        "chave_publica_openssh": sonda.chave.publica_openssh,
        "rtt_ms": sonda.rtt_ms,
    }))
}

pub(crate) async fn confirmar_chave_operador(
    srv: &Srv,
    pessoa: &str,
    id_ou_slug: &str,
    impressao_sha256: &str,
    algoritmo: Option<&str>,
    motivo: Option<&str>,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let s0 = buscar_servidor(&est, id_ou_slug).await?;
    let reconfirmacao = s0.estado_conexao == EstadoServidor::ChaveAlterada
        || s0.host_key_divergente_sha256.is_some();
    let rota = rota_de(srv, &est, &s0).await?;
    let sonda = match est.pool.conector().sondar_host_key(&rota).await {
        Ok(s) => s,
        Err(e) => return Err(erro_ssh(srv, &est, e).await),
    };
    if cripto::confirmar_impressao(&sonda.chave, impressao_sha256, algoritmo).is_err() {
        return Err(erro_codigo(
            409,
            "servidor.chave_divergente",
            mensagem_de("servidor.chave_divergente"),
        )
        .com_detalhes(json!({
            "impressao_digital_observada_sha256": sonda.chave.impressao_sha256,
            "algoritmo_observado": sonda.chave.algoritmo,
        })));
    }
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "acao": "confirmar_chave",
            "servidor_id": s0.id,
            "slug": s0.slug,
            "impressao_digital_sha256": sonda.chave.impressao_sha256,
            "algoritmo": sonda.chave.algoritmo,
        }));
    }
    let s = est
        .repo
        .confirmar_chave(
            &s0.id,
            impressao_sha256,
            &sonda.chave.impressao_sha256,
            &sonda.chave.algoritmo,
            &sonda.chave.publica_openssh,
            pessoa,
            reconfirmacao,
            false,
            util::agora_unix(),
        )
        .await
        .map_err(erro_recusa)?;
    est.pool.liberar_bloqueio(&s.id).await;
    auditar(
        &est,
        Auditoria::nova(&s.id, pessoa, "chave_confirmada")
            .nivel3(reconfirmacao)
            .detalhe(&format!(
                "anterior={} nova={} motivo={}",
                s0.host_key_sha256.as_deref().unwrap_or("-"),
                sonda.chave.impressao_sha256,
                motivo.unwrap_or("-")
            )),
    )
    .await;
    srv.banco
        .auditar(json!({"tipo": "servidor.chave_confirmada", "servidor_id": s.id, "por": pessoa}));
    emitir_estado(srv, &s, Some(s0.estado_conexao)).await;
    Ok(json!({
        "ok": true,
        "servidor": visao_servidor(&s, PerfilAcesso::Operar, Vec::new()),
    }))
}

pub(crate) async fn sondar_servidor_operador(
    srv: &Srv,
    id_ou_slug: &str,
    forcar: bool,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let s = buscar_servidor(&est, id_ou_slug).await?;
    sondar_comum(srv, &est, &s, forcar).await
}

pub(crate) async fn permissoes_servidor_operador(
    srv: &Srv,
    pessoa: &str,
    id_ou_slug: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let est = estado(srv)?;
    let s = buscar_servidor(&est, id_ou_slug).await?;
    let obj = dados
        .as_object()
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "Dados devem ser objeto."))?;
    let perfil_raw = srv_obj_str(obj, "perfil")
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "perfil é obrigatório."))?;
    let nivel = parse_perfil_acesso(&perfil_raw)?;
    let pessoa_alvo = srv_obj_str(obj, "pessoa_alvo");
    let func_alvo = obj.get("funcionario_id_alvo").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    });
    if pessoa_alvo.is_none() && func_alvo.is_none() {
        return Err(erro_codigo(
            400,
            "servidor.campo_invalido",
            "Informe pessoa_alvo ou funcionario_id_alvo.",
        ));
    }
    if ensaiar {
        return Ok(json!({
            "ok": true,
            "ensaio": true,
            "acao": "permissoes",
            "servidor_id": s.id,
            "slug": s.slug,
            "perfil": nivel,
            "pessoa_alvo": pessoa_alvo,
            "funcionario_id_alvo": func_alvo,
        }));
    }
    let agora = util::agora_unix();
    if let Some(fid) = func_alvo {
        let pastas = srv_obj_lista(obj, "pastas_permitidas");
        let perm = PermissaoFuncionario {
            funcionario_id: fid,
            nivel_permissao: nivel,
            pastas_permitidas: pastas,
            comandos_negados_extra: Vec::new(),
        };
        let resumo = est
            .repo
            .definir_permissoes_funcionarios(&s.id, &[perm], pessoa, agora)
            .await
            .map_err(erro_recusa)?;
        if !resumo.servidores_afetados.is_empty() {
            aplicar_teardown(srv, &est, &resumo, "permissao_revogada").await;
        }
    }
    if let Some(pa) = pessoa_alvo {
        let perm = PermissaoPessoa {
            pessoa: pa.clone(),
            nivel_permissao: nivel,
        };
        let resumo = est
            .repo
            .definir_permissao_pessoa(&s.id, &perm, pessoa, agora)
            .await
            .map_err(erro_recusa)?;
        if nivel < PerfilAcesso::OperarComAprovacao {
            fechar_vivos_da_pessoa(srv, &est, &s.id, &pa).await;
        }
        if !resumo.servidores_afetados.is_empty() {
            aplicar_teardown(srv, &est, &resumo, "permissao_revogada").await;
        }
    }
    auditar(
        &est,
        Auditoria::nova(&s.id, pessoa, "permissoes").nivel3(true),
    )
    .await;
    srv.banco
        .auditar(json!({"tipo": "servidor.permissoes", "servidor_id": s.id, "por": pessoa}));
    let (f, p) = ler_permissoes(&est, &s.id).await?;
    Ok(json!({"ok": true, "servidor_id": s.id, "permissoes": f, "pessoas": p}))
}

async fn extrair_fonte_chave_privada_servidor(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    obj: &serde_json::Map<String, Value>,
) -> Result<Option<(Zeroizing<String>, String)>, Recusa> {
    let lit = srv_obj_str(obj, "chave_privada");
    let cofre = srv_obj_str(obj, "chave_privada_cofre");
    let env_arq = srv_obj_str(obj, "chave_privada_env_arquivo");
    let env_ch = srv_obj_str(obj, "chave_privada_env_chave");
    let fontes = u8::from(lit.is_some())
        + u8::from(cofre.is_some())
        + u8::from(env_arq.is_some() || env_ch.is_some());
    if fontes > 1 {
        return Err(Recusa::entrada_invalida(
            "Informe apenas uma fonte de chave_privada.",
        ));
    }
    if let Some(pem) = lit {
        return Ok(Some((Zeroizing::new(pem), "literal (redigida)".to_owned())));
    }
    if let Some(nome) = cofre {
        let f = crate::admin_chat::FonteSegredoChat::Cofre(nome);
        return Ok(Some(
            crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?,
        ));
    }
    if env_arq.is_some() || env_ch.is_some() {
        let (Some(caminho), Some(chave)) = (env_arq, env_ch) else {
            return Err(Recusa::entrada_invalida(
                "Informe chave_privada_env_arquivo e chave_privada_env_chave juntos.",
            ));
        };
        let f = crate::admin_chat::FonteSegredoChat::EnvArquivo { caminho, chave };
        return Ok(Some(
            crate::admin_chat::resolver_segredo_chat(srv, chamador, &f).await?,
        ));
    }
    Ok(None)
}

fn formatar_valor_previa(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            let (cortado, trunc) = cortar_chars(s, 120);
            let limpo = cortado.replace(['\r', '\n'], " ");
            if trunc {
                format!("\"{limpo}…\"")
            } else {
                format!("\"{limpo}\"")
            }
        }
        Value::Array(arr) => {
            let itens: Vec<String> = arr.iter().take(20).map(formatar_valor_previa).collect();
            if arr.len() > 20 {
                format!("[{}, … (+{})]", itens.join(", "), arr.len() - 20)
            } else {
                format!("[{}]", itens.join(", "))
            }
        }
        Value::Object(_) => {
            let raw = v.to_string();
            let (cortado, trunc) = cortar_chars(&raw, 120);
            if trunc { format!("{cortado}…") } else { cortado }
        }
    }
}

async fn preparar_mutacao_admin_chat_servidor(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    acao: &str,
    obj: &serde_json::Map<String, Value>,
) -> Result<(String, String, Value, Value), Recusa> {
    match acao {
        "criar" => {
            recusar_acesso_livre_em_pedido_agente(obj)?;
            let nome = srv_obj_str(obj, "nome")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"nome\" obrigatório."))?;
            let host = srv_obj_str(obj, "host")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"host\" obrigatório."))?;
            let usuario = srv_obj_str(obj, "usuario_remoto")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"usuario_remoto\" obrigatório."))?;
            let slug = srv_obj_str(obj, "slug").unwrap_or_else(|| slug_de(&nome));
            let transporte = srv_obj_str(obj, "transporte").unwrap_or_else(|| "direto".to_owned());
            let ambiente = srv_obj_str(obj, "ambiente").unwrap_or_else(|| "outro".to_owned());
            let origem =
                srv_obj_str(obj, "origem_chave").unwrap_or_else(|| "gerada_cofre".to_owned());
            let porta = srv_obj_u16(obj, "porta").map_err(recusa_de)?.unwrap_or(22);

            let mut carga = json!({
                "nome": nome,
                "slug": slug,
                "host": host,
                "porta": porta,
                "usuario_remoto": usuario,
                "transporte": transporte,
                "ambiente": ambiente,
                "origem_chave": origem,
            });
            let mut params = carga.clone();
            for k in [
                "descricao",
                "hostname_access",
                "cf_access_token_cofre_id",
                "bastion_id",
                "no_ponte_id",
                "cofre_destino_id",
                "chave_id",
                "pasta_padrao",
                "visibilidade_pessoas",
                "impressao_digital_sha256",
                "host_key_algoritmo",
            ] {
                if let Some(v) = srv_obj_str(obj, k) {
                    carga[k] = json!(v);
                    params[k] = json!(v);
                }
            }
            for k in [
                "usuario_restrito_ro",
                "permitir_destino_privado",
                "permitir_loopback",
            ] {
                if let Some(b) = srv_obj_bool(obj, k) {
                    carga[k] = json!(b);
                    params[k] = json!(b);
                }
            }
            for k in ["pastas_permitidas", "tags"] {
                let l = srv_obj_lista(obj, k);
                if !l.is_empty() {
                    carga[k] = json!(l);
                    params[k] = json!(l);
                }
            }
            // A mesma validação da execução, antes de o pedido virar cartão e sem abrir o
            // Cofre: campo inválido, `cofre_existente` sem `chave_id` ou slug já usado volta na hora.
            let est = estado(srv).map_err(recusa_de)?;
            let campos = carga
                .as_object()
                .ok_or_else(|| Recusa::entrada_invalida("Carga de servidor inválida."))?;
            let lido =
                ler_cadastro_operador(campos, est.cfg.ep13_02_habilitada).map_err(recusa_de)?;
            recusar_slug_duplicado(&est, &lido.input.slug)
                .await
                .map_err(recusa_de)?;
            let fonte_chave = extrair_fonte_chave_privada_servidor(srv, chamador, obj).await?;
            if lido.input.origem_chave == OrigemChave::ImportadaCofre && fonte_chave.is_none() {
                return Err(Recusa::entrada_invalida(
                    "servidor.campo_invalido: origem_chave \"importada_cofre\" exige a chave privada (\"chave_privada_cofre\", ou \"chave_privada_env_arquivo\" com \"chave_privada_env_chave\").",
                ));
            }
            if let Some((pem, rot)) = fonte_chave {
                carga["chave_privada"] = json!(pem.as_str());
                params["chave_privada_fonte"] = json!(rot);
            }
            if let Some(pp) = srv_obj_str(obj, "passphrase") {
                carga["passphrase"] = json!(pp);
                params["passphrase_fonte"] = json!("literal (redigida)");
            }
            let titulo = format!("Cadastrar servidor SSH: {slug}");
            let sufixo_hk = lido
                .impressao_digital_sha256
                .as_deref()
                .map(|fp| format!(", host_key={fp}"))
                .unwrap_or_default();
            let sufixo_tags = if lido.input.tags.is_empty() {
                ", tags=[]".to_owned()
            } else {
                format!(", tags=[{}]", lido.input.tags.join(", "))
            };
            let previa = format!(
                "Criar servidor SSH \"{nome}\" ({slug}): {usuario}@{host}:{porta} via {transporte} (ambiente={ambiente}, chave={origem}{sufixo_hk}{sufixo_tags})."
            );
            Ok((titulo, previa, params, carga))
        }
        "atualizar" => {
            recusar_acesso_livre_em_pedido_agente(obj)?;
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"servidor\" (id ou slug)."))?;
            let mut patch = serde_json::Map::new();
            for k in CAMPOS_PATCH_SERVIDOR {
                if *k == "etag" || *k == "acesso_livre_agentes" {
                    continue;
                }
                if let Some(v) = obj.get(*k) {
                    patch.insert((*k).to_owned(), v.clone());
                }
            }
            if patch.is_empty() {
                return Err(Recusa::entrada_invalida(
                    "Informe ao menos um campo para atualizar.",
                ));
            }
            let mut chaves: Vec<&String> = patch.keys().collect();
            chaves.sort();
            let detalhes: Vec<String> = chaves
                .into_iter()
                .map(|k| format!("{k}={}", formatar_valor_previa(&patch[k])))
                .collect();
            let carga = json!({ "servidor": alvo, "patch": Value::Object(patch.clone()) });
            let params = carga.clone();
            let titulo = format!("Atualizar servidor SSH: {alvo}");
            let previa = format!(
                "Atualizar servidor SSH \"{alvo}\" ({} campo(s)): {}.",
                patch.len(),
                detalhes.join(", ")
            );
            Ok((titulo, previa, params, carga))
        }
        "remover" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"servidor\" (id ou slug)."))?;
            let revogar = srv_obj_bool(obj, "revogar_chave_cofre").unwrap_or(false);
            let carga = json!({ "servidor": alvo, "revogar_chave_cofre": revogar });
            let params = carga.clone();
            let titulo = format!("Remover servidor SSH: {alvo}");
            let previa =
                format!("Remover servidor SSH \"{alvo}\" (revogar_chave_cofre={revogar}).");
            Ok((titulo, previa, params, carga))
        }
        "confirmar_chave" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"servidor\" (id ou slug)."))?;
            let fp = srv_obj_str(obj, "impressao_digital_sha256")
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"impressao_digital_sha256\"."))?;
            let alg = srv_obj_str(obj, "host_key_algoritmo");
            let mot = srv_obj_str(obj, "motivo_reconfirmacao");
            let carga = json!({
                "servidor": alvo,
                "impressao_digital_sha256": fp,
                "host_key_algoritmo": alg,
                "motivo_reconfirmacao": mot,
            });
            let params = carga.clone();
            let titulo = format!("Confirmar host key SSH: {alvo}");
            let previa = format!("Confirmar impressão digital SHA-256 de \"{alvo}\": {fp}");
            Ok((titulo, previa, params, carga))
        }
        "permissoes" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"servidor\" (id ou slug)."))?;
            let perfil = srv_obj_str(obj, "perfil")
                .ok_or_else(|| Recusa::entrada_invalida("Informe \"perfil\"."))?;
            let mut carga = json!({ "servidor": alvo, "perfil": perfil });
            if let Some(pa) = srv_obj_str(obj, "pessoa_alvo") {
                carga["pessoa_alvo"] = json!(pa);
            }
            if let Some(fid) = obj.get("funcionario_id_alvo").and_then(Value::as_i64) {
                carga["funcionario_id_alvo"] = json!(fid);
            }
            let pastas = srv_obj_lista(obj, "pastas_permitidas");
            if !pastas.is_empty() {
                carga["pastas_permitidas"] = json!(pastas);
            }
            let params = carga.clone();
            let titulo = format!("Alterar permissões SSH: {alvo}");
            let previa = format!("Definir perfil \"{perfil}\" no servidor \"{alvo}\".");
            Ok((titulo, previa, params, carga))
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Ação de servidor_gerenciar inválida: \"{outro}\"."
        ))),
    }
}

pub(crate) async fn executar_mutacao_admin_chat(
    srv: &Srv,
    chamador: &crate::admin_chat::ChamadorAdminChat,
    acao: &str,
    carga: &Value,
) -> Result<Value, Recusa> {
    let obj = carga
        .as_object()
        .ok_or_else(|| Recusa::entrada_invalida("Carga de servidor inválida."))?;
    match acao {
        "criar" => {
            recusar_acesso_livre_em_pedido_agente(obj)?;
            criar_servidor_operador(srv, &chamador.pessoa, carga, false, true)
                .await
                .map_err(recusa_de)
        }
        "atualizar" => {
            let alvo = srv_obj_str(obj, "servidor")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"servidor\" ausente."))?;
            let patch = obj
                .get("patch")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"patch\" ausente."))?;
            let patch_obj = patch
                .as_object()
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"patch\" deve ser objeto."))?;
            recusar_acesso_livre_em_pedido_agente(patch_obj)?;
            atualizar_servidor_operador(srv, &chamador.pessoa, &alvo, patch, false, true)
                .await
                .map_err(recusa_de)
        }
        "remover" => {
            let alvo = srv_obj_str(obj, "servidor")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"servidor\" ausente."))?;
            let rev = srv_obj_bool(obj, "revogar_chave_cofre").unwrap_or(false);
            remover_servidor_operador(srv, &chamador.pessoa, &alvo, rev, false)
                .await
                .map_err(recusa_de)
        }
        "confirmar_chave" => {
            let alvo = srv_obj_str(obj, "servidor")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"servidor\" ausente."))?;
            let fp = srv_obj_str(obj, "impressao_digital_sha256").ok_or_else(|| {
                Recusa::entrada_invalida("Campo \"impressao_digital_sha256\" ausente.")
            })?;
            let alg = srv_obj_str(obj, "host_key_algoritmo");
            let mot = srv_obj_str(obj, "motivo_reconfirmacao");
            confirmar_chave_operador(
                srv,
                &chamador.pessoa,
                &alvo,
                &fp,
                alg.as_deref(),
                mot.as_deref(),
                false,
            )
            .await
            .map_err(recusa_de)
        }
        "permissoes" => {
            let alvo = srv_obj_str(obj, "servidor")
                .ok_or_else(|| Recusa::entrada_invalida("Campo \"servidor\" ausente."))?;
            permissoes_servidor_operador(srv, &chamador.pessoa, &alvo, carga, false)
                .await
                .map_err(recusa_de)
        }
        outro => Err(Recusa::entrada_invalida(format!(
            "Ação administrativa de servidor inválida: \"{outro}\"."
        ))),
    }
}

pub(crate) async fn operar_servidor(
    srv: &Srv,
    pessoa: &str,
    acao: &str,
    dados: &Value,
    ensaiar: bool,
) -> Result<Value, ErroApi> {
    let obj = dados
        .as_object()
        .ok_or_else(|| erro_codigo(400, "servidor.campo_invalido", "Dados devem ser objeto."))?;
    match acao {
        "listar" => listar_servidores_operador(srv).await,
        "criar" => criar_servidor_operador(srv, pessoa, dados, ensaiar, false).await,
        "atualizar" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| {
                    erro_codigo(400, "servidor.campo_invalido", "Informe --servidor.")
                })?;
            atualizar_servidor_operador(srv, pessoa, &alvo, dados, ensaiar, false).await
        }
        "remover" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| {
                    erro_codigo(400, "servidor.campo_invalido", "Informe --servidor.")
                })?;
            let rev = srv_obj_bool(obj, "revogar_chave_cofre").unwrap_or(false);
            remover_servidor_operador(srv, pessoa, &alvo, rev, ensaiar).await
        }
        "sondar-host-key" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| {
                    erro_codigo(400, "servidor.campo_invalido", "Informe --servidor.")
                })?;
            sondar_host_key_operador(srv, &alvo).await
        }
        "confirmar-chave" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| {
                    erro_codigo(400, "servidor.campo_invalido", "Informe --servidor.")
                })?;
            let fp = srv_obj_str(obj, "impressao_digital_sha256").ok_or_else(|| {
                erro_codigo(
                    400,
                    "servidor.campo_invalido",
                    "Informe --impressao-digital-sha256.",
                )
            })?;
            let alg = srv_obj_str(obj, "host_key_algoritmo");
            let mot = srv_obj_str(obj, "motivo_reconfirmacao");
            confirmar_chave_operador(
                srv,
                pessoa,
                &alvo,
                &fp,
                alg.as_deref(),
                mot.as_deref(),
                ensaiar,
            )
            .await
        }
        "sondar" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| {
                    erro_codigo(400, "servidor.campo_invalido", "Informe --servidor.")
                })?;
            let forcar = srv_obj_bool(obj, "forcar").unwrap_or(true);
            sondar_servidor_operador(srv, &alvo, forcar).await
        }
        "permissoes" => {
            let alvo = srv_obj_str(obj, "servidor")
                .or_else(|| srv_obj_str(obj, "slug"))
                .ok_or_else(|| {
                    erro_codigo(400, "servidor.campo_invalido", "Informe --servidor.")
                })?;
            permissoes_servidor_operador(srv, pessoa, &alvo, dados, ensaiar).await
        }
        outro => Err(erro_codigo(
            400,
            "operador.acao_desconhecida",
            &format!("Ação de servidor desconhecida: {outro}."),
        )),
    }
}

#[cfg(test)]
mod testes_auditoria_operacoes {
    use super::*;

    #[test]
    fn operacoes_s24_mapeiam_para_check_de_servidores_ssh_auditoria() {
        const PERMITIDAS: &[&str] = &[
            "cadastro",
            "alteracao",
            "remocao",
            "testar_chave",
            "chave_confirmada",
            "chave_alterada",
            "permissoes",
            "importar_config",
            "sonda",
            "exec",
            "tarefa_iniciar",
            "tarefa_ver",
            "tarefa_parar",
            "sftp_listar",
            "sftp_ler",
            "sftp_stat",
            "sftp_escrever",
            "sftp_enviar",
            "sftp_baixar",
            "terminal_abrir",
            "terminal_fechar",
            "tunel_abrir",
            "tunel_fechar",
            "tunel_expirar",
            "pedido_s24_decidido",
            "recusa_seguranca",
        ];
        for op in [
            OperacaoS24::Executar,
            OperacaoS24::TarefaIniciar,
            OperacaoS24::TarefaParar,
            OperacaoS24::SftpEscrever,
            OperacaoS24::SftpEnviar,
            OperacaoS24::TunelAbrir,
            OperacaoS24::TunelFechar,
        ] {
            let nome = operacao_s24_para_auditoria(op);
            assert!(
                PERMITIDAS.contains(&nome),
                "operacao de auditoria fora do CHECK: {nome}"
            );
        }
        assert_eq!(operacao_s24_para_auditoria(OperacaoS24::Executar), "exec");
    }

    #[test]
    fn execucao_s24_bem_sucedida_rejeita_erro_codigo_nao_zero_e_sinal() {
        // Caso #102913 / #102917: tunel_abrir falhou com servidor.tunel_uds_indisponivel.
        assert!(!execucao_s24_bem_sucedida(
            OperacaoS24::TunelAbrir,
            false,
            &json!({"ok": false, "codigo": "servidor.tunel_uds_indisponivel", "mensagem": "Sem usuário"}),
        ));
        // Caso #102952: executar retornou Ok(v) com ok=true, mas codigo_saida=1.
        assert!(!execucao_s24_bem_sucedida(
            OperacaoS24::Executar,
            true,
            &json!({"ok": true, "codigo_saida": 1, "sinal": null, "duracao_ms": 769}),
        ));
        // Comando encerrado por sinal ou sem codigo_saida=0 também não conta como sucesso.
        assert!(!execucao_s24_bem_sucedida(
            OperacaoS24::Executar,
            true,
            &json!({"ok": true, "codigo_saida": null, "sinal": "KILL"}),
        ));
        assert!(!execucao_s24_bem_sucedida(
            OperacaoS24::Executar,
            true,
            &json!({"ok": true, "codigo_saida": null, "sinal": null}),
        ));
        // Caso legítimo: executar com codigo_saida=0 e sem sinal.
        assert!(execucao_s24_bem_sucedida(
            OperacaoS24::Executar,
            true,
            &json!({"ok": true, "codigo_saida": 0, "sinal": null, "duracao_ms": 42}),
        ));
        // Outras operações com ok_carga=true e sem ok=false contam como sucesso
        // (inclusive TarefaParar cujo codigo_saida é o status do processo encerrado).
        assert!(execucao_s24_bem_sucedida(
            OperacaoS24::TunelFechar,
            true,
            &json!({"tunel_id": "tnl_1", "estado": "encerrado"}),
        ));
        assert!(execucao_s24_bem_sucedida(
            OperacaoS24::TarefaParar,
            true,
            &json!({"tarefa_id": "stf_1", "estado": "parada", "codigo_saida": 143}),
        ));
        assert!(!execucao_s24_bem_sucedida(
            OperacaoS24::SftpEscrever,
            true,
            &json!({"ok": false}),
        ));
    }

    #[test]
    fn contar_opcoes_e_mencao_sp24_distinguem_pedido_antigo_de_novo() {
        assert_eq!(contar_opcoes_duvida(""), 0);
        assert_eq!(contar_opcoes_duvida("[]"), 0);
        assert_eq!(contar_opcoes_duvida("[\"Aprovar\"]"), 1);
        assert_eq!(contar_opcoes_duvida("[\"Op A\",\"Op B\"]"), 2);
        assert_eq!(
            contar_opcoes_duvida("[{\"rotulo\":\"Sim\"},{\"rotulo\":\"Não\"}]"),
            2
        );

        // Molde #102952: pergunta menciona o pedido antigo, NÃO o pedido novo aprovado.
        assert!(!duvida_menciona_pedido_s24(
            "Reabertura #102917",
            "Reabertura da dúvida (falhou no antigo sp24_8c177a6558e5136f3a03e299).",
            "",
            "[\"Não\",\"Sim\",\"Sim ver antes\"]",
            "sp24_9de4521d134e416901018715",
            "sp24_9de4521d134e416901018715",
        ));
        // Citação exata no texto ou nas opções é reconhecida; prefixo parcial não.
        assert!(duvida_menciona_pedido_s24(
            "",
            "Aprove sp24_9de4521d134e416901018715 para continuar.",
            "",
            "[\"Sim\",\"Não\"]",
            "sp24_9de4521d134e416901018715",
            "sp24_9de4521d134e416901018715",
        ));
        assert!(!duvida_menciona_pedido_s24(
            "",
            "Aprove sp24_9de4521d134e416901018715extra para continuar.",
            "",
            "[\"Sim\",\"Não\"]",
            "sp24_9de4521d134e416901018715",
            "sp24_9de4521d134e416901018715",
        ));
        // Reemissão: dúvida cita o pedido original e execução ocorre no filho reemitido.
        assert!(duvida_menciona_pedido_s24(
            "",
            "Reautorize sp24_orig0000000000000001.",
            "",
            "[\"Sim\",\"Não\"]",
            "sp24_orig0000000000000001",
            "sp24_filho000000000000002",
        ));
    }
}
