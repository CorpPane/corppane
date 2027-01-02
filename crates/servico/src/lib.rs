//! Servidor do contrato do motor (Caderno 1, partes 1 e 2).
//!
//! Módulos e requisitos (detalhe em `PROVENANCE.md`):
//! - `config`: configuração; fora do laço local, TLS 1.3 nos dois ouvintes
//!   (P-36).
//! - `seguranca`: o filtro HTTP antes das rotas (S-5 a S-7, S-44, S-45).
//! - `ouvinte`: a interface de consumo em claro (laço local) ou TLS 1.3.
//! - `ferramentas`: credenciais de servidores de ferramentas (S-25 a S-28).
//! - `retencao`: retenção e limpeza (S-38).
//! - `banco`: armazenamento unificado em SQLite (`nucleo.db`, `eventos.db`,
//!   `busca.db`, com outbox transacional; CM-2).
//! - `chave`: identidade do servidor, Ed25519 em arquivo `0600` (S-9).
//! - `autenticacao`: pessoa e tokens por resumo (S-4, S-5).
//! - `canal`: canal dos nós em WebSocket sobre TLS 1.3: pareamento, aperto
//!   de mão, renovação, revogação e eventos (S-10, S-11, S-13 a S-19, S-32,
//!   S-34, S-36).
//! - `comandos`: encaminhamento com idempotência (S-29 a S-31).
//! - `projecao`: estado atual de nós, sessões e permissões (S-35).
//! - `api`: interface de consumo HTTP JSON e fluxo ao vivo (S-8, S-12,
//!   S-14, S-21 a S-24, S-39, S-41 a S-44).
//! - `api_v1`: contrato HTTP/SSE fechado `/api/v1/*` sobre a mesma camada
//!   (Caderno 2, C-2, C-9, C-18 a C-26).
//! - `sessao_web`: login mínimo de navegador com Argon2id, cookie,
//!   força bruta e saída que derruba fluxos (C-10 a C-17).
//! - `web`: ativos embutidos, `--pasta-ativos`, cache, compressão,
//!   roteamento e cabeçalhos (C-4 a C-8).
//! - I-2 (cadernos 3 a 7 e 11 ligados ao HTTP): `c3_*`, `c4_*`, `c5_*`, `c6_*`,
//!   `c7_*`, `c8_instalacao` e `c11_rede`, um módulo por fatia; `i2_comum` (peças comuns),
//!   `i2_manutencao` (laço de manutenção) e `config_cadernos` (`[cadernos]`).
//!
//! Esta crate não depende de `motor` nem de `motor-acp` (S-1, M-60). O que
//! ela sabe de um nó vem pelo contrato (S-3).

// O `json!` de `servidores_rotas::visao_servidor` passa do limite padrão de expansão (128).
#![recursion_limit = "256"]

pub mod admin_chat;
pub mod agentes_catalogo;
pub mod agentes_concessoes;
pub mod agentes_contas;
pub mod agentes_cotas_ativas;
pub(crate) mod agentes_importar_cli;
pub mod agentes_limites;
pub mod agentes_ping;
pub mod agentes_redefinicao;
pub mod agentes_repasse;
pub mod agentes_rotas;
pub mod agentes_rotas_extra;
pub mod agentes_url;
pub mod ajudante_cliente;
mod alocador;
pub mod anexo_entrega;
pub mod api;
pub mod api_v1;
pub mod apps;
pub mod areas;
pub(crate) mod arquivo_no;
pub mod arquivos;
pub mod arquivos_mini;
pub mod arquivos_pdf;
pub mod autenticacao;
pub mod backup_r2_exec;
pub mod backup_r2_s3;
pub mod banco;
pub mod benchmarks_sync;
pub mod borda;
pub mod borda_access;
pub mod borda_cloudflare;
pub mod borda_turnstile;
pub mod busca_v1;
pub mod c11_rede;
pub mod c3_admin;
pub mod c3_conta;
pub mod c3_pessoas;
pub mod c4_apps;
pub mod c4_caminho;
pub mod c4_estatico;
pub mod c4_plugins;
pub mod c4_plugins_n3;
pub mod c4_ponte;
pub mod c4_proxy_caminho;
pub mod c4_roteador;
pub mod c5_cofres;
pub mod c5_conteudo;
pub mod c5_ditado;
pub mod c5_ideias;
pub mod c5_ideias_mcp;
pub mod c5_versoes;
pub mod c6_agenda;
pub mod c6_avisos;
pub mod c6_despacho_duvidas;
pub mod c6_executor;
pub mod c6_importar;
pub mod c7_conectores;
pub mod c7_conexoes;
pub mod c7_extensao;
pub mod c8_instalacao;
pub mod canal;
pub mod chave;
pub mod chaves_importar;
pub mod cofre_processo;
pub mod colab_rotas;
pub mod comandos;
pub mod config;
pub mod config_cadernos;
pub mod config_sistema;
pub mod consumo_importar;
pub mod convite;
pub mod desktop_arquivos;
pub mod distribuicao;
pub mod distribuicao_abertura;
pub mod distribuicao_rotas;
pub mod equipe;
pub mod equipe_v1;
pub mod ferramentas;
pub mod filtros_revisao_rotas;
pub mod gasto;
pub mod gasto_semanal;
pub mod handoff;
pub mod i2_comum;
pub mod i2_manutencao;
pub mod importar_redb;
pub mod instancia;
pub mod legado_sincronizar;
pub mod login_cli;
pub mod m1_aparelhos;
pub mod m1_delta;
pub mod m1_midias;
pub mod m1_primeira_entrada;
pub mod m1_push;
pub mod mcp_externo;
pub mod modelos_descoberta;
pub mod modo_reconciliar;
pub mod n3a_por_ti;
pub mod navegador;
pub mod nos_metricas;
pub mod nucleo;
pub mod nucleo_migracao;
pub mod nuvem_rotas;
pub(crate) mod operador_agenda;
pub mod operador_local;
pub(crate) mod operar_propor;
pub mod ouvinte;
pub mod projecao;
pub mod proxies_provedores;
pub mod proxies_rotas;
pub mod rede_aplicacao;
pub mod rede_coletor;
pub mod rede_filtro_l7;
pub mod reserva_modelos;
pub mod retencao;
pub mod roteador_externo;
pub mod script_texto;
pub mod seguranca;
pub mod servidores_rotas;
pub mod sessao_web;
pub(crate) mod sessoes_lote;
pub mod shell_rapido_rotas;
pub mod subir_v1;
pub mod terminal;
pub mod teto_script;
pub mod troca_agente;
pub mod util;
pub mod voz;
pub mod web;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use serde_json::Value;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use motor_contrato::identidade::ParDoNo;

/// Versões do contrato que este servidor fala (M-7, S-11).
pub const VERSOES: &[u32] = motor_contrato::contrato::VERSOES_CONTRATO;

/// O que se manda para a tarefa de uma conexão de nó.
#[derive(Debug)]
pub enum Saida {
    Texto(String),
    /// S-19: `recusado` assinado com `identidade_revogada`, e fecha.
    Revogar,
    /// S-17: outra conexão do mesmo nó assumiu.
    Substituida,
    /// Desligamento (S-40).
    Encerrar,
}

/// Um comando à espera de `resposta`.
pub struct Pendente {
    pub recebido: Arc<AtomicBool>,
    pub resposta: oneshot::Sender<Value>,
}

/// Uma conexão de nó autenticada.
pub struct Conexao {
    pub no: String,
    pub geracao: u64,
    pub saida: mpsc::UnboundedSender<Saida>,
    pub pendentes: Mutex<HashMap<String, Pendente>>,
    pub fechada: watch::Receiver<bool>,
    /// S-11: sem versão em comum, a conexão existe mas não recebe comando.
    pub compativel: bool,
}

/// Decisão sobre uma tentativa de pareamento.
#[derive(Debug)]
pub enum Decisao {
    Confirmada { no: String },
    Recusada,
}

/// Tentativa à espera de confirmação (S-13, S-14): só em memória o canal
/// para a conexão; o registro fica no banco.
pub struct Espera {
    pub decisao: oneshot::Sender<Decisao>,
}

/// Um evento gravado, pronto para o fluxo ao vivo (S-41, CM-29).
#[derive(Debug, Clone)]
pub struct AoVivo {
    pub seq_global: u64,
    pub evento_id: u64,
    pub sessao: Option<String>,
    pub envelope: Arc<Value>,
}

/// Aviso global sem `evento_id` (C-21, CM-29): conexão de nó, `no.estado`,
/// pareamento e mudanças de área, entregue só a quem pode ver.
#[derive(Debug, Clone)]
pub struct Aviso {
    pub seq_global: Option<u64>,
    pub nome: String,
    pub dados: Value,
    pub publico: Publico,
}

#[derive(Debug, Clone)]
pub enum Publico {
    /// Quem vê o nó na lista: dono, autorizados e administrador.
    No(String),
    /// Detalhe de `no.estado`: só dono e autorizados (S-22).
    DetalheDoNo(String),
    /// Pareamento: só quem criou o código ou administrador (S-13).
    Pareamento(String),
    /// Atualização de equipe multi-agente: só a pessoa dona das sessões (S-23).
    Pessoa(String),
    /// Evento de domínio N2 / área: entregue só a membros ativos da área (e à pessoa alvo, se houver) (PS-C1).
    Area {
        area: String,
        pessoa: Option<String>,
    },
    ///  (`sessao.situacao`): só quem vê a sessão do servidor (dono, nó e área, como a
    /// lista de sessões) e é a mesma pessoa do e-mail da conversa.
    Sessao { sessao: String, pessoa: String },
}

#[derive(Debug, Clone)]
pub struct AberturaEmVoo {
    pub id: u64,
    pub pessoa: String,
    pub area: Option<String>,
    pub sessao_mae: Option<String>,
    pub delegacao: Option<Value>,
    pub tarefa_id: Option<String>,
    pub item_id: Option<i64>,
    pub dados: Value,
    pub conta_resolvida: Option<(String, crate::agentes_contas::ContaResolvida)>,
    pub chave: Option<String>,
    pub resumo_conteudo: String,
    pub geracao_conexao: u64,
    pub criada_em: Instant,
    pub reconectou_em: Option<Instant>,
    pub cmd_ids: Vec<String>,
}

/// Abertura `202` que saiu da vaga ativa (ex.: após queda e reconexão), mantida
/// por prazo limitado indexada por `cmd_id` caso uma resposta tardia ainda chegue.
#[derive(Debug, Clone)]
pub struct AberturaTardia {
    pub no: String,
    pub abertura: AberturaEmVoo,
    pub expira_em: Instant,
}

/// Resultado compartilhado entre chamadas concorrentes de `POST /api/v1/nos/{no}/sondar`.
pub type ResultadoSonda = Result<Value, api::ErroApi>;
/// Assinatura de leitura de uma sondagem em voo por `(no, agente)`.
pub type SondaEmVooRx = watch::Receiver<Option<ResultadoSonda>>;

pub struct Srv {
    pub cfg: config::Config,
    pub chave: ParDoNo,
    pub servidor: String,
    pub banco: banco::Banco,
    pub aut: autenticacao::Provedores,
    /// S-45: escritas e aberturas por pessoa.
    pub taxa: seguranca::Taxa,
    /// S-45: fluxos ao vivo por pessoa e comandos em voo por nó.
    pub fluxos: Arc<seguranca::Vagas>,
    pub comandos_no: Arc<seguranca::Vagas>,
    /// PS-A11: streams simultâneos de arquivos (`<= 8`/pessoa, `<= 48` global).
    pub streams_arquivos: Arc<seguranca::Vagas>,
    /// M1: buscas simultâneas de arquivos (`<= 2`/pessoa, `<= 8` global).
    pub buscas_arquivos: Arc<seguranca::Vagas>,
    /// M1: consultas git `/versoes` simultâneas (`<= 2`/pessoa, `<= 6` global).
    pub versoes_arquivos: Arc<seguranca::Vagas>,
    /// M1: listagens `/arvore` simultâneas (`<= 6`/pessoa, `<= 24` global).
    pub arvores_arquivos: Arc<seguranca::Vagas>,
    /// PS-A12: rasterizações simultâneas de PDF (`1`/pessoa, `<= 2` global, fila limitada).
    pub renders_pdf: Arc<arquivos_pdf::FilaRendersPdf>,
    /// PS-A12: cache LRU efêmero de PDF em `<pasta_dados>/cache-pdf` (`0700`, `<= 256 MiB`).
    pub cache_pdf: Arc<arquivos_pdf::CachePdf>,
    /// Visualizador de mídia: miniaturas simultâneas (`1`/pessoa, `<= 2` global, fila limitada).
    pub renders_mini: Arc<arquivos_pdf::FilaRendersPdf>,
    /// Visualizador de mídia: cache LRU de miniaturas em `<pasta_dados>/cache-mini` (`0700`,
    /// `<= 256 MiB`); a chave leva origem e dono, e só é lido depois da autorização.
    pub cache_mini: Arc<arquivos_pdf::CachePdf>,
    pub conexoes: Mutex<HashMap<String, Arc<Conexao>>>,
    pub esperas: Mutex<HashMap<String, Espera>>,
    pub ao_vivo: broadcast::Sender<AoVivo>,
    /// Ordem das leituras e gravações das falhas de pareamento (S-15).
    pub falhas_pareamento: Mutex<()>,
    /// S-26/S-25 e dono da sessão: uma abertura em voo por nó.
    pub aberturas: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<String>>>>>,
    /// Sinal de conclusão da abertura em voo por nó (acorda aberturas após 202).
    pub abertura_sinal: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    /// Quem está abrindo sessão em cada nó agora (dono e vínculo multi-agente da `sessao.aberta`).
    pub em_voo: Mutex<HashMap<String, AberturaEmVoo>>,
    /// Aberturas `202` arquivadas por `cmd_id` para reconciliar respostas muito tardias.
    pub aberturas_tardias: Mutex<HashMap<String, AberturaTardia>>,
    /// : origem estrutural (`de_conversa`) das falas de outra conversa à espera do
    /// `turno.inicio` que as leva (por hash do texto entregue).
    pub origens_de_conversa: crate::nucleo::origem::Origens,
    /// S-25: a abertura com servidores de ferramentas em voo em cada nó.
    pub ferramentas_em_voo: Mutex<HashMap<String, ferramentas::EmVoo>>,
    /// Coalesce sondagens simultâneas (`agente.sondar`) por `(no, agente)` sem cache pós-término.
    pub sondas_em_voo: Mutex<HashMap<(String, String), SondaEmVooRx>>,
    /// Gravação e publicação de eventos em ordem de `evento_id` (S-42).
    pub gravacao: Mutex<()>,
    /// Serializa leitura+envio de `equipe.atualizada` entre nós sem segurar `gravacao`.
    pub notificacao_equipe: Mutex<()>,
    pub desligando: AtomicBool,
    pub geracao: AtomicU64,
    pub endereco_nos: Mutex<Option<SocketAddr>>,
    /// C-4: ativos web (embutidos ou da pasta de desenvolvimento).
    pub ativos: web::Ativos,
    /// C-11 a C-14: sessões de navegador.
    pub web: sessao_web::EstadoWeb,
    /// C-21: avisos globais do fluxo `/api/v1/fluxo`.
    pub avisos: broadcast::Sender<Aviso>,
    /// Domínio N2 acoplado (ligado por padrão em `executar`; opcional em testes puros da casca).
    pub nucleo: OnceLock<Arc<nucleo::NucleoDominio>>,
    /// `C11-23`/`C11-24`: índice de bloqueios de camada 7 e escudo, consultados no filtro.
    pub filtro_l7: Arc<rede_filtro_l7::FiltroL7>,
    /// `C11-07`/`C11-32`: coletor sem privilégio (contagem por interface, exposição).
    pub coletor_rede: Arc<rede_coletor::ColetorRede>,
    /// Portão do Cloudflare Access na entrada do portal (`[cadernos.borda.access]`).
    pub borda_access: Arc<borda_access::PortaoAccess>,
    /// Turnstile no login e na senha de publicado (`[cadernos.borda.turnstile]`).
    pub turnstile: Arc<borda_turnstile::VerificadorTurnstile>,
    /// PS-C1: canais de derrubada imediata de fluxos SSE por `(pessoa_norm, area_id)`.
    derrubar_area: Mutex<HashMap<(String, String), watch::Sender<bool>>>,
    /// CM-28.3: maior `seq_global` efetivamente entregue pelo servidor a cada cliente/pessoa.
    entregues_seq: Mutex<HashMap<String, u64>>,
    /// C10 / C6: estado volátil e cofre de contas de agentes, login conduzido e travas por sessão.
    pub agentes: Arc<agentes_contas::EstadoAgentes>,
    /// F8 (`docs/contas-compartilhadas.md` §2.9): intermediário de repasse de chave de API
    /// compartilhada (repasses ativos, limites de taxa/concorrência e cancelamento na F6).
    pub repasse: Arc<agentes_repasse::GerenciadorRepasse>,
    /// M1-WIRE-1a: sessões de aparelho com DPoP e pareamento (`CADERNO-9`).
    pub clientes_nativos: Arc<m1_aparelhos::EstadoClientesNativos>,
    /// Só testes: `(capacidade, usado)` do volume de uploads no lugar do `statvfs` real, para o
    /// teto global do C5-11.4 não depender do disco da máquina. Vazio em produção; só entra por
    /// [`Srv::injetar_volume_uploads_de_teste`].
    volume_uploads_de_teste: OnceLock<(u64, u64)>,
    /// I3: certificado DER de `[instalacao] raiz_tls_nos`, lido uma vez na subida; vai no convite.
    pub raiz_tls_nos: Option<Vec<u8>>,
    /// C6-07..C6-11: estado de execuções em voo e teto de concorrência do executor A6.
    pub executor_a6: Arc<c6_executor::EstadoExecutorA6>,
    /// C6-26.1: acorda o despacho das dúvidas respondidas (`c6_despacho_duvidas`).
    pub despacho_duvidas: c6_despacho_duvidas::SinalDespachoDuvidas,
    /// D5: histórico de carga de cada nó (histerese da distribuição), por `no`.
    pub historico_carga: Mutex<HashMap<String, distribuicao::Historico>>,
    /// D5 (achado 5): travas da decisão por abertura lógica, em fatias fixas.
    pub travas_decisao: [tokio::sync::Mutex<()>; TRAVAS_DECISAO],
    /// Voz: ativo em tempo de execução quando `config_voz_json` habilita entrada por voz.
    pub voz_ativa: AtomicBool,
}

/// Fatias das travas de decisão da distribuição (`Srv::trava_de_decisao`).
pub const TRAVAS_DECISAO: usize = 32;

/// Trava de `std` sem pânico: um pânico noutra tarefa não derruba esta.
pub fn travar<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// : cronômetro das fases da subida (só tempo, sem dado).
#[derive(Default)]
pub struct FasesSubida {
    ultima: Option<Instant>,
    fases: Vec<(String, u128)>,
}

impl FasesSubida {
    /// Cronômetro já correndo (a primeira fase conta daqui).
    pub fn iniciar() -> Self {
        Self {
            ultima: Some(Instant::now()),
            fases: Vec::new(),
        }
    }
    /// Fecha a fase que acabou agora com o nome dado.
    pub fn marcar(&mut self, nome: &str) {
        let agora = Instant::now();
        let desde = *self.ultima.get_or_insert(agora);
        self.fases
            .push((nome.to_owned(), agora.duration_since(desde).as_millis()));
        self.ultima = Some(agora);
    }
    pub fn texto(&self) -> String {
        self.fases
            .iter()
            .map(|(n, ms)| format!("{n} {ms} ms"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl Srv {
    pub fn novo(cfg: config::Config) -> Result<Arc<Srv>, String> {
        Self::novo_medindo(cfg, &mut FasesSubida::default())
    }

    /// [`Srv::novo`] marcando em `fases` o tempo de cada parte.
    pub fn novo_medindo(cfg: config::Config, fases: &mut FasesSubida) -> Result<Arc<Srv>, String> {
        let permite_pessoa_teste = cfg.token_pessoa_teste_permitido();
        if !permite_pessoa_teste
            && cfg
                .token
                .iter()
                .any(|t| t.tipo_ator == config::TipoAtor::Pessoa)
        {
            return Err(
                "[[token]] com tipo_ator = \"pessoa\" foi desativado (CM-3.1); use conta local com sessão de navegador ou token de serviço".to_owned(),
            );
        }
        // : gancho de teste da queda do `openat2` (em produção, `RestrictSUIDSGID=yes` dá
        // ENOSYS). Só em modo de teste no laço local; a queda continua confinada.
        if permite_pessoa_teste
            && std::env::var_os("NUCLEO_TESTE_QUEDA_OPENAT2").is_some_and(|v| v == "1")
        {
            nucleo_fundacao::confinado::forcar_queda_openat2();
        }
        // PS-A1: as raízes proibidas desta instalação valem também quando a config não
        // passou por `conferir` (montada em código, como nos testes).
        config::acrescentar_raizes_proibidas(&cfg.raizes_proibidas_extras);
        banco::pasta_privada(&cfg.pasta_dados)?;
        let raiz_areas = cfg
            .raiz_areas
            .clone()
            .unwrap_or_else(|| cfg.pasta_dados.join("areas"));
        let banco =
            banco::Banco::abrir_com_raiz(&cfg.pasta_dados.join("bancos"), Some(&raiz_areas))?;
        // Gancho exclusivo de teste (apenas com `token_pessoa_teste_permitido`, no laço local)
        // para reproduzir inicialização longa com soquetes herdados do systemd.
        if permite_pessoa_teste
            && let Some(ms) = std::env::var("ORQ_TESTE_ATRASO_BOOT_MS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&ms| ms > 0 && ms <= 30_000)
        {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        fases.marcar("bancos (migrações, esquema, quick_check, outbox)");
        let (chave, servidor, semente_srv) =
            chave::carregar_ou_gerar_com_semente(&cfg.pasta_dados, &banco)?;
        let agentes = Arc::new(agentes_contas::EstadoAgentes::da_config(
            &cfg,
            semente_srv.as_slice(),
        )?);
        let clientes_nativos = Arc::new(m1_aparelhos::EstadoClientesNativos::novo(
            agentes.cofre.clone(),
            semente_srv.as_slice(),
            cfg.cadernos.c3_pessoas.atestacao_android.politica(),
        )?);
        // S-26: aberturas em voo não sobrevivem a um reinício; as provisórias
        // que ficaram caem.
        banco.transacao(|tx| {
            ferramentas::revogar_tx(tx, "reinício do servidor", |c| c.provisoria)
        })?;
        fases.marcar("chave, cofre e aparelhos");
        let proxy = match &cfg.proxy_confiavel {
            Some(p) => Some(autenticacao::Proxy::novo(config::ler_chave_proxy(
                &p.chave,
            )?)),
            None => None,
        };
        let aut = autenticacao::Provedores {
            tokens: autenticacao::Tokens::da_config(&cfg.token),
            proxy,
        };
        let (tx, _) = broadcast::channel(1024);
        let (avisos, _) = broadcast::channel(256);
        let ativos = web::Ativos::carregar(cfg.pasta_ativos.as_deref())?;
        fases.marcar("ativos do portal");
        // C-11: o resumo de enfeite (conta inexistente) já pronto na subida,
        // para a primeira tentativa não custar o dobro.
        let _ = sessao_web::enfeite();
        // I3: a raiz do convite, lida e conferida uma vez (o arquivo pode sumir depois).
        let raiz_tls_nos = cfg
            .instalacao
            .raiz_tls_nos
            .as_deref()
            .map(instancia::ler_raiz_der)
            .transpose()?;
        let cache_pdf = Arc::new(arquivos_pdf::CachePdf::novo(
            cfg.pasta_dados.join("cache-pdf"),
        ));
        let cache_mini = Arc::new(arquivos_pdf::CachePdf::com_teto(
            cfg.pasta_dados.join("cache-mini"),
            arquivos_mini::MAX_CACHE_MINI_BYTES,
        ));
        let executor_a6 = Arc::new(c6_executor::EstadoExecutorA6::novo(
            cfg.cadernos.c6_agenda.max_concorrentes,
        ));
        fases.marcar("enfeite de senha e caches");
        Ok(Arc::new(Srv {
            cfg,
            chave,
            servidor,
            banco,
            aut,
            taxa: seguranca::Taxa::default(),
            fluxos: Arc::default(),
            comandos_no: Arc::default(),
            streams_arquivos: Arc::default(),
            buscas_arquivos: Arc::default(),
            versoes_arquivos: Arc::default(),
            arvores_arquivos: Arc::default(),
            renders_pdf: Arc::default(),
            cache_pdf,
            renders_mini: Arc::default(),
            cache_mini,
            conexoes: Mutex::new(HashMap::new()),
            esperas: Mutex::new(HashMap::new()),
            ao_vivo: tx,
            falhas_pareamento: Mutex::new(()),
            aberturas: Mutex::new(HashMap::new()),
            abertura_sinal: Mutex::new(HashMap::new()),
            em_voo: Mutex::new(HashMap::new()),
            aberturas_tardias: Mutex::new(HashMap::new()),
            origens_de_conversa: Mutex::new(Default::default()),
            ferramentas_em_voo: Mutex::new(HashMap::new()),
            sondas_em_voo: Mutex::new(HashMap::new()),
            gravacao: Mutex::new(()),
            notificacao_equipe: Mutex::new(()),
            desligando: AtomicBool::new(false),
            geracao: AtomicU64::new(1),
            endereco_nos: Mutex::new(None),
            ativos,
            web: sessao_web::EstadoWeb::default(),
            avisos,
            nucleo: OnceLock::new(),
            derrubar_area: Mutex::new(HashMap::new()),
            entregues_seq: Mutex::new(HashMap::new()),
            agentes,
            repasse: Arc::default(),
            clientes_nativos,
            volume_uploads_de_teste: OnceLock::new(),
            raiz_tls_nos,
            executor_a6,
            despacho_duvidas: c6_despacho_duvidas::SinalDespachoDuvidas::default(),
            historico_carga: Mutex::new(HashMap::new()),
            travas_decisao: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            filtro_l7: Arc::default(),
            coletor_rede: Arc::default(),
            borda_access: Arc::default(),
            turnstile: Arc::default(),
            voz_ativa: AtomicBool::new(false),
        }))
    }

    /// Só harness de teste: redireciona o cliente HTTP/TLS do repasse (F8) para um fornecedor
    /// falso em `127.0.0.1:<porta>` com raiz TLS DER de teste, mantendo a validação de destino
    /// oficial e SNI. Recusa fora de `Config::token_pessoa_teste_permitido()`.
    #[doc(hidden)]
    pub fn injetar_fornecedor_repasse_de_teste(
        &self,
        cfg: Option<agentes_repasse::FornecedorTesteRepasse>,
    ) -> Result<(), String> {
        if !self.cfg.token_pessoa_teste_permitido() {
            return Err("fornecedor de repasse de teste só em modo de teste".to_owned());
        }
        self.repasse.definir_fornecedor_teste(cfg);
        Ok(())
    }

    /// Só harness de teste: fixa `(capacidade, usado)` do volume de uploads, para o teto global
    /// (10% do livre, 85% de ocupação) ser medido contra um volume conhecido e não contra o disco
    /// real da máquina. Os tetos não mudam; muda só a medição. Recusa fora de
    /// `Config::token_pessoa_teste_permitido()` (desligado por padrão e nunca fora do laço local)
    /// e se já houver um. Nenhum código de produção chama isto.
    #[doc(hidden)]
    pub fn injetar_volume_uploads_de_teste(
        &self,
        capacidade_bytes: u64,
        usado_bytes: u64,
    ) -> Result<(), String> {
        if !self.cfg.token_pessoa_teste_permitido() {
            return Err(
                "volume de uploads de teste só com o token de pessoa de teste permitido".to_owned(),
            );
        }
        self.volume_uploads_de_teste
            .set((capacidade_bytes, usado_bytes))
            .map_err(|_| "volume de uploads de teste já injetado".to_owned())
    }

    /// `(capacidade, usado)` injetado pelo harness, se houver (nunca em produção).
    pub(crate) fn volume_uploads_injetado(&self) -> Option<(u64, u64)> {
        self.volume_uploads_de_teste.get().copied()
    }

    /// CM-28.3: registra o maior `seq_global` entregue ao ator/sessão (SSE ou snapshot/eventos).
    pub fn registrar_seq_entregue(&self, chave: &str, seq: u64) {
        if seq == 0 {
            return;
        }
        let k = chave.trim().to_ascii_lowercase();
        if k.is_empty() {
            return;
        }
        let mut m = travar(&self.entregues_seq);
        if m.len() >= 4096 && !m.contains_key(&k) {
            m.clear();
        }
        let ent = m.entry(k).or_insert(0);
        if seq > *ent {
            *ent = seq;
        }
    }

    /// CM-28.3: maior `seq_global` já entregue a este ator/sessão.
    pub fn ultimo_seq_entregue(&self, chave: &str) -> u64 {
        let k = chave.trim().to_ascii_lowercase();
        travar(&self.entregues_seq).get(&k).copied().unwrap_or(0)
    }

    pub fn nucleo(&self) -> Option<&Arc<nucleo::NucleoDominio>> {
        self.nucleo.get()
    }

    /// PS-C1: assina um sinal que derruba o fluxo SSE quando `pessoa` perde acesso à `area`
    /// ou quando `area` é arquivada.
    pub fn assinar_derrubada_area(&self, pessoa: &str, area: &str) -> watch::Receiver<bool> {
        let chave = (pessoa.trim().to_ascii_lowercase(), area.trim().to_owned());
        let mut m = travar(&self.derrubar_area);
        if m.len() > 1024 {
            m.retain(|_, tx| tx.receiver_count() > 0);
        }
        m.entry(chave)
            .or_insert_with(|| watch::channel(false).0)
            .subscribe()
    }

    /// PS-C1: derruba todos os fluxos SSE abertos por `pessoa` (incluindo aliases) na `area`.
    pub fn derrubar_fluxos_area(&self, pessoa: &str, area: &str) {
        let alvo_p = pessoa.trim().to_ascii_lowercase();
        let alvo_a = area.trim();
        let mut m = travar(&self.derrubar_area);
        let chaves: Vec<(String, String)> = m
            .keys()
            .filter(|(p, a)| {
                a == alvo_a
                    && (p == &alvo_p
                        || self
                            .nucleo()
                            .is_some_and(|n| n.areas_srv.mesma_pessoa_sync(p, &alvo_p)))
            })
            .cloned()
            .collect();
        for k in chaves {
            if let Some(tx) = m.remove(&k) {
                let _ = tx.send(true);
            }
        }
    }

    /// PS-C1: derruba todos os fluxos SSE abertos na `area` (ex.: ao arquivar a área).
    pub fn derrubar_fluxos_da_area(&self, area: &str) {
        let alvo_a = area.trim();
        let mut m = travar(&self.derrubar_area);
        let chaves: Vec<(String, String)> =
            m.keys().filter(|(_, a)| a == alvo_a).cloned().collect();
        for k in chaves {
            if let Some(tx) = m.remove(&k) {
                let _ = tx.send(true);
            }
        }
    }

    /// Publica um aviso efêmero global (sem assinante, nada acontece).
    /// Avisos efêmeros (`no.conexao`, `equipe.atualizada`, `area.*`, `orq.atualizado`)
    /// saem sem `id:` no SSE (B-4) e não entram na linha do tempo de eventos S-41.
    pub fn avisar(&self, nome: &str, dados: Value, publico: Publico) {
        let _ = self.avisos.send(Aviso {
            seq_global: None,
            nome: nome.to_owned(),
            dados,
            publico,
        });
    }

    /// Publica um evento de domínio persistido via outbox (`CM-2.4` / `C10-32.1`),
    /// garantindo cursor `g1:<seq_global>` e retomada por `Last-Event-ID`.
    /// H2: serializa sob `self.gravacao` contra `canal::gravar_e_publicar` para manter
    /// ordem estrita de persistência e publicação de `seq_global`.
    pub fn avisar_persistido(&self, nome: &str, dados: Value, pessoa: &str, no_id: &str) {
        let _ordem = travar(&self.gravacao);
        let seq_global = self
            .banco
            .publicar_aviso_outbox(nome, "", pessoa, no_id, &dados)
            .ok();
        let _ = self.avisos.send(Aviso {
            seq_global,
            nome: nome.to_owned(),
            dados,
            publico: Publico::Pessoa(pessoa.to_owned()),
        });
    }

    pub fn conexao(&self, no: &str) -> Option<Arc<Conexao>> {
        travar(&self.conexoes).get(no).cloned()
    }

    pub fn conectado(&self, no: &str) -> bool {
        self.conexao(no)
            .is_some_and(|c| c.compativel && !*c.fechada.borrow())
    }

    pub fn trava_de_abertura(&self, no: &str) -> Arc<tokio::sync::Mutex<Option<String>>> {
        travar(&self.aberturas)
            .entry(no.to_owned())
            .or_default()
            .clone()
    }

    /// D5: a trava da decisão de uma abertura lógica `(pessoa, ref)`. Duas tentativas da mesma
    /// abertura nunca decidem ao mesmo tempo; aberturas diferentes só esperam se caírem na mesma
    /// fatia.
    pub fn trava_de_decisao(&self, pessoa: &str, chave: &str) -> &tokio::sync::Mutex<()> {
        let h = pessoa
            .bytes()
            .chain(std::iter::once(0))
            .chain(chave.bytes())
            .fold(0usize, |h, b| {
                h.wrapping_mul(31).wrapping_add(usize::from(b))
            });
        &self.travas_decisao[h % TRAVAS_DECISAO]
    }

    pub fn sinal_de_abertura(&self, no: &str) -> Arc<tokio::sync::Notify> {
        travar(&self.abertura_sinal)
            .entry(no.to_owned())
            .or_default()
            .clone()
    }

    pub fn notificar_abertura(&self, no: &str) {
        if let Some(s) = travar(&self.abertura_sinal).get(no).cloned() {
            s.notify_waiters();
        }
    }

    /// Arquiva uma abertura `202` pelos `cmd_ids` já emitidos (teto 256, TTL 10 min)
    /// para reconciliar uma `resposta` muito tardia sem segurar a vaga ativa do nó.
    ///
    /// : chamar com a trava de `em_voo` ainda tomada, logo depois de tirar a abertura de
    /// lá (ver [`Srv::liberar_abertura`]), para a limpeza de quem a consumiu nunca chegar entre
    /// a retirada e o arquivamento.
    pub fn arquivar_abertura_tardia(&self, no: &str, ab: AberturaEmVoo) {
        if ab.cmd_ids.is_empty() {
            return;
        }
        let agora = Instant::now();
        let expira_em = agora + std::time::Duration::from_secs(600);
        let mut mapa = travar(&self.aberturas_tardias);
        mapa.retain(|_, v| v.expira_em > agora);
        while mapa.len() + ab.cmd_ids.len() > 256 {
            let Some(mais_antiga) = mapa
                .iter()
                .min_by_key(|(_, v)| v.expira_em)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            mapa.remove(&mais_antiga);
        }
        for cid in &ab.cmd_ids {
            mapa.insert(
                cid.clone(),
                AberturaTardia {
                    no: no.to_owned(),
                    abertura: ab.clone(),
                    expira_em,
                },
            );
        }
    }

    /// : a abertura `id` do nó terminou (consumida pela `sessao.aberta`, respondida ou
    /// recusada de vez): sai da vaga ativa, se ainda for a corrente, **e** de
    /// `aberturas_tardias`, se alguém a arquivou no meio do caminho (graça vencida, TTL ou 503
    /// de outra abertura). As duas coisas sob a trava de `em_voo`, na mesma ordem dos
    /// arquivamentos (`em_voo` → `aberturas_tardias`): quem arquiva também o faz com a trava de
    /// `em_voo` tomada, então ou a entrada já está lá e sai aqui, ou não vai mais entrar.
    /// Devolve se a vaga ativa do nó foi liberada (para acordar quem espera).
    pub fn liberar_abertura(&self, no: &str, id: u64) -> bool {
        let mut mapa = travar(&self.em_voo);
        let liberou = mapa.get(no).is_some_and(|cur| cur.id == id);
        if liberou {
            mapa.remove(no);
        }
        let agora = Instant::now();
        let mut tardias = travar(&self.aberturas_tardias);
        tardias.retain(|_, v| v.expira_em > agora && !(v.no == no && v.abertura.id == id));
        liberou
    }

    /// Indica se existe alguma abertura `202` arquivada ainda válida neste nó.
    pub fn tem_abertura_tardia_no(&self, no: &str) -> bool {
        let agora = Instant::now();
        let mut mapa = travar(&self.aberturas_tardias);
        mapa.retain(|_, v| v.expira_em > agora);
        mapa.values().any(|v| v.no == no)
    }

    /// Endereço `wss://` que vai em `pareado.endereco`.
    pub fn endereco_publico(&self) -> String {
        if let Some(e) = &self.cfg.endereco_publico {
            return e.clone();
        }
        let porta = travar(&self.endereco_nos)
            .map(|a| a.port())
            .unwrap_or(self.cfg.endereco_nos.port());
        format!("wss://{}:{porta}/contrato", self.cfg.nome_publico)
    }
}

/// Monta a árvore HTTP da casca, acoplando opcionalmente o domínio N2 (`/api/orq/*`).
/// Mantém `/v1/*`, `/api/v1/*`, `/interno/*`, `/saude` e `web::fallback` intactos.
pub fn montar_app(srv: Arc<Srv>, dominio: Option<Arc<nucleo::NucleoDominio>>) -> axum::Router {
    if let Some(ref n) = dominio {
        n.conectar_avisos(srv.avisos.clone());
        let _ = srv.nucleo.set(Arc::clone(n));
        // C11-23: o filtro de camada 7 relê `rede_bloqueios` a cada segundo (e na hora, quando
        // uma rota de rede grava).
        srv.filtro_l7.iniciar(n.c11.pool_nucleo().clone());
        // C11-07/C11-32: contagem por interface e auditoria de exposição, sem privilégio.
        srv.coletor_rede.iniciar(&srv);
    }
    // CADERNO-13 · S2-WIRE: pool SSH, cofre de chaves e tradutor de eventos dos Servidores SSH;
    // o vínculo liga as ferramentas de agente (MCP e Code Mode) a este `Srv`.
    servidores_rotas::iniciar(&srv);
    // Google Colab GPU/TPU efêmera: executor headless, reconciliador anti-órfão e
    // vínculo tardio das portas MCP (`orq_colab`) e Code Mode (`orq.colab.*`).
    colab_rotas::iniciar(&srv);
    // Proxies conectados, sondas e túneis loopback para os agentes.
    proxies_rotas::iniciar(&srv);
    if let Some(ref n) = dominio {
        let _ = n.vinculo_servidores.set(Arc::downgrade(&srv));
        let _ = n.vinculo_colab.set(Arc::downgrade(&srv));
        let _ = n.vinculo_proxies.set(Arc::downgrade(&srv));
        let _ = n.vinculo_publicados.set(Arc::downgrade(&srv));
        let _ = n.vinculo_operar_propor.set(Arc::downgrade(&srv));
    }
    let base = api::rotas(srv.clone());
    let porta = srv.clone();
    let app = match dominio {
        Some(n) => base
            .merge(nucleo::rotas(srv.clone(), Arc::clone(&n)))
            .merge(nucleo::rotas_mcp_raiz(srv, n)),
        None => base,
    };
    // : `/api/orq/*` é mesclado depois do `seguranca::filtro` e não passa por ele; a porta
    // de `Host` (421, 400, host de webhook, host isolado) cobre o app inteiro por fora.
    app.layer(axum::middleware::from_fn_with_state(
        porta,
        seguranca::porta_de_host,
    ))
}

fn coletar_pessoas_iniciais(srv: &Srv) -> Vec<String> {
    let mut conjunto: HashSet<String> = HashSet::new();
    for t in &srv.cfg.token {
        let p = t.pessoa.trim().to_ascii_lowercase();
        if !p.is_empty() {
            conjunto.insert(p);
        }
    }
    if let Ok(contas) = srv.banco.listar::<sessao_web::Conta>(banco::CONTAS) {
        for (_, c) in contas {
            let p = c.pessoa.trim().to_ascii_lowercase();
            if !p.is_empty() {
                conjunto.insert(p);
            }
        }
    }
    let mut lista: Vec<String> = conjunto.into_iter().collect();
    lista.sort();
    lista
}

/// Sobe os dois ouvintes e roda até `SIGTERM`/`SIGINT` (S-40, parte 1:
/// para de aceitar, fecha as conexões de nó de forma limpa e sai; tudo o
/// que foi confirmado já está em disco).
pub async fn executar(cfg: config::Config) -> Result<(), String> {
    executar_herdando(cfg, soquete_herdado::Herdados::default()).await
}

/// Quanto a API drena as requisições em voo, depois do `SIGTERM`, antes de o resto do
/// servidor começar a desligar (enquanto isso, conexão nova espera na fila do soquete).
const DRENO_API: std::time::Duration = std::time::Duration::from_secs(3);

/// Janela de graça antes de a guarda de inicialização passar a responder `503 servico.iniciando`
/// nos soquetes herdados do systemd. Em religadas normais (1–9 s), a fila do soquete segura as
/// conexões sem nenhum 5xx; em subidas longas (ex.: `VACUUM INTO` + migração pesada), a resposta
/// rápida `503 servico.iniciando` com `Retry-After: 2` evita o timeout de 100 s da borda (HTTP 524)
/// e aciona o backoff transparente já implementado no portal (`api.js` / `auto-erro.js`).
const GRACA_INICIANDO_PADRAO_MS: u64 = 15_000;
const GRACA_INICIANDO_MIN_MS: u64 = 50;
const GRACA_INICIANDO_MAX_MS: u64 = 90_000;
const MAX_CONEXOES_INICIANDO: usize = 128;

const CORPO_SERVICO_INICIANDO: &str = r#"{"ok":false,"erro":{"codigo":"servico.iniciando","mensagem":"Servidor iniciando (preparando bancos e migrações). Tente novamente em instantes.","pode_repetir":true}}"#;

fn graca_iniciando() -> std::time::Duration {
    let ms = std::env::var("ORQ_INICIANDO_GRACA_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(GRACA_INICIANDO_MIN_MS, GRACA_INICIANDO_MAX_MS))
        .unwrap_or(GRACA_INICIANDO_PADRAO_MS);
    std::time::Duration::from_millis(ms)
}

async fn abrir_ouvinte_api(
    herdados: &mut soquete_herdado::Herdados,
    endereco_api: SocketAddr,
    tls_consumo: Option<&config::TlsConsumo>,
    soquete_proxy: Option<&std::path::Path>,
    uids_proxy: &[u32],
    avisos_ip_cliente: &[String],
) -> Result<(ouvinte::Ouvinte, SocketAddr, &'static str), String> {
    let tcp_api = soquete_herdado::abrir(herdados, endereco_api, "interface de consumo").await?;
    let end_api = tcp_api.local_addr().map_err(|e| e.to_string())?;
    let (ouvinte_api, esquema) = match tls_consumo {
        Some(t) => (
            ouvinte::Ouvinte::tls(tcp_api, ouvinte::acceptor(&t.certificado, &t.chave)?)?,
            "https",
        ),
        None => (ouvinte::Ouvinte::claro(tcp_api)?, "http"),
    };
    // O proxy da borda na mesma máquina entra pelo soquete Unix (UID por `SO_PEERCRED`),
    // nunca pelo laço.
    for aviso in avisos_ip_cliente {
        util::registrar(&format!("aviso: {aviso}"));
    }
    let ouvinte_api = match soquete_proxy {
        Some(caminho) => {
            let uds = soquete_herdado::abrir_proxy(herdados, caminho)?;
            util::registrar(&format!("proxy da borda: soquete em {}", caminho.display()));
            ouvinte_api.com_proxy_uds(uds, uids_proxy.to_vec())
        }
        None => ouvinte_api,
    };
    Ok((ouvinte_api, end_api, esquema))
}

async fn responder_iniciando(mut io: ouvinte::Io) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = [0u8; 2048];
    let mut lidos = 0usize;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while lidos < buf.len() {
            match io.read(&mut buf[lidos..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    lidos += n;
                    if buf[..lidos].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;

    let eh_head = buf[..lidos].starts_with(b"HEAD ");
    let cab = format!(
        "HTTP/1.1 503 Service Unavailable\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Retry-After: 2\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        CORPO_SERVICO_INICIANDO.len()
    );
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        if io.write_all(cab.as_bytes()).await.is_ok() {
            if !eh_head {
                let _ = io.write_all(CORPO_SERVICO_INICIANDO.as_bytes()).await;
            }
            let _ = io.flush().await;
        }
        let _ = io.shutdown().await;
    })
    .await;
}

/// [`executar`] com os soquetes de escuta herdados do systemd ([`soquete_herdado`]).
pub async fn executar_herdando(
    cfg: config::Config,
    mut herdados: soquete_herdado::Herdados,
) -> Result<(), String> {
    use axum::serve::Listener as _;

    util::configurar_alocador_sistema();
    // I1 (`docs/multi-instalacao.md`): antes de abrir banco ou porta, a pasta de dados fica só
    // deste processo até ele sair (a trava cai com o processo, inclusive num `kill -9`).
    let _trava = instancia::TravaPasta::tomar(&cfg.pasta_dados)?;
    // : tempo de cada fase até a borda ouvir, numa linha só no fim (`subida: …`).
    let inicio_subida = Instant::now();
    let mut fases = FasesSubida::iniciar();
    // Pré-aquecimento síncrono só sob pedido (`ORQ_AQUECER_CACHE_BOOT=1`): em reinícios normais
    // o page cache do SO já está quente, e ler >1,6 GiB de disco antes de abrir a API travava
    // o boot por 5–22 s (causando 502 na borda).
    if std::env::var_os("ORQ_AQUECER_CACHE_BOOT").is_some_and(|v| v == "1") {
        let lidos = banco::aquecer_cache_bancos(&cfg.pasta_dados.join("bancos"));
        fases.marcar(&format!("cache dos bancos ({} MiB)", lidos >> 20));
    }

    let tem_herdado_api = herdados.tem(cfg.endereco_api)
        || cfg
            .cadernos
            .ip_cliente
            .soquete_proxy
            .as_deref()
            .is_some_and(|p| herdados.tem_unix(p));

    let mut ouvinte_api_pronto: Option<(ouvinte::Ouvinte, SocketAddr, &'static str)> = None;
    let srv = if tem_herdado_api {
        let end_api_cfg = cfg.endereco_api;
        let tls_consumo_cfg = cfg.tls_consumo.clone();
        let soquete_proxy_cfg = cfg.cadernos.ip_cliente.soquete_proxy.clone();
        let uids_proxy_cfg = cfg.cadernos.ip_cliente.uids_proxy.clone();
        let avisos_ip_cfg = cfg.cadernos.ip_cliente.avisos();
        let graca = graca_iniciando();

        let mut init_handle = tokio::task::spawn_blocking(move || {
            let r = Srv::novo_medindo(cfg, &mut fases);
            (r, fases)
        });

        let (res_srv, fases_apos) = tokio::select! {
            biased;
            res = &mut init_handle => {
                res.map_err(|e| format!("falha na inicialização do servidor: {e}"))?
            }
            () = tokio::time::sleep(graca) => {
                for aviso in std::mem::take(&mut herdados.avisos) {
                    util::registrar(&format!("aviso: {aviso}"));
                }
                let (mut ouvinte_api, end_api, esquema) = abrir_ouvinte_api(
                    &mut herdados,
                    end_api_cfg,
                    tls_consumo_cfg.as_ref(),
                    soquete_proxy_cfg.as_deref(),
                    &uids_proxy_cfg,
                    &avisos_ip_cfg,
                )
                .await?;
                util::registrar(&format!(
                    "subida: inicialização acima de {} ms; respondendo 503 servico.iniciando nos soquetes herdados até concluir",
                    graca.as_millis()
                ));
                let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONEXOES_INICIANDO));
                let mut atendidas: u64 = 0;
                let resultado = loop {
                    tokio::select! {
                        biased;
                        res = &mut init_handle => {
                            break res.map_err(|e| format!("falha na inicialização do servidor: {e}"))?;
                        }
                        (io, _par) = ouvinte_api.accept() => {
                            atendidas += 1;
                            if let Ok(perm) = sem.clone().try_acquire_owned() {
                                tokio::spawn(async move {
                                    let _perm = perm;
                                    responder_iniciando(io).await;
                                });
                            }
                        }
                    }
                };
                if atendidas > 0 {
                    util::registrar(&format!(
                        "subida: guarda de inicialização encerrada após {atendidas} resposta(s) 503 servico.iniciando"
                    ));
                }
                ouvinte_api_pronto = Some((ouvinte_api, end_api, esquema));
                resultado
            }
        };
        fases = fases_apos;
        res_srv?
    } else {
        Srv::novo_medindo(cfg, &mut fases)?
    };

    for aviso in std::mem::take(&mut herdados.avisos) {
        util::registrar(&format!("aviso: {aviso}"));
    }
    let ouvinte_nos =
        soquete_herdado::abrir(&mut herdados, srv.cfg.endereco_nos, "canal dos nós").await?;
    let end_nos = ouvinte_nos.local_addr().map_err(|e| e.to_string())?;
    let (ouvinte_api, end_api, esquema) = match ouvinte_api_pronto {
        Some(pronto) => pronto,
        None => {
            let avisos_ip = srv.cfg.cadernos.ip_cliente.avisos();
            abrir_ouvinte_api(
                &mut herdados,
                srv.cfg.endereco_api,
                srv.cfg.tls_consumo.as_ref(),
                srv.cfg.cadernos.ip_cliente.soquete_proxy.as_deref(),
                &srv.cfg.cadernos.ip_cliente.uids_proxy,
                &avisos_ip,
            )
            .await?
        }
    };
    *travar(&srv.endereco_nos) = Some(end_nos);
    let tls = ouvinte::acceptor(&srv.cfg.certificado, &srv.cfg.chave_tls)?;
    for sobra in herdados.descartar_sobras() {
        util::registrar(&format!(
            "aviso: soquete herdado do systemd em {sobra} não é endereco_nos, endereco_api nem \
             soquete_proxy da configuração; fechado"
        ));
    }
    fases.marcar("portas, TLS e soquete da borda");
    let enderecos = serde_json::json!({"nos": end_nos.to_string(), "api": end_api.to_string(), "servidor": srv.servidor,
        "instancia": srv.cfg.instalacao.instancia});
    let caminho = srv.cfg.pasta_dados.join("enderecos.json");
    let temporario = srv.cfg.pasta_dados.join("enderecos.json.tmp");
    std::fs::write(&temporario, enderecos.to_string()).map_err(|e| e.to_string())?;
    std::fs::rename(&temporario, &caminho).map_err(|e| e.to_string())?;
    let rotulo_instancia = srv
        .cfg
        .instalacao
        .instancia
        .as_deref()
        .map(|n| format!("instância {n}: "))
        .unwrap_or_default();
    util::registrar(&format!(
        "{rotulo_instancia}ouvindo: nós em {end_nos} (TLS 1.3), consumo em {esquema}://{end_api}"
    ));

    let (parar_tx, parar_rx) = watch::channel(false);
    let srv_nos = srv.clone();
    let mut parar_nos = parar_rx.clone();
    let nos = tokio::spawn(async move {
        loop {
            tokio::select! {
                r = ouvinte_nos.accept() => {
                    let Ok((tcp, par)) = r else { continue };
                    let (s, t) = (srv_nos.clone(), tls.clone());
                    tokio::spawn(async move { canal::atender(s, t, tcp, par).await });
                }
                _ = parar_nos.changed() => break,
            }
        }
    });
    let nucleo_desligado = std::env::var("ORQ_NUCLEO_ATIVO").is_ok_and(|v| v.trim() == "0");
    let dominio_n2 = if !nucleo_desligado {
        let mut cfg_n2 = nucleo::ConfigNucleoDominio::da_config(&srv.cfg);
        // Fatia R (R-WIRE): um adaptador só sobre o `Srv` para as portas que falam com o motor
        // de sessões: a equipe (abrir e escrever em conversas), o subchat e a retomada. Vínculo
        // fraco: o `Srv` guarda o domínio, que guarda as portas.
        let adaptador = Arc::new(nucleo::despachante::DespachanteEquipeSrv::novo(&srv));
        cfg_n2.despachante_equipe = Some(adaptador.clone());
        cfg_n2.motor_subchat = Some(adaptador.clone());
        cfg_n2.motor_retomada = Some(adaptador);
        let pessoas_iniciais = coletar_pessoas_iniciais(&srv);
        let dom = nucleo::NucleoDominio::abrir_com_bancos(
            cfg_n2,
            srv.banco.conjunto().clone(),
            &srv.cfg.area,
            &pessoas_iniciais,
        )
        .await
        .map_err(|e| format!("núcleo N2: {}", e.mensagem))?;
        // Plugins §1.13: revisor sem ferramenta pelo comando `revisor.perguntar` do nó.
        c4_plugins::revisor_motor::registrar(&srv, &dom.pasta_dados, dom.pool_nucleo().clone());
        Some(dom)
    } else {
        None
    };
    fases.marcar("núcleo N2");
    let dominio_passo = dominio_n2.clone();
    // `montar_app` liga `srv.nucleo()`, de que a entrega do agendado de conversa depende:
    // o laço do passo nasce depois dele (G8 parte 2), já com o enviador pelo `Srv`.
    let app = montar_app(srv.clone(), dominio_n2);
    // Cliente único do navegador (R1): registra no daemon ANTES de abrir a API, para que o
    // motor (que o iniciar.sh só lança depois de /saude) nunca exista sem o servico já dono.
    if srv.cfg.navegador.cliente_unico && srv.cfg.navegador.ativo() {
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            navegador::conferir_cliente_unico(&srv),
        )
        .await
        {
            Ok(Ok(())) => util::registrar("navegador: cliente único registrado no daemon"),
            Ok(Err(e)) => util::registrar(&format!(
                "navegador: cliente único não registrou no boot ({}); a vigia tenta de novo",
                e.codigo
            )),
            Err(_) => util::registrar(
                "navegador: cliente único sem resposta do daemon em 10 s; a vigia tenta de novo",
            ),
        }
    }
    let vigia_navegador = navegador::iniciar_vigia_cliente_unico(srv.clone(), parar_rx.clone());
    let passo_n2 = dominio_passo.map(|dom| {
        let enviador: Arc<dyn nucleo::passo::EnviadorConversa> =
            Arc::new(api::EnviadorAgendadoSrv::novo(srv.clone()));
        nucleo::passo::iniciar_loop_com_entrega(
            dom,
            std::time::Duration::from_secs(15),
            parar_rx.clone(),
            Some(enviador),
        )
    });
    // I-2·0: laço de manutenção dos cadernos da I-2 (`ao_subir` uma vez, depois a cada 30 s),
    // só com o domínio N2 ligado por `montar_app` acima.
    let manut_i2 = if srv.nucleo().is_some() {
        Some(i2_manutencao::iniciar(srv.clone(), parar_rx.clone()))
    } else {
        None
    };
    // C6-07..C6-11: agendador e executor A6 (só roda quando `agendador_ligado = true`).
    let agendador_a6 = if srv.cfg.cadernos.c6_agenda.agendador_ligado && srv.nucleo().is_some() {
        Some(c6_executor::iniciar_agendador(
            srv.clone(),
            parar_rx.clone(),
        ))
    } else {
        None
    };
    // C6-26.1: despacho reativo das dúvidas respondidas. Sobe com o domínio aberto; com o A6
    // desligado não executa nada, só fecha o recibo de execução que já está no histórico.
    let despacho_duvidas = c6_despacho_duvidas::iniciar(srv.clone(), parar_rx.clone());
    // : soquete do operador local (`servico operar …`; só o uid do serviço, `SO_PEERCRED`).
    // Falhou, o servidor sobe assim mesmo: só o operador local fica sem caminho.
    let caminho_soquete_operador = operador_local::caminho_soquete(&srv.cfg.pasta_dados);
    let soquete_operador = match operador_local::abrir_soquete(&caminho_soquete_operador) {
        Ok(l) => Some(tokio::spawn(operador_local::servir(
            srv.clone(),
            l,
            parar_rx.clone(),
        ))),
        Err(e) => {
            util::registrar(&format!("aviso: {e}"));
            None
        }
    };
    // M1-WIRE-2a: despacho de push neutro ligado ao outbox (cutucado depois de cada dreno).
    let _despacho_push = if srv.nucleo().is_some() {
        Some(m1_push::iniciar_despacho(srv.clone(), parar_rx.clone()))
    } else {
        None
    };
    fases.marcar("rotas, navegador e laços");
    util::registrar(&format!(
        "subida: {} (total {} ms até servir a API)",
        fases.texto(),
        inicio_subida.elapsed().as_millis()
    ));
    // A API para por um sinal só dela: no `SIGTERM` ela para de aceitar e drena primeiro, com
    // o resto do servidor ainda de pé (o que está em voo não esbarra em `desligando`).
    let (parar_api_tx, mut parar_api) = watch::channel(false);
    let mut http = tokio::spawn(async move {
        let servir = axum::serve(
            ouvinte_api,
            app.into_make_service_with_connect_info::<seguranca::Par>(),
        )
        .with_graceful_shutdown(async move {
            let _ = parar_api.changed().await;
        });
        if let Err(e) = servir.await {
            util::registrar(&format!("interface de consumo: {e}"));
        }
    });

    // C6-21: recuperação e retomada automática de esperas por limite (orientada a Notify).
    let esperas_lim = agentes_limites::iniciar_agendador_esperas(srv.clone(), parar_rx.clone());

    // T3 da virada: ping periódico das contas de agente (antes, script no cron da máquina).
    let ping_contas = agentes_ping::iniciar(
        srv.clone(),
        agentes_ping::ConfigPing::do_ambiente(),
        parar_rx.clone(),
    );

    // : medição ativa periódica de cotas de contas (10–15 min com sorteio).
    let cotas_ativas = agentes_cotas_ativas::iniciar(
        srv.clone(),
        agentes_cotas_ativas::ConfigCotasAtivas::do_ambiente(),
        parar_rx.clone(),
    );

    // Leo: aviso de login de CLI pendente nos nós (sino), pelo retrato `logins_cli`.
    let logins_cli = login_cli::iniciar(srv.clone(), parar_rx.clone());

    // Leo (#104933): sincronização periódica de benchmarks Kaggle + AA com aplicação automática.
    let sync_benchmarks = benchmarks_sync::iniciar(
        srv.clone(),
        benchmarks_sync::ConfigSyncBenchmarks::do_ambiente(),
        parar_rx.clone(),
    );

    //  : teto de memória por script da agenda (cgroup delegado, se houver).
    teto_script::preparar();

    // Leo: sessão rebaixada pelo catálogo volta à classe pedida quando o agente a ganha.
    let modo_volta = modo_reconciliar::iniciar(srv.clone());

    // S-38: a limpeza periódica.
    let srv_limpeza = srv.clone();
    let limpeza = tokio::spawn(async move {
        let passo = std::time::Duration::from_secs(srv_limpeza.cfg.retencao.intervalo_s);
        loop {
            tokio::time::sleep(passo).await;
            let s2 = srv_limpeza.clone();
            match tokio::task::spawn_blocking(move || retencao::limpar(&s2)).await {
                Ok(Ok(r)) => util::registrar(&format!("limpeza: {r}")),
                Ok(Err(e)) => util::registrar(&format!("limpeza falhou: {e}")),
                Err(e) => util::registrar(&format!("limpeza falhou: {e}")),
            }
            let _ =
                nos_metricas::podar_antigas(srv_limpeza.banco.pool_nucleo(), util::agora_unix())
                    .await;
        }
    });

    esperar_sinal().await;
    limpeza.abort();
    modo_volta.abort();
    // Sinaliza desligamento às execuções em voo do A6 imediatamente (antes do dreno da API)
    // para que qualquer script atingido por SIGTERM na religada seja gravado como `cancelada`
    // e não some falha (saída 143) no freio das rotinas.
    srv.executor_a6.sinalizar_desligamento();
    // Religada sem 5xx: primeiro a API para de aceitar (com o soquete herdado do systemd, a
    // conexão nova espera na fila para o processo novo) e termina o que está em voo; só
    // então o resto desliga. Fluxo longo (SSE) segura no máximo `DRENO_API`.
    let _ = parar_api_tx.send(true);
    let inicio_dreno = Instant::now();
    let drenou = tokio::time::timeout(DRENO_API, &mut http).await.is_ok();
    util::registrar(&format!(
        "sinal de término: API parou de aceitar; dreno {} em {} ms",
        if drenou {
            "completo"
        } else {
            "no prazo (fluxos longos cortados)"
        },
        inicio_dreno.elapsed().as_millis()
    ));
    util::registrar("sinal de término: parando de aceitar comandos");
    srv.desligando.store(true, Ordering::SeqCst);
    // Dá uma graça curta para execuções em voo disparadas por resposta de dúvida (ex.: envio de
    // suporte/e-mail) concluírem limpas antes de sinalizar `parar_tx` / `encerrar_todas`.
    srv.executor_a6
        .aguardar_duvidas_em_voo(c6_executor::GRACA_DRENO_DUVIDAS_DESLIGAMENTO)
        .await;
    if let Some(nucleo) = srv.nucleo() {
        nucleo.chrome.encerrar();
    }
    let _ = parar_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), esperas_lim).await;
    if let Some(t) = soquete_operador {
        t.abort();
        let _ = std::fs::remove_file(&caminho_soquete_operador);
    }
    if let Some(t) = ping_contas {
        t.abort();
    }
    if let Some(t) = cotas_ativas {
        t.abort();
    }
    if let Some(t) = logins_cli {
        t.abort();
    }
    if let Some(t) = sync_benchmarks {
        t.abort();
    }
    let conexoes: Vec<Arc<Conexao>> = travar(&srv.conexoes).values().cloned().collect();
    for c in &conexoes {
        let _ = c.saida.send(Saida::Encerrar);
    }
    let fim = Instant::now() + std::time::Duration::from_secs(5);
    while Instant::now() < fim && travar(&srv.conexoes).values().any(|c| !*c.fechada.borrow()) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // H13: drena lotes já confirmados nos workers FIFO de `enfileirar_eventos_no` antes de sair.
    srv.agentes
        .aguardar_drenagem_eventos(std::time::Duration::from_secs(5))
        .await;
    nos.abort();
    if let Some(t) = passo_n2 {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t).await;
    }
    if let Some(t) = manut_i2 {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t).await;
    }
    if let Some(t) = agendador_a6 {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(8), t).await;
    }
    // Depois do A6: é ele que pede o término das execuções em voo, e o despacho só fecha o
    // recibo da que estava rodando.
    if let Some(t) = despacho_duvidas {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t).await;
    }
    if let Some(t) = vigia_navegador {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t).await;
    }
    if !drenou {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), http).await;
    }
    util::registrar("encerrado");
    Ok(())
}

async fn esperar_sinal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

/// Ativação por soquete do systemd (`LISTEN_PID`/`LISTEN_FDS`, do fd 3 em diante): a religada
/// sem porta fechada.
///
/// Com a unidade `corppane-servico@.socket`, quem segura o soquete do proxy da borda
/// (`[cadernos.ip_cliente] soquete_proxy`, por onde entra o portal), a porta da API e, se a
/// unidade listar, a do canal dos nós é o systemd, não o processo. Na religada o processo velho para de aceitar
/// e drena o que está em voo; conexão nova que chega nesse meio-tempo, e durante a subida do
/// processo novo, espera na fila do soquete (que nunca fecha) em vez de levar "conexão recusada"
/// (o 502 da borda). O processo novo herda o mesmo soquete e atende a fila.
///
/// Sem `LISTEN_FDS` (desenvolvimento, testes, instalação sem a unidade `.socket`), nada muda:
/// `bind` normal. O soquete herdado só serve se o endereço (ou o caminho, no soquete Unix) dele
/// for o da configuração; o que não casar é fechado com aviso e o endereço é aberto pelo `bind`
/// de sempre. O soquete Unix herdado nunca é apagado nem recriado pelo servidor: o arquivo é do
/// systemd.
pub mod soquete_herdado {
    use std::net::{SocketAddr, TcpListener};
    use std::os::fd::{FromRawFd, RawFd};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    /// Primeiro fd passado pelo systemd (`SD_LISTEN_FDS_START`).
    const PRIMEIRO_FD: RawFd = 3;
    /// Teto de sanidade: a unidade passa um ou dois.
    const MAXIMO: usize = 16;

    /// Soquetes de escuta herdados, ainda sem dono.
    #[derive(Default)]
    pub struct Herdados {
        livres: Vec<(SocketAddr, TcpListener)>,
        livres_unix: Vec<(PathBuf, UnixListener)>,
        /// Avisos da leitura, registrados quando o log do servidor já existe.
        pub avisos: Vec<String>,
    }

    /// Quantos fds valem para este processo, pelas regras do `sd_listen_fds(3)`: só com
    /// `LISTEN_PID` igual ao pid deste processo (variável herdada por engano de um pai é
    /// ignorada) e `LISTEN_FDS` um número de 1 a [`MAXIMO`].
    pub fn quantos(listen_pid: Option<&str>, listen_fds: Option<&str>, meu_pid: u32) -> usize {
        let Some(pid) = listen_pid.and_then(|p| p.trim().parse::<u32>().ok()) else {
            return 0;
        };
        if pid != meu_pid {
            return 0;
        }
        match listen_fds.and_then(|n| n.trim().parse::<usize>().ok()) {
            Some(n) if (1..=MAXIMO).contains(&n) => n,
            _ => 0,
        }
    }

    impl Herdados {
        /// Lê `LISTEN_*`, toma os fds e tira as variáveis do ambiente (os filhos do servidor,
        /// motor e scripts, não as herdam). Tem de rodar com o processo ainda numa thread só:
        /// no `main`, antes do runtime.
        pub fn do_ambiente() -> Herdados {
            let pid = std::env::var("LISTEN_PID").ok();
            let fds = std::env::var("LISTEN_FDS").ok();
            if pid.is_none() && fds.is_none() {
                return Herdados::default();
            }
            for v in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
                // SAFETY: chamado do `main` antes de qualquer outra thread existir (o runtime
                // tokio nasce depois), então ninguém lê o ambiente ao mesmo tempo.
                unsafe { std::env::remove_var(v) };
            }
            let n = quantos(pid.as_deref(), fds.as_deref(), std::process::id());
            let mut h = Herdados::default();
            if n == 0 {
                h.avisos.push(format!(
                    "ativação por soquete ignorada (LISTEN_PID={} LISTEN_FDS={}, pid {})",
                    pid.as_deref().unwrap_or("-"),
                    fds.as_deref().unwrap_or("-"),
                    std::process::id()
                ));
                return h;
            }
            for i in 0..n {
                let fd = PRIMEIRO_FD + i as RawFd;
                // FD_CLOEXEC: o soquete não vaza para os filhos.
                // SAFETY: fcntl num fd numérico; num fd inválido só devolve EBADF.
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if flags < 0 {
                    h.avisos.push(format!(
                        "ativação por soquete: fd {fd} não existe; ignorado"
                    ));
                    continue;
                }
                // SAFETY: idem; o fd existe (F_GETFD acima deu certo).
                unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
                match dominio_em_escuta(fd) {
                    Some(libc::AF_INET | libc::AF_INET6) => {}
                    Some(libc::AF_UNIX) => {
                        // SAFETY: como abaixo, para um soquete Unix em escuta.
                        let l = unsafe { UnixListener::from_raw_fd(fd) };
                        match l
                            .local_addr()
                            .ok()
                            .and_then(|a| a.as_pathname().map(Path::to_path_buf))
                        {
                            Some(p) => h.livres_unix.push((p, l)),
                            None => h.avisos.push(format!(
                                "ativação por soquete: fd {fd} é soquete Unix sem caminho; ignorado"
                            )),
                        }
                        continue;
                    }
                    _ => {
                        h.avisos.push(format!(
                            "ativação por soquete: fd {fd} não é soquete de fluxo em escuta; \
                             ignorado"
                        ));
                        continue;
                    }
                }
                // SAFETY: o systemd passou este fd para este processo (LISTEN_PID confere),
                // ele é um soquete TCP em escuta (conferido acima) e ninguém mais neste
                // processo o usa: o `TcpListener` passa a ser o único dono.
                let l = unsafe { TcpListener::from_raw_fd(fd) };
                match l.local_addr() {
                    Ok(end) => h.livres.push((end, l)),
                    Err(e) => h
                        .avisos
                        .push(format!("ativação por soquete: fd {fd} sem endereço ({e})")),
                }
            }
            h
        }

        /// Para testes: soquetes já abertos, como se viessem do systemd.
        pub fn de(lista: Vec<TcpListener>, unix: Vec<UnixListener>) -> Herdados {
            let livres = lista
                .into_iter()
                .filter_map(|l| l.local_addr().ok().map(|a| (a, l)))
                .collect();
            let livres_unix = unix
                .into_iter()
                .filter_map(|l| {
                    let p = l.local_addr().ok()?.as_pathname()?.to_path_buf();
                    Some((p, l))
                })
                .collect();
            Herdados {
                livres,
                livres_unix,
                avisos: Vec::new(),
            }
        }

        /// Indica se existe um soquete Unix herdado neste caminho (sem removê-lo).
        pub fn tem_unix(&self, caminho: &Path) -> bool {
            let real = |p: &Path| {
                let pasta = p.parent().and_then(|d| std::fs::canonicalize(d).ok());
                pasta.zip(p.file_name()).map(|(d, n)| d.join(n))
            };
            let alvo = real(caminho);
            self.livres_unix
                .iter()
                .any(|(p, _)| p == caminho || (alvo.is_some() && real(p) == alvo))
        }

        /// O soquete Unix herdado neste caminho (comparado como escrito e, se der, resolvido).
        pub fn tomar_unix(&mut self, caminho: &Path) -> Option<UnixListener> {
            let real = |p: &Path| {
                let pasta = p.parent().and_then(|d| std::fs::canonicalize(d).ok());
                pasta.zip(p.file_name()).map(|(d, n)| d.join(n))
            };
            let alvo = real(caminho);
            let i = self
                .livres_unix
                .iter()
                .position(|(p, _)| p == caminho || (alvo.is_some() && real(p) == alvo))?;
            Some(self.livres_unix.swap_remove(i).1)
        }

        /// Indica se existe um soquete TCP herdado neste endereço (sem removê-lo).
        pub fn tem(&self, endereco: SocketAddr) -> bool {
            self.livres.iter().any(|(a, _)| *a == endereco)
        }

        /// O soquete herdado com exatamente este endereço, se houver.
        pub fn tomar(&mut self, endereco: SocketAddr) -> Option<TcpListener> {
            let i = self.livres.iter().position(|(a, _)| *a == endereco)?;
            Some(self.livres.swap_remove(i).1)
        }

        /// Fecha os que sobraram e diz quais eram (unidade com porta fora da configuração).
        pub fn descartar_sobras(&mut self) -> Vec<String> {
            let tcp = self.livres.drain(..).map(|(a, _)| a.to_string());
            let unix = self
                .livres_unix
                .drain(..)
                .map(|(p, _)| p.display().to_string());
            tcp.chain(unix).collect()
        }
    }

    /// O domínio (`AF_*`) do fd, se ele for soquete de fluxo em escuta.
    fn dominio_em_escuta(fd: RawFd) -> Option<libc::c_int> {
        let mut v: libc::c_int = 0;
        let mut t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt com ponteiros para variáveis locais do tamanho certo.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ACCEPTCONN,
                (&mut v as *mut libc::c_int).cast(),
                &mut t,
            )
        };
        if r != 0 || v == 0 {
            return None;
        }
        let mut tipo: libc::c_int = 0;
        let mut t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: idem.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut tipo as *mut libc::c_int).cast(),
                &mut t,
            )
        };
        if r != 0 || tipo != libc::SOCK_STREAM {
            return None;
        }
        let mut dom: libc::c_int = 0;
        let mut t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: idem.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_DOMAIN,
                (&mut dom as *mut libc::c_int).cast(),
                &mut t,
            )
        };
        (r == 0).then_some(dom)
    }

    /// O soquete do proxy da borda em `caminho`: o herdado do systemd, se houver, senão o
    /// [`crate::ouvinte::soquete_proxy`] de sempre (que apaga o velho e cria outro).
    pub fn abrir_proxy(
        herdados: &mut Herdados,
        caminho: &Path,
    ) -> Result<tokio::net::UnixListener, String> {
        if let Some(l) = herdados.tomar_unix(caminho) {
            l.set_nonblocking(true)
                .map_err(|e| format!("soquete do proxy herdado: {e}"))?;
            let l = tokio::net::UnixListener::from_std(l)
                .map_err(|e| format!("soquete do proxy herdado: {e}"))?;
            crate::util::registrar(&format!(
                "proxy da borda: soquete herdado do systemd em {} (religada sem porta fechada)",
                caminho.display()
            ));
            return Ok(l);
        }
        crate::ouvinte::soquete_proxy(caminho)
    }

    /// O ouvinte de `endereco`: o herdado do systemd, se houver, senão `bind`.
    pub async fn abrir(
        herdados: &mut Herdados,
        endereco: SocketAddr,
        rotulo: &str,
    ) -> Result<tokio::net::TcpListener, String> {
        if let Some(l) = herdados.tomar(endereco) {
            l.set_nonblocking(true)
                .map_err(|e| format!("{rotulo}: soquete herdado: {e}"))?;
            let l = tokio::net::TcpListener::from_std(l)
                .map_err(|e| format!("{rotulo}: soquete herdado: {e}"))?;
            crate::util::registrar(&format!(
                "{rotulo}: soquete herdado do systemd em {endereco} (religada sem porta fechada)"
            ));
            return Ok(l);
        }
        tokio::net::TcpListener::bind(endereco)
            .await
            .map_err(|e| format!("{rotulo}: {e}"))
    }

    #[cfg(test)]
    mod testes {
        #![allow(clippy::unwrap_used)]
        use super::*;

        #[test]
        fn quantos_segue_sd_listen_fds() {
            assert_eq!(quantos(Some("42"), Some("2"), 42), 2);
            assert_eq!(quantos(Some(" 42 "), Some("1"), 42), 1);
            // Herdado de um pai: outro pid.
            assert_eq!(quantos(Some("41"), Some("2"), 42), 0);
            assert_eq!(quantos(None, Some("2"), 42), 0);
            assert_eq!(quantos(Some("42"), None, 42), 0);
            assert_eq!(quantos(Some("42"), Some("0"), 42), 0);
            assert_eq!(quantos(Some("42"), Some("x"), 42), 0);
            assert_eq!(quantos(Some("42"), Some("999"), 42), 0);
        }

        #[tokio::test]
        async fn herdado_casa_pelo_endereco_e_o_resto_faz_bind() {
            let a = TcpListener::bind("127.0.0.1:0").unwrap();
            let b = TcpListener::bind("127.0.0.1:0").unwrap();
            let (ea, eb) = (a.local_addr().unwrap(), b.local_addr().unwrap());
            let mut h = Herdados::de(vec![a, b], Vec::new());
            let l = abrir(&mut h, ea, "api").await.unwrap();
            assert_eq!(l.local_addr().unwrap(), ea);
            // Endereço livre que não veio do systemd: bind normal.
            let livre = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let l2 = abrir(&mut h, livre, "nos").await.unwrap();
            assert_eq!(l2.local_addr().unwrap(), livre);
            assert_eq!(h.descartar_sobras(), vec![eb.to_string()]);
            // O soquete herdado atende de verdade.
            let c = tokio::spawn(async move { tokio::net::TcpStream::connect(ea).await });
            let (_s, _) = l.accept().await.unwrap();
            assert!(c.await.unwrap().is_ok());
        }

        #[tokio::test]
        async fn proxy_herdado_nao_e_recriado() {
            let dir = std::env::temp_dir().join(format!("orq-herdado-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let caminho = dir.join("borda.sock");
            let u = UnixListener::bind(&caminho).unwrap();
            let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&caminho).unwrap());
            let mut h = Herdados::de(Vec::new(), vec![u]);
            // Mesmo caminho escrito de outro jeito (com `.`): casa pelo caminho resolvido.
            let l = abrir_proxy(&mut h, &dir.join(".").join("borda.sock")).unwrap();
            let ino2 = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&caminho).unwrap());
            assert_eq!(ino, ino2, "o arquivo do soquete herdado foi recriado");
            assert!(h.descartar_sobras().is_empty());
            let c = tokio::spawn({
                let p = caminho.clone();
                async move { tokio::net::UnixStream::connect(p).await }
            });
            let (_s, _) = l.accept().await.unwrap();
            assert!(c.await.unwrap().is_ok());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
