//! D5 da distribuição entre nós (`docs/distribuicao-entre-nos.md` 3.3, 3.5 e 5.6): o
//! despachante real da equipe (`DespachanteEquipeSrv`) com `[distribuicao] ligada = true` e
//! dois nós falsos da ana (conexão em `srv.conexoes`, como em `fatia_r_despachante.rs`), cada um
//! com o seu retrato `no.estado` (bloco `carga` da revisão 9) e o seu jeito de responder.
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada da coordenação roda.
//!
//! Casos: um nó só (igual a hoje, mesmo saturado ou sem carga) e dois nós sem vínculo
//! ("escolha o servidor"); casa saturada abre no outro nó ligado (e a pasta vai pela raiz do
//! nó); desconhecido nunca recebe redistribuído; conta pronta só num nó; área cruzada
//! (negativa); recusa certa passa ao próximo nó; prazo estourado não abre no segundo nó, nem na
//! repetição da mesma abertura lógica.
//!
//! Regressões da revisão cross-model: a mesma abertura lógica ao mesmo tempo decide uma
//! vez só (achado 5); leitura da decisão anterior que falha fecha sem abrir em nó nenhum, nem
//! pela regra de hoje (achado 5); sem auditoria gravada não há redistribuição (achado 8);
//! política com lista vazia tira o nó (achado 12).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_equipe::bastao::ERRO_ESCOLHA_SERVIDOR;
use nucleo_equipe::trocas::{DespachanteConversas, PedidoAbrirConversa};
use nucleo_redesenho::equipe_conversa::PortaMotorSubchat;
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::distribuicao_abertura::ConfigDistribuicao;
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use sqlx::SqlitePool;
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana@exemplo.com";
const GIB: u64 = 1 << 30;

struct Amb {
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    desp: Arc<DespachanteEquipeSrv>,
    pasta: String,
    _app: axum::Router,
    _dir: tempfile::TempDir,
}

impl Amb {
    fn pool(&self) -> &SqlitePool {
        self.nucleo.pool_nucleo()
    }
}

/// Servidor com as áreas `trabalho` e `outra` (ana nas duas), distribuição ligada e prazo de
/// abertura curto (o nó mudo do caso do prazo).
async fn subir() -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    std::fs::create_dir_all(raiz.join("outra")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta = raiz.join("trabalho").to_string_lossy().into_owned();
    let area = |id: &str, nome: &str| AreaConfig {
        id: id.to_owned(),
        nome: nome.to_owned(),
        descricao: String::new(),
        caminho: raiz.join(id),
        cor: "azul".to_owned(),
        arquivada: false,
        membros: vec![ANA.to_owned()],
    };
    let cfg = Config {
        pasta_dados: pasta_srv.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta_srv.join("dummy.crt"),
        chave_tls: pasta_srv.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 15,
        prazo_abrir_s: 2,
        token: vec![Token {
            resumo: format!("sha256:{}", sha256_hex("tok-d5-ana-0123456789abcdef")),
            pessoa: ANA.to_owned(),
            nome: ANA.to_owned(),
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        }],
        origens_permitidas: vec!["https://tela.exemplo".to_owned()],
        limites: Limites {
            escritas_por_minuto: 500,
            aberturas_por_minuto: 200,
            ..Limites::default()
        },
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![area("trabalho", "Trabalho"), area("outra", "Outra")],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: ConfigDistribuicao {
            ligada: true,
            ..ConfigDistribuicao::default()
        },
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
    };
    let srv = Srv::novo(cfg).unwrap();
    let desp = Arc::new(DespachanteEquipeSrv::novo(&srv));
    let mut cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    cfg_n2.despachante_equipe = Some(desp.clone());
    cfg_n2.motor_subchat = Some(desp.clone());
    cfg_n2.motor_retomada = Some(desp.clone());
    let seeds = srv.cfg.area.clone();
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &seeds,
        &[ANA.to_owned()],
    )
    .await
    .unwrap();
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    Amb {
        srv,
        nucleo,
        desp,
        pasta,
        _app: app,
        _dir: dir,
    }
}

/// Retrato `no.estado` com o bloco `carga` lido agora: `acordadas` de `teto` sessões, memória
/// folgada. `acordadas >= teto` satura (`TetoSessoes`).
fn estado_com_carga(acordadas: u32, teto: u32) -> Value {
    json!({
        "sessoes_acordadas": acordadas,
        "memoria_bytes": 0,
        "carga": {
            "lido_em": util::agora(),
            "cpus": 8,
            "carga_1m": 0.5,
            "cpu_pct": 10.0,
            "mem_total_bytes": 16 * GIB,
            "mem_disponivel_bytes": 12 * GIB,
            "psi_cpu_some10": 0.0,
            "psi_mem_some10": 0.0,
            "disco_livre_bytes": 100 * GIB,
            "fila_local": 0,
            "tetos": {"sessoes_acordadas": teto, "memoria_no_mb": 0},
            "saturado": false,
            "motivo": ""
        }
    })
}

fn livre() -> Value {
    estado_com_carga(0, 10)
}

fn saturado() -> Value {
    estado_com_carga(4, 4)
}

/// Motor antigo (sem bloco `carga`): carga desconhecida.
fn sem_carga() -> Value {
    json!({"sessoes_acordadas": 0, "memoria_bytes": 0})
}

#[derive(Clone, Copy)]
enum Jeito {
    Abre,
    /// Recusa o `sessao.abrir` com este código (antes de a sessão nascer).
    Recusa(&'static str),
    /// Nunca responde (prazo estourado).
    Mudo,
}

type Log = Arc<Mutex<Vec<Value>>>;

/// Nó falso da ana conectado, com o retrato `estado` e o jeito de responder ao `sessao.abrir`.
async fn ligar_no(amb: &Amb, no_id: &str, estado: Value, jeito: Jeito) -> Log {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-d5",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": ANA,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": "leo",
        "ultimo_no_estado": estado,
        "criado_em": util::agora(),
    });
    amb.srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&amb.srv, no_id)
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&amb.srv.conexoes).insert(no_id.to_owned(), con.clone());
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log_c = log.clone();
    let seq = AtomicUsize::new(0);
    let prefixo = format!("s-{no_id}");
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            log_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let nome = v["nome"].as_str().unwrap_or_default();
            let env = match (nome, jeito) {
                ("sessao.abrir", Jeito::Mudo) => continue,
                ("sessao.abrir", Jeito::Recusa(codigo)) => json!({
                    "v": 1, "tipo": "resposta", "id": id, "ok": false,
                    "erro": {"codigo": codigo, "mensagem": "recusado pelo nó falso"}
                }),
                ("sessao.abrir", Jeito::Abre) => {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({"v": 1, "tipo": "resposta", "id": id, "ok": true,
                           "resultado": {"sessao": format!("{prefixo}-{n}")}})
                }
                _ => json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": {}}),
            };
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });
    log
}

fn aberturas(log: &Log) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|v| v["nome"] == "sessao.abrir")
        .cloned()
        .collect()
}

/// Liga o nó à área com esta raiz (como a rota do dono, direto na tabela).
async fn ligar_area(amb: &Amb, no: &str, area: &str, raiz: &str) {
    let t = util::agora_unix();
    sqlx::query(
        "INSERT INTO nos_areas (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, \
         atualizado_em) VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?5)",
    )
    .bind(no)
    .bind(area)
    .bind(raiz)
    .bind(ANA)
    .bind(t)
    .execute(amb.pool())
    .await
    .unwrap();
}

async fn casa(amb: &Amb, area: &str, no: &str) {
    sqlx::query(
        "INSERT INTO distribuicao_preferencias \
         (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados, atualizado_em) \
         VALUES (?1, ?2, 'auto', NULL, ?3, 0, ?4)",
    )
    .bind(ANA)
    .bind(area)
    .bind(no)
    .bind(util::agora_unix())
    .execute(amb.pool())
    .await
    .unwrap();
}

/// `(tipo, no_preferido, no_escolhido, resultado, motivo)`.
type Linha = (String, Option<String>, Option<String>, String, String);

/// As decisões da ana, em ordem de gravação.
async fn decisoes(amb: &Amb) -> Vec<Linha> {
    sqlx::query_as(
        "SELECT tipo, no_preferido, no_escolhido, resultado, motivo FROM distribuicao_decisoes \
          WHERE pessoa = ?1 ORDER BY id",
    )
    .bind(ANA)
    .fetch_all(amb.pool())
    .await
    .unwrap()
}

fn pedido(amb: &Amb, texto: &str) -> PedidoAbrirConversa {
    PedidoAbrirConversa {
        email: ANA.to_owned(),
        pedido: texto.to_owned(),
        agente: "claude".to_owned(),
        modelo: String::new(),
        esforco: String::new(),
        cwd: amb.pasta.clone(),
        titulo: "Conversa".to_owned(),
        funcionario_id: None,
        startup_id: None,
        mae_id: None,
        area: "trabalho".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        no_de: None,
        de: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_um_no_igual_a_hoje_e_dois_sem_vinculo_pedem_escolha() {
    let amb = subir().await;
    // Um nó só, sem vínculo de área e saturado: abre nele (fila no nó, nunca recusa).
    let log_a = ligar_no(&amb, "no-a", saturado(), Jeito::Abre).await;
    let r = amb
        .desp
        .abrir_conversa(pedido(&amb, "UM-NO"))
        .await
        .expect("um nó: abre nele");
    assert_eq!(r.sessao, "s-no-a-1");
    assert_eq!(aberturas(&log_a).len(), 1);
    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(d[0].0, "abertura");
    assert_eq!(d[0].2.as_deref(), Some("no-a"));
    assert_eq!(d[0].3, "fila");
    assert_eq!(d[0].4, "afinidade_saturada");

    // Sem bloco `carga` (motor antigo): o único nó próprio continua valendo.
    let amb2 = subir().await;
    let log_b = ligar_no(&amb2, "no-b", sem_carga(), Jeito::Abre).await;
    let r = amb2
        .desp
        .abrir_conversa(pedido(&amb2, "SEM-CARGA"))
        .await
        .expect("motor antigo: abre no único nó");
    assert_eq!(r.sessao, "s-no-b-1");
    assert_eq!(aberturas(&log_b).len(), 1);
    assert_eq!(decisoes(&amb2).await[0].4, "afinidade");

    // Segundo nó próprio, nenhum ligado à área: nada escolhe por ela (a recusa de hoje).
    let log_a2 = ligar_no(&amb, "no-a2", livre(), Jeito::Abre).await;
    let e = amb
        .desp
        .abrir_conversa(pedido(&amb, "DOIS-NOS"))
        .await
        .expect_err("dois nós sem vínculo: escolha o servidor");
    assert!(
        e.mensagem.starts_with(ERRO_ESCOLHA_SERVIDOR),
        "{}",
        e.mensagem
    );
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(aberturas(&log_a2).is_empty());
    let d = decisoes(&amb).await;
    assert_eq!(d.last().unwrap().3, "recusado");
    assert_eq!(d.last().unwrap().4, "escolha_servidor");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_casa_saturada_abre_no_outro_no_ligado_pela_raiz_dele() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", saturado(), Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", "/srv/nob/trabalho").await;
    casa(&amb, "trabalho", "no-a").await;

    let r = amb
        .desp
        .abrir_conversa(pedido(&amb, "REDISTRIBUI"))
        .await
        .expect("abre no nó com vaga");
    assert_eq!(r.sessao, "s-no-b-1");
    assert!(aberturas(&log_a).is_empty());
    let ab = aberturas(&log_b);
    assert_eq!(ab.len(), 1);
    // A pasta vai pela raiz da área no nó escolhido, nunca pelo caminho do servidor.
    assert_eq!(ab[0]["dados"]["pasta"], "/srv/nob/trabalho");
    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(d[0].1.as_deref(), Some("no-a"));
    assert_eq!(d[0].2.as_deref(), Some("no-b"));
    assert_eq!(
        (d[0].3.as_str(), d[0].4.as_str()),
        ("escolhido", "redistribuido")
    );
    let cand: String = sqlx::query_scalar("SELECT candidatos_json FROM distribuicao_decisoes")
        .fetch_one(amb.pool())
        .await
        .unwrap();
    assert!(!cand.contains("/srv"), "sem caminho na auditoria: {cand}");

    // Achado 3: subchat da sessão mãe aberta no nó com `raiz_no != raiz_srv` abre nele sem 403.
    let sub = amb
        .desp
        .abrir_subchat(ANA, "", &r.sessao, "claude", "Sub D5", "Oi filho")
        .await
        .expect("subchat de mãe em nó com raiz própria abre sem 403");
    assert_eq!(sub, "s-no-b-2");
    let ab = aberturas(&log_b);
    assert_eq!(ab.len(), 2);
    assert_eq!(ab[1]["dados"]["pasta"], "/srv/nob/trabalho");
    assert_eq!(
        decisoes(&amb).await.len(),
        1,
        "subchat com mãe do servidor segue preso ao nó dela"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_desconhecido_nunca_recebe_redistribuido() {
    let amb = subir().await;
    // Casa saturada que recusa de verdade; o outro nó ligado não manda `carga`.
    let log_a = ligar_no(
        &amb,
        "no-a",
        saturado(),
        Jeito::Recusa("politica.teto_sessoes"),
    )
    .await;
    let log_b = ligar_no(&amb, "no-b", sem_carga(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    casa(&amb, "trabalho", "no-a").await;

    let e = amb
        .desp
        .abrir_conversa(pedido(&amb, "SO-NA-CASA"))
        .await
        .expect_err("fica na fila da casa: a recusa dela volta");
    assert_eq!(e.status, 403, "{}", e.mensagem);
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(aberturas(&log_b).is_empty(), "desconhecido não recebe");
    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 1, "a casa já tentada não gera outra linha: {d:?}");
    assert_eq!(
        (d[0].3.as_str(), d[0].4.as_str()),
        ("fila", "afinidade_saturada")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_conta_pronta_so_num_no() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", livre(), Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    // Conta pessoal da ana para o claude, com perfil pronto só no `no-b`. Sem ela o desempate
    // daria `no-a` (mesma folga, menor `no_id`).
    let agora = util::agora_unix();
    let hash = util::sha256_hex(b"teste.conta\0d5");
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, criado_em, atualizado_em) \
         VALUES (?1, ?1, 'Ana', 'usuario', 'completo', 'oidc', 'ativa', ?2, ?2) \
         ON CONFLICT(pessoa) DO UPDATE SET estado = 'ativa', escopo_acesso = 'completo', origem_auth = 'oidc'",
    )
    .bind(ANA)
    .bind(agora)
    .execute(amb.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES ('ct_ana_d5', 'pessoal', ?1, 'claude', 'login_assinatura', 'Ana D5', 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', ?1, \
                 'titular_reauth', ?2, 'etag-12345678', ?3, ?3, ?3)",
    )
    .bind(ANA)
    .bind(&hash)
    .bind(agora)
    .execute(amb.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES ('ct_ana_d5', 'no-b', 'p-ana-b', 'importado_pasta', 'pronto', ?1, ?2, ?2)",
    )
    .bind(ANA)
    .bind(agora)
    .execute(amb.pool())
    .await
    .unwrap();
    servico::agentes_contas::garantir_linhas_cota_da_conta(amb.pool(), "ct_ana_d5")
        .await
        .unwrap();

    let r = amb
        .desp
        .abrir_conversa(pedido(&amb, "CONTA-NO-B"))
        .await
        .expect("abre onde a conta está pronta");
    assert_eq!(r.sessao, "s-no-b-1");
    assert!(aberturas(&log_a).is_empty(), "a conta nunca viaja");
    let ab = aberturas(&log_b);
    assert_eq!(ab[0]["dados"]["perfil"], "p-ana-b");
    let d = decisoes(&amb).await;
    assert_eq!(
        (d[0].3.as_str(), d[0].4.as_str()),
        ("escolhido", "automatico")
    );
    // Nenhum perfil foi criado no `no-a` pela decisão.
    let perfis_a: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM agentes_contas_perfis WHERE no_id = 'no-a'")
            .fetch_one(amb.pool())
            .await
            .unwrap();
    assert_eq!(perfis_a, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_area_cruzada_nunca_cai_no_no_de_outra_area() {
    let amb = subir().await;
    let log_a = ligar_no(
        &amb,
        "no-a",
        saturado(),
        Jeito::Recusa("politica.teto_sessoes"),
    )
    .await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    // `no-b` livre, mas ligado só à área `outra`.
    let raiz_outra = std::path::Path::new(&amb.pasta)
        .with_file_name("outra")
        .to_string_lossy()
        .into_owned();
    ligar_area(&amb, "no-b", "outra", &raiz_outra).await;
    casa(&amb, "trabalho", "no-a").await;

    let e = amb
        .desp
        .abrir_conversa(pedido(&amb, "AREA-A"))
        .await
        .expect_err("fila na casa; nunca o nó de outra área");
    assert_eq!(e.status, 403, "{}", e.mensagem);
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(aberturas(&log_b).is_empty());
    let cand: String = sqlx::query_scalar("SELECT candidatos_json FROM distribuicao_decisoes")
        .fetch_one(amb.pool())
        .await
        .unwrap();
    let cand: Value = serde_json::from_str(&cand).unwrap();
    let b = cand
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["no"] == "no-b")
        .unwrap();
    assert_eq!(b["excluido_por"], "area");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_recusa_certa_passa_ao_proximo_no() {
    let amb = subir().await;
    // A casa parecia livre no retrato, mas recusa pelo teto: a sessão não nasceu.
    let log_a = ligar_no(
        &amb,
        "no-a",
        livre(),
        Jeito::Recusa("politica.teto_sessoes"),
    )
    .await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    casa(&amb, "trabalho", "no-a").await;

    let r = amb
        .desp
        .abrir_conversa(pedido(&amb, "PROXIMO"))
        .await
        .expect("abre no segundo nó");
    assert_eq!(r.sessao, "s-no-b-1");
    assert_eq!(aberturas(&log_a).len(), 1);
    assert_eq!(aberturas(&log_b).len(), 1);
    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 2, "{d:?}");
    assert_eq!(
        (d[0].0.as_str(), d[0].2.as_deref()),
        ("abertura", Some("no-a"))
    );
    assert_eq!(
        (d[1].0.as_str(), d[1].2.as_deref(), d[1].4.as_str()),
        ("retentativa", Some("no-b"), "redistribuido")
    );

    // Erro do nó que não garante nada (5xx): não passa ao próximo.
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", livre(), Jeito::Recusa("no.interno")).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    casa(&amb, "trabalho", "no-a").await;
    amb.desp
        .abrir_conversa(pedido(&amb, "5XX"))
        .await
        .expect_err("erro incerto volta como está");
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(aberturas(&log_b).is_empty());
    assert_eq!(decisoes(&amb).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_prazo_estourado_nao_abre_em_dois_nos() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", livre(), Jeito::Mudo).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    casa(&amb, "trabalho", "no-a").await;

    amb.desp
        .abrir_conversa(pedido(&amb, "SEM-RESPOSTA"))
        .await
        .expect_err("prazo: a abertura fica incerta");
    assert!(!aberturas(&log_a).is_empty());
    assert!(aberturas(&log_b).is_empty(), "nunca o segundo nó");

    // A equipe repete a mesma abertura lógica: volta ao mesmo nó, sem decisão nova.
    amb.desp
        .abrir_conversa(pedido(&amb, "SEM-RESPOSTA"))
        .await
        .expect_err("ainda sem resposta");
    assert!(aberturas(&log_b).is_empty(), "a repetição também não dobra");
    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(d[0].2.as_deref(), Some("no-a"));
}

/// Achado 5: duas aberturas da mesma conversa lógica ao mesmo tempo decidem uma vez só e nunca
/// chegam ao segundo nó.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d5_mesma_abertura_ao_mesmo_tempo_decide_uma_vez() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", livre(), Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    casa(&amb, "trabalho", "no-a").await;

    let (r1, r2) = tokio::join!(
        amb.desp.abrir_conversa(pedido(&amb, "AO-MESMO-TEMPO")),
        amb.desp.abrir_conversa(pedido(&amb, "AO-MESMO-TEMPO")),
    );
    assert!(r1.is_ok() || r2.is_ok(), "{r1:?} {r2:?}");
    assert!(aberturas(&log_b).is_empty(), "nunca o segundo nó");
    assert!(!aberturas(&log_a).is_empty());
    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 1, "uma decisão só: {d:?}");
    assert_eq!(d[0].2.as_deref(), Some("no-a"));
}

/// Achado 5: se a decisão anterior não pode ser lida, a abertura fecha falhando: nem decide de
/// novo nem cai na regra de hoje (que abriria noutro nó).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_leitura_da_decisao_falha_fecha_sem_abrir() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", livre(), Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    sqlx::query("DROP TABLE distribuicao_decisoes")
        .execute(amb.pool())
        .await
        .unwrap();
    let e = amb
        .desp
        .abrir_conversa(pedido(&amb, "SEM-LEITURA"))
        .await
        .expect_err("fecha falhando");
    assert_eq!(e.status, 503, "{}", e.mensagem);
    assert!(aberturas(&log_a).is_empty());
    assert!(aberturas(&log_b).is_empty());
}

/// Achado 8 (4.4): sem a linha de auditoria gravada não há redistribuição, mesmo quando o nó
/// alternativo também é a casa da pessoa (`Afinidade::Casa`): a abertura volta à regra de hoje.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_sem_auditoria_nao_redistribui() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", saturado(), Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    // `no-b` tem afinidade secundária (`Casa`), mas a referência está em `no-a` (`Referencia`,
    // saturado): `decidir` redistribui para `no-b` (`motivo::REDISTRIBUIDO`).
    casa(&amb, "trabalho", "no-b").await;
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-ref-a",
            &json!({
                "sessao": "s-ref-a",
                "no": "no-a",
                "dono_sessao": ANA,
                "estado": "livre",
                "area": "trabalho",
                "pasta": &amb.pasta,
            }),
        )
        .unwrap();
    let t = util::agora_unix();
    sqlx::query(
        "INSERT INTO conversas (id, email, sessao, titulo, area_trabalho, cwd, criado_em, atualizado_em) \
         VALUES (77, ?1, 's-ref-a', 'Ref', 'trabalho', ?2, ?3, ?3)",
    )
    .bind(ANA)
    .bind(&amb.pasta)
    .bind(t)
    .execute(amb.pool())
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER d5_teste_sem_auditoria BEFORE INSERT ON distribuicao_decisoes \
         BEGIN SELECT RAISE(ABORT, 'auditoria fora do ar'); END",
    )
    .execute(amb.pool())
    .await
    .unwrap();

    let mut p_ref = pedido(&amb, "SEM-AUDITORIA-REF");
    p_ref.no_de = Some(77);
    let r = amb
        .desp
        .abrir_conversa(p_ref)
        .await
        .expect("sem auditoria volta à referência (regra de hoje), nunca redistribui");
    assert_eq!(r.sessao, "s-no-a-1");
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(
        aberturas(&log_b).is_empty(),
        "nunca redistribuído para a casa secundária sem auditoria"
    );

    // Sem referência e com a casa saturada: volta à regra de hoje (com dois nós, "escolha o
    // servidor"), e nenhum nó novo recebe nada.
    sqlx::query(
        "UPDATE distribuicao_preferencias SET no_casa = 'no-a' \
          WHERE pessoa = ?1 AND area_id = 'trabalho'",
    )
    .bind(ANA)
    .execute(amb.pool())
    .await
    .unwrap();
    let e = amb
        .desp
        .abrir_conversa(pedido(&amb, "SEM-AUDITORIA"))
        .await
        .expect_err("sem auditoria, sem redistribuição");
    assert!(
        e.mensagem.starts_with(ERRO_ESCOLHA_SERVIDOR),
        "{}",
        e.mensagem
    );
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(
        aberturas(&log_b).is_empty(),
        "nunca redistribuído sem auditoria"
    );
}

/// Achado 12: política do nó com lista vazia de agentes (como no motor: não permite nada) tira
/// o nó, mesmo sendo a casa; a abertura vai ao outro nó.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_politica_vazia_tira_o_no() {
    let amb = subir().await;
    let mut estado_a = livre();
    estado_a["politica"] =
        json!({"valida": true, "agentes_permitidos": [], "pastas_permitidas": []});
    let log_a = ligar_no(&amb, "no-a", estado_a, Jeito::Abre).await;
    let _log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", &amb.pasta).await;
    casa(&amb, "trabalho", "no-a").await;
    let r = amb
        .desp
        .abrir_conversa(pedido(&amb, "POLITICA-VAZIA"))
        .await
        .expect("abre no outro nó");
    assert_eq!(r.sessao, "s-no-b-1");
    assert!(aberturas(&log_a).is_empty());
    let cand: String = sqlx::query_scalar("SELECT candidatos_json FROM distribuicao_decisoes")
        .fetch_one(amb.pool())
        .await
        .unwrap();
    let cand: Value = serde_json::from_str(&cand).unwrap();
    let a = cand
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["no"] == "no-a")
        .unwrap();
    assert_eq!(a["elegivel"], false);
}

/// Caso #108307: conversa aberta por outra conversa (consulta, repasse, sub chat) fica na máquina
/// da conversa que abriu (`no_referencia`), esperando a vez mesmo quando essa máquina está
/// saturada e outra está livre — inclusive sem retentar no segundo nó em caso de recusa certa.
/// Conversa sem conversa de origem segue sendo distribuída normalmente.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_filha_fica_no_no_da_origem_mesmo_saturado_e_raiz_continua_distribuida() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-a", saturado(), Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", "/srv/nob/trabalho").await;
    casa(&amb, "trabalho", "no-a").await;

    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-origem-a",
            &json!({
                "sessao": "s-origem-a",
                "no": "no-a",
                "dono_sessao": ANA,
                "estado": "livre",
                "area": "trabalho",
                "pasta": &amb.pasta,
            }),
        )
        .unwrap();
    let t = util::agora_unix();
    sqlx::query(
        "INSERT INTO conversas (id, email, sessao, titulo, area_trabalho, cwd, criado_em, atualizado_em) \
         VALUES (77, ?1, 's-origem-a', 'Origem na VPS', 'trabalho', ?2, ?3, ?3)",
    )
    .bind(ANA)
    .bind(&amb.pasta)
    .bind(t)
    .execute(amb.pool())
    .await
    .unwrap();

    // 1. Consulta / repasse (`no_de = Some(77)`, sem `mae_id`): fica no nó da origem (`no-a`),
    // em fila, mesmo com `no-a` saturado e `no-b` livre.
    let mut p_consulta = pedido(&amb, "CONSULTA-LOCAL");
    p_consulta.no_de = Some(77);
    let r = amb
        .desp
        .abrir_conversa(p_consulta)
        .await
        .expect("consulta fica no nó da conversa que abriu");
    assert_eq!(r.sessao, "s-no-a-1");
    assert_eq!(aberturas(&log_a).len(), 1);
    assert!(
        aberturas(&log_b).is_empty(),
        "consulta nunca vai para outro nó onde o ramo/arquivo local não existe"
    );

    // 2. Sub chat (`mae_id = Some(77)` e `no_de = Some(77)`): também fica em `no-a`.
    let mut p_sub = pedido(&amb, "SUBCHAT-LOCAL");
    p_sub.mae_id = Some(77);
    p_sub.no_de = Some(77);
    let r_sub = amb
        .desp
        .abrir_conversa(p_sub)
        .await
        .expect("sub chat fica no nó da mãe");
    assert_eq!(r_sub.sessao, "s-no-a-2");
    assert_eq!(aberturas(&log_a).len(), 2);
    assert!(aberturas(&log_b).is_empty());

    let d = decisoes(&amb).await;
    assert_eq!(d.len(), 2, "{d:?}");
    for row in &d {
        assert_eq!(row.1.as_deref(), Some("no-a"));
        assert_eq!(row.2.as_deref(), Some("no-a"));
        assert_eq!(
            (row.3.as_str(), row.4.as_str()),
            ("fila", "fixado_saturado")
        );
    }

    // 3. Conversa sem conversa de origem no mesmo cenário continua sendo redistribuída para `no-b`.
    let r_raiz = amb
        .desp
        .abrir_conversa(pedido(&amb, "RAIZ-DISTRIBUIDA"))
        .await
        .expect("abertura sem origem continua distribuída");
    assert_eq!(r_raiz.sessao, "s-no-b-1");
    assert_eq!(aberturas(&log_b).len(), 1);
    let d = decisoes(&amb).await;
    assert_eq!(
        (d[2].2.as_deref(), d[2].3.as_str(), d[2].4.as_str()),
        (Some("no-b"), "escolhido", "redistribuido")
    );

    // 4. Mesmo quando `no-a` devolve recusa certa (`politica.teto_sessoes`), a filha não tenta
    // `no-b`: devolve a recusa do nó da origem para esperar a vez nele.
    let amb2 = subir().await;
    let log2_a = ligar_no(
        &amb2,
        "no-a",
        saturado(),
        Jeito::Recusa("politica.teto_sessoes"),
    )
    .await;
    let log2_b = ligar_no(&amb2, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb2, "no-a", "trabalho", &amb2.pasta).await;
    ligar_area(&amb2, "no-b", "trabalho", "/srv/nob/trabalho").await;
    casa(&amb2, "trabalho", "no-a").await;
    amb2.srv
        .banco
        .gravar(
            SESSOES,
            "s-origem-a2",
            &json!({
                "sessao": "s-origem-a2",
                "no": "no-a",
                "dono_sessao": ANA,
                "estado": "livre",
                "area": "trabalho",
                "pasta": &amb2.pasta,
            }),
        )
        .unwrap();
    sqlx::query(
        "INSERT INTO conversas (id, email, sessao, titulo, area_trabalho, cwd, criado_em, atualizado_em) \
         VALUES (78, ?1, 's-origem-a2', 'Origem 2', 'trabalho', ?2, ?3, ?3)",
    )
    .bind(ANA)
    .bind(&amb2.pasta)
    .bind(t)
    .execute(amb2.pool())
    .await
    .unwrap();

    let mut p_rec = pedido(&amb2, "CONSULTA-TETO");
    p_rec.no_de = Some(78);
    let err = amb2
        .desp
        .abrir_conversa(p_rec)
        .await
        .expect_err("recusa certa no nó da origem não transborda para o segundo nó");
    assert_eq!(err.status, 403, "{}", err.mensagem);
    assert_eq!(aberturas(&log2_a).len(), 1);
    assert!(
        aberturas(&log2_b).is_empty(),
        "nunca tenta o segundo nó para filha"
    );
    assert_eq!(decisoes(&amb2).await.len(), 1);
}

/// Regressão do despacho da equipe (`orq_falar` / `orq_abrir` / `bastao`):
/// 1) Quando `opcoes_json` está desatualizado (sem `gemini-helium`) ou a conta está limitada no nó
///    fixado da conversa de origem (`no_de`), `DespachanteEquipeSrv::abrir_conversa` faz failover
///    para a reserva do funcionário (`gemini-4-neon`) no próprio nó da origem sem vazar para outro
///    nó e devolve o modelo efetivo em `ConversaAberta.modelo`.
/// 2) Falha real de política/pasta no nó fixado NÃO faz failover silencioso.
/// 3) Quando `sessao.aberta` chega com `dados.anuncio.opcoes` trazendo `gemini-helium`, o servidor
///    reconcilia `agentes_contas_perfis.opcoes_json` (idempotente se nada mudar) e a próxima
///    abertura em `antigravity/gemini-helium` passa direto sem precisar de failover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_despachante_failover_conta_e_sincronizacao_opcoes_em_sessao_aberta() {
    let amb = subir().await;
    let pool = amb.pool();
    let agora_s = util::agora_unix();
    let agora_ms = servico::nucleo::agora_ms();

    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, criado_em, atualizado_em) \
         VALUES (?1, ?1, 'Ana', 'usuario', 'completo', 'oidc', 'ativa', ?2, ?2) \
         ON CONFLICT(pessoa) DO UPDATE SET estado = 'ativa', escopo_acesso = 'completo', origem_auth = 'oidc'",
    )
    .bind(ANA)
    .bind(agora_s)
    .execute(pool)
    .await
    .unwrap();

    let mut est_a = livre();
    est_a["politica"] = json!({
        "valida": true,
        "agentes_permitidos": ["claude", "antigravity"],
        "pastas_permitidas": [&amb.pasta]
    });
    let log_a = ligar_no(&amb, "no-a", est_a, Jeito::Abre).await;
    let log_b = ligar_no(&amb, "no-b", livre(), Jeito::Abre).await;
    ligar_area(&amb, "no-a", "trabalho", &amb.pasta).await;
    ligar_area(&amb, "no-b", "trabalho", "/srv/nob/trabalho").await;
    casa(&amb, "trabalho", "no-a").await;

    // Sessão mãe rodando em `no-a`.
    amb.srv
        .banco
        .gravar(
            SESSOES,
            "s-origem-a",
            &json!({
                "sessao": "s-origem-a",
                "no": "no-a",
                "dono_sessao": ANA,
                "estado": "livre",
                "agente": "antigravity",
                "area": "trabalho",
                "pasta": &amb.pasta,
                "modo": {"classe": "sem_permissao", "id": "sem-permissao"},
            }),
        )
        .unwrap();
    sqlx::query(
        "INSERT INTO conversas (id, email, agente, sessao, titulo, area_trabalho, cwd, criado_em, atualizado_em) \
         VALUES (77, ?1, 'antigravity', 's-origem-a', 'Origem em no-a', 'trabalho', ?2, ?3, ?3)",
    )
    .bind(ANA)
    .bind(&amb.pasta)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    // Conta Antigravity pronta em `no-a`, com `opcoes_json` antigo (sem `gemini-helium`).
    let opcoes_antigo = json!({
        "modos": [{"id": "default", "nome": "Default"}],
        "config": [{
            "id": "model",
            "category": "model",
            "currentValue": "gemini-4-neon",
            "options": [
                {"value": "gemini-4-neon", "name": "Gemini 4 Neon"},
                {"value": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen"}
            ]
        }]
    })
    .to_string();
    for (cid, prov, apelido, perfil, opcoes) in [
        (
            "ct_ag_eq_1",
            "antigravity",
            "agy-1",
            "c10-ct_ag_eq_1",
            opcoes_antigo.as_str(),
        ),
        ("ct_cl_eq_1", "claude", "claude-1", "c10-ct_cl_eq_1", "{}"),
    ] {
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', ?2, ?3, 'login_assinatura', ?4, 'dono', 'ativa', 0, 'ativa', \
                     '', 'vigente', 'a•••@exemplo.com', ?2, 'titular_reauth', ?5, 'etag-12345678', \
                     ?6, ?6, ?6)",
        )
        .bind(cid)
        .bind(ANA)
        .bind(prov)
        .bind(apelido)
        .bind(util::sha256_hex(cid.as_bytes()))
        .bind(agora_s)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, opcoes_json, \
              opcoes_medidas_em, opcoes_versao_cli, criado_em, atualizado_em) \
             VALUES (?1, 'no-a', ?2, 'importado_pasta', 'pronto', ?3, ?4, ?5, '1.5.24', ?5, ?5)",
        )
        .bind(cid)
        .bind(perfil)
        .bind(ANA)
        .bind(opcoes)
        .bind(agora_s - 86_400)
        .execute(pool)
        .await
        .unwrap();
        servico::agentes_contas::garantir_linhas_cota_da_conta(pool, cid)
            .await
            .unwrap();
    }
    // Claude em limite semanal ativo.
    sqlx::query(
        "UPDATE agentes_cotas_estado \
            SET estado_grupo = 'limitado_semanal', uso_5h_pct = 100.0, uso_semanal_pct = 100.0, \
                volta_semanal_em = ?1, volta_efetiva_em = ?1, ultimo_erro_codigo = 'limitado_semanal', \
                medido_em = ?2, atualizado_em = ?2, fonte_ultima_marca = 'leitura_uso' \
          WHERE conta_id = 'ct_cl_eq_1'",
    )
    .bind(agora_s + 3600)
    .bind(agora_s)
    .execute(pool)
    .await
    .unwrap();

    // Benchmark `copy_conteudo`: #1 gemini-helium, #2 claude/opus (limitado), #3 gemini-4-neon.
    let ranking_copy = json!([
        {"harness": "antigravity", "modelo": "gemini-helium", "esforco": "xhigh", "nome": "Gemini Helium", "score": 65.4, "motivo": "top1"},
        {"harness": "claude", "modelo": "opus", "esforco": "max", "nome": "Claude Opus", "score": 64.5, "motivo": "top2"},
        {"harness": "antigravity", "modelo": "gemini-4-neon", "esforco": "high", "nome": "Gemini 4 Neon", "score": 63.8, "motivo": "top3"}
    ])
    .to_string();
    sqlx::query(
        "INSERT INTO benchmarks (especialidade, fonte, ranking, proposta, atualizado_em) \
         VALUES ('copy_conteudo', 'teste', ?1, '', ?2) \
         ON CONFLICT(especialidade) DO UPDATE SET ranking = excluded.ranking, atualizado_em = excluded.atualizado_em",
    )
    .bind(&ranking_copy)
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    let func_id: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios \
         (slug, nome, papel, especialidade, modo_modelo, harness, modelo, esforco, conta, \
          fallback_harness, fallback_modelo, cwd_padrao, ativo, criado_em, atualizado_em) \
         VALUES ('copy-exec', 'Especialista Copy', 'executor', 'copy_conteudo', 'benchmark', \
                 'claude', 'sonnet', 'medium', '', 'antigravity', 'gemini-4-hydrogen', ?1, 1, ?2, ?2) \
         RETURNING id",
    )
    .bind(&amb.pasta)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();

    // 1) Consulta (`orq_falar`) para @copy-exec com `gemini-helium` ausente em `opcoes_json`:
    //    cai automaticamente para `gemini-4-neon` em `no-a` (sem vazar para `no-b`).
    let mut p_helium = pedido(&amb, "ESTUDO-COPY-1");
    p_helium.agente = "antigravity".to_owned();
    p_helium.modelo = "gemini-helium".to_owned();
    p_helium.esforco = "xhigh".to_owned();
    p_helium.funcionario_id = Some(func_id);
    p_helium.no_de = Some(77);
    let r1 = amb
        .desp
        .abrir_conversa(p_helium)
        .await
        .expect("failover de abertura no despachante deve abrir em gemini-4-neon");
    assert_eq!(r1.sessao, "s-no-a-1");
    assert_eq!(r1.agente, "antigravity");
    assert_eq!(r1.modelo, "gemini-4-neon");
    assert!(aberturas(&log_b).is_empty(), "nunca vaza para no-b");
    let ab1 = aberturas(&log_a);
    assert_eq!(ab1.len(), 1);
    assert_eq!(ab1[0]["dados"]["modelo"], "gemini-4-neon");

    // 2) Consulta começando em `claude/opus` (conta limitada na D5 → `fixado_inelegivel` por
    //    `!conta`): avança para `antigravity/gemini-4-neon` em `no-a`.
    let mut p_opus = pedido(&amb, "ESTUDO-COPY-2");
    p_opus.agente = "claude".to_owned();
    p_opus.modelo = "opus".to_owned();
    p_opus.esforco = "max".to_owned();
    p_opus.funcionario_id = Some(func_id);
    p_opus.no_de = Some(77);
    let r2 = amb
        .desp
        .abrir_conversa(p_opus)
        .await
        .expect("failover após fixado_inelegivel(!conta) deve abrir em gemini-4-neon");
    assert_eq!(r2.sessao, "s-no-a-2");
    assert_eq!(r2.agente, "antigravity");
    assert_eq!(r2.modelo, "gemini-4-neon");
    assert!(aberturas(&log_b).is_empty());

    // 3) Falha real de pasta fora da política em `no-a`: NÃO faz failover de modelo.
    let mut p_pasta_ruim = pedido(&amb, "PASTA-PROIBIDA");
    p_pasta_ruim.agente = "claude".to_owned();
    p_pasta_ruim.modelo = "opus".to_owned();
    p_pasta_ruim.cwd = "/pasta/proibida/inexistente".to_owned();
    p_pasta_ruim.funcionario_id = Some(func_id);
    p_pasta_ruim.no_de = Some(77);
    let err_pasta = amb
        .desp
        .abrir_conversa(p_pasta_ruim)
        .await
        .expect_err("pasta proibida não pode fazer failover silencioso");
    assert!(
        err_pasta.mensagem.contains("Onde roda"),
        "esperava erro de nó fixado/pasta, veio: {}",
        err_pasta.mensagem
    );
    assert_eq!(aberturas(&log_a).len(), 2);

    // 4) `sessao.aberta` chega do nó `no-a` anunciando `gemini-helium` no `anuncio.opcoes`:
    //    `agentes_contas_perfis.opcoes_json` atualiza na hora (preservando modos), uma repetição
    //    idêntica não regrava o banco, e a próxima abertura em `gemini-helium` passa direto.
    let ev_aberta = json!({
        "v": 1,
        "tipo": "evento",
        "nome": "sessao.aberta",
        "sessao": "s-no-a-1",
        "dados": {
            "agente": "antigravity",
            "modelo": "gemini-4-neon",
            "perfil": {"nome": "c10-ct_ag_eq_1", "tipo": "login_no_agente"},
            "anuncio": {
                "agente": {"id": "antigravity", "nome": "Antigravity ACP Server", "versao": "1.5.25"},
                "opcoes": [{
                    "id": "model",
                    "categoria": "model",
                    "atual": "gemini-4-neon",
                    "valores": [
                        {"valor": "gemini-4-neon", "nome": "Gemini Neon"},
                        {"valor": "gemini-helium", "nome": "Gemini Helium"},
                        {"valor": "gemini-4-hydrogen", "nome": "Gemini Hydrogen"}
                    ]
                }]
            }
        }
    });
    servico::agentes_contas::processar_eventos_lote_no(
        &amb.srv,
        "no-a",
        std::slice::from_ref(&ev_aberta),
    )
    .await;

    let (op_atual, ver_atual, med_em, atu_em): (String, String, Option<i64>, i64) = sqlx::query_as(
        "SELECT opcoes_json, opcoes_versao_cli, opcoes_medidas_em, atualizado_em \
           FROM agentes_contas_perfis \
          WHERE conta_id = 'ct_ag_eq_1' AND no_id = 'no-a'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(ver_atual, "1.5.25");
    assert!(med_em.is_some_and(|t| t >= agora_s));
    assert!(
        servico::modelos_descoberta::perfil_oferece_modelo(
            Some(&op_atual),
            "antigravity",
            "gemini-helium"
        ),
        "opcoes_json deveria incluir gemini-helium após sessao.aberta: {op_atual}"
    );
    let op_val: Value = serde_json::from_str(&op_atual).unwrap();
    assert_eq!(op_val["modos"][0]["id"], "default");

    // Repetição com o mesmo conjunto de modelos e versão: não reescreve a linha.
    sqlx::query(
        "UPDATE agentes_contas_perfis SET atualizado_em = ?1 \
          WHERE conta_id = 'ct_ag_eq_1' AND no_id = 'no-a'",
    )
    .bind(atu_em - 10)
    .execute(pool)
    .await
    .unwrap();
    servico::agentes_contas::processar_eventos_lote_no(&amb.srv, "no-a", &[ev_aberta]).await;
    let atu_depois: i64 = sqlx::query_scalar(
        "SELECT atualizado_em FROM agentes_contas_perfis \
          WHERE conta_id = 'ct_ag_eq_1' AND no_id = 'no-a'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        atu_depois,
        atu_em - 10,
        "sessao.aberta sem mudança real não deve regravar agentes_contas_perfis"
    );

    // Agora a consulta em `antigravity/gemini-helium` abre direto no modelo pedido.
    let mut p_helium_ok = pedido(&amb, "ESTUDO-COPY-3");
    p_helium_ok.agente = "antigravity".to_owned();
    p_helium_ok.modelo = "gemini-helium".to_owned();
    p_helium_ok.esforco = "xhigh".to_owned();
    p_helium_ok.funcionario_id = Some(func_id);
    p_helium_ok.no_de = Some(77);
    let r3 = amb
        .desp
        .abrir_conversa(p_helium_ok)
        .await
        .expect("após sessao.aberta atualizar opcoes_json, gemini-helium abre direto");
    assert_eq!(r3.sessao, "s-no-a-3");
    assert_eq!(r3.agente, "antigravity");
    assert_eq!(r3.modelo, "gemini-helium");
    let ab_final = aberturas(&log_a);
    assert_eq!(ab_final.len(), 3);
    assert_eq!(ab_final[2]["dados"]["modelo"], "gemini-helium");
}
