//! Fatia R (R-WIRE etapa 2): o despachante real da equipe (`DespachanteEquipeSrv`) sobre o
//! `Srv`, com o nó falso dos testes do servidor (conexão em `srv.conexoes` que responde os
//! comandos, como em `n2d_c2_limites_failover.rs`):
//! - abre pela mesma `abrir_sessao_com` da rota (sessão gravada com dono, origem `colega`) e
//!   envia pela `enviar_na_sessao` (origem `colega`);
//! - regra do nó: a sessão de referência do servidor manda; sem ela, o único nó conectado da
//!   pessoa (nó de outra pessoa não conta); zero ou vários: "escolha o servidor", sem comando;
//! - envio para sessão que ainda não é do núcleo: recusa passageira tipada, sem comando;
//! - ponta a ponta: mãe com erro definitivo, a volta final do delegado passa o bastão e a
//!   sucessora nasce no nó da mãe; o passo periódico não repete nada.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nucleo_equipe::bastao::{ERRO_ESCOLHA_SERVIDOR, ler_checkpoint_bastao, limite_de_erro};
use nucleo_equipe::empresa::PessoaEquipe;
use nucleo_equipe::trocas::{
    ConversaResumo, DespachanteConversas, EntradaMandar, PedidoAbrirConversa, PedidoEnviarConversa,
};
use nucleo_redesenho::equipe_conversa::PortaMotorSubchat;
use nucleo_redesenho::retomada::{EnvioRetomadaMotor, PortaMotorRetomada};
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::despachante::{
    ClasseModo, DespachanteEquipeSrv, ERRO_SESSAO_FORA_DO_NUCLEO, EntradaModoFilha,
    MotivoRecusaModo, resolver_modo_filha,
};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::nucleo::passo::executar_passo_unico;
use servico::retencao::Retencao;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use sqlx::SqlitePool;
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana@exemplo.com";
const BIA: &str = "bia@exemplo.com";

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

fn token(t: &str, pessoa: &str) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(t)),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel: Papel::Usuario,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

/// Servidor com a área `trabalho` (ana e bia membros) e o domínio N2 aberto com o despachante
/// real da equipe, como no `lib.rs`.
async fn subir() -> Amb {
    subir_com_areas_extras(&[]).await
}

async fn subir_com_areas_extras(extras: &[&str]) -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    for id in extras {
        std::fs::create_dir_all(raiz.join(id)).unwrap();
    }
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta = raiz.join("trabalho").to_string_lossy().into_owned();
    let mut areas_cfg = vec![AreaConfig {
        id: "trabalho".to_owned(),
        nome: "Trabalho".to_owned(),
        descricao: String::new(),
        caminho: raiz.join("trabalho"),
        cor: "azul".to_owned(),
        arquivada: false,
        membros: vec![ANA.to_owned(), BIA.to_owned()],
    }];
    for id in extras {
        areas_cfg.push(AreaConfig {
            id: (*id).to_owned(),
            nome: (*id).to_owned(),
            descricao: String::new(),
            caminho: raiz.join(id),
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec![ANA.to_owned(), BIA.to_owned()],
        });
    }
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
        prazo_abrir_s: 30,
        token: vec![
            token("tok-rwire-ana-0123456789abcdef", ANA),
            token("tok-rwire-bia-0123456789abcdef", BIA),
        ],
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
        area: areas_cfg,
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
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
        &[ANA.to_owned(), BIA.to_owned()],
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

type Log = Arc<Mutex<Vec<Value>>>;

/// Nó falso conectado: grava cada comando e responde `sessao.abrir` com uma sessão nova
/// (`<prefixo>-<n>`) e `sessao.enviar` com ok.
async fn ligar_no(amb: &Amb, no_id: &str, dono: &str, prefixo: &str) -> Log {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-rwire",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": "leo",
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
    let prefixo = prefixo.to_owned();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            log_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let resultado = match v["nome"].as_str().unwrap_or_default() {
                "sessao.abrir" => {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({"sessao": format!("{prefixo}-{n}")})
                }
                "sessao.enviar" => json!({"situacao": "enviado"}),
                "sessao.parar" => json!({"situacao": "parado"}),
                _ => json!({}),
            };
            let env =
                json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado});
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });
    log
}

fn comandos(log: &Log, nome: &str) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|v| v["nome"] == nome)
        .cloned()
        .collect()
}

async fn conversa(amb: &Amb, sessao: &str, mae_id: Option<i64>, limite: &str, t: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, mae_id, limite, parou_em, \
         ultima_atividade, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, ?, 'trabalho', 'trabalho', 'ativa', 1, ?, 'trabalhando', ?, \
         'app', ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(sessao)
    .bind(format!("Conv {sessao}"))
    .bind(&amb.pasta)
    .bind(t)
    .bind(mae_id)
    .bind(limite)
    .bind((!limite.is_empty()).then_some(t + 10))
    .bind(t)
    .bind(t)
    .bind(t)
    .fetch_one(amb.pool())
    .await
    .unwrap()
}

fn pedido_abrir(amb: &Amb, texto: &str, no_de: Option<i64>) -> PedidoAbrirConversa {
    PedidoAbrirConversa {
        email: ANA.to_owned(),
        pedido: texto.to_owned(),
        agente: "claude".to_owned(),
        modelo: String::new(),
        esforco: String::new(),
        cwd: amb.pasta.clone(),
        titulo: "Sub chat".to_owned(),
        funcionario_id: None,
        startup_id: None,
        mae_id: no_de,
        area: "trabalho".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        no_de,
        de: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rwire_despachante_abre_envia_e_segue_a_regra_do_no() {
    let amb = subir().await;
    let t = servico::nucleo::agora_ms();
    assert!(amb.desp.disponivel());
    // Nó da bia conectado: nunca entra na conta da ana.
    let log_bia = ligar_no(&amb, "no-bia", BIA, "s-bia").await;
    let log_a = ligar_no(&amb, "no-ana", ANA, "s-ana").await;

    // Mãe migrada (sessão que não é deste servidor): vale o único nó da ana.
    let migrada = conversa(&amb, "legado-mae-1", None, "", t).await;
    let aberta = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "PEDIDO-1", Some(migrada)))
        .await
        .expect("abre no único nó da ana");
    assert_eq!(aberta.sessao, "s-ana-1");
    let abrir = comandos(&log_a, "sessao.abrir");
    assert_eq!(abrir.len(), 1);
    assert_eq!(abrir[0]["dados"]["primeiro_pedido"]["origem"], "colega");
    assert_eq!(abrir[0]["dados"]["primeiro_pedido"]["texto"], "PEDIDO-1");
    // Fix real `/modo`: despachante sempre envia `/modo` ao abrir sessão no motor.
    assert_eq!(abrir[0]["dados"]["modo"]["classe"], "pergunta_sempre");
    assert!(comandos(&log_bia, "sessao.abrir").is_empty());
    let sess: Value = amb.srv.banco.ler(SESSOES, "s-ana-1").unwrap().unwrap();
    assert_eq!(sess["dono_sessao"], ANA);
    assert_eq!(sess["no"], "no-ana");

    // Envio pela rota de envio, como colega.
    let entregue = amb
        .desp
        .enviar_conversa(PedidoEnviarConversa {
            email: ANA.to_owned(),
            conversa_id: migrada,
            agente: "claude".to_owned(),
            sessao: "s-ana-1".to_owned(),
            texto: "OLA-DO-COLEGA".to_owned(),
            cwd: amb.pasta.clone(),
            de: None,
        })
        .await
        .expect("envio aceito");
    assert_eq!(entregue, "agora");
    let env = comandos(&log_a, "sessao.enviar");
    assert_eq!(env.len(), 1);
    assert_eq!(env[0]["dados"]["origem"], "colega");
    assert_eq!(env[0]["dados"]["texto"], "OLA-DO-COLEGA");

    // Sessão que ainda não é do núcleo: recusa passageira tipada, nenhum comando.
    let e = amb
        .desp
        .enviar_conversa(PedidoEnviarConversa {
            email: ANA.to_owned(),
            conversa_id: migrada,
            agente: "claude".to_owned(),
            sessao: "legado-mae-1".to_owned(),
            texto: "NAO-VAI".to_owned(),
            cwd: amb.pasta.clone(),
            de: None,
        })
        .await
        .expect_err("sessão fora do núcleo");
    assert_eq!(e.status, 503);
    assert!(
        e.mensagem.starts_with(ERRO_SESSAO_FORA_DO_NUCLEO),
        "{}",
        e.mensagem
    );
    assert!(!nucleo_equipe::bastao::erro_permanente_de_chat(&e.mensagem));
    assert_eq!(comandos(&log_a, "sessao.enviar").len(), 1);

    // Segundo nó da ana: sem referência do servidor, nada escolhe por ela.
    let log_a2 = ligar_no(&amb, "no-ana-2", ANA, "s-ana2").await;
    let e = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "PEDIDO-2", Some(migrada)))
        .await
        .expect_err("dois nós: escolha o servidor");
    assert!(
        e.mensagem.starts_with(ERRO_ESCOLHA_SERVIDOR),
        "{}",
        e.mensagem
    );
    assert!(!nucleo_equipe::bastao::erro_permanente_de_chat(&e.mensagem));
    assert_eq!(comandos(&log_a, "sessao.abrir").len(), 1);
    assert!(comandos(&log_a2, "sessao.abrir").is_empty());

    // Mãe com sessão do servidor (no `no-ana`): o nó dela, mesmo com dois conectados.
    let mae = conversa(&amb, "s-ana-1", None, "", t).await;
    let filha = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "PEDIDO-3", Some(mae)))
        .await
        .expect("abre no nó da mãe");
    assert_eq!(filha.sessao, "s-ana-2");
    assert_eq!(comandos(&log_a, "sessao.abrir").len(), 2);
    assert!(comandos(&log_a2, "sessao.abrir").is_empty());
    assert!(log_bia.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rwire_bastao_real_abre_a_sucessora_no_no_da_mae_e_o_passo_nao_repete() {
    let amb = subir().await;
    let t = servico::nucleo::agora_ms();
    let log_a = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    // A sessão da mãe é deste servidor: aberta pelo próprio despachante no `no-ana`.
    let s_mae = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "MAE", None))
        .await
        .expect("sessão da mãe")
        .sessao;
    // Depois, um segundo nó da ana conectado: só a sessão da mãe decide o nó.
    let log_a2 = ligar_no(&amb, "no-ana-2", ANA, "s-ana2").await;

    let mae = conversa(
        &amb,
        &s_mae,
        None,
        &limite_de_erro("Error: prompt is too long: 230000 tokens > 200000 maximum"),
        t,
    )
    .await;
    let filha = conversa(&amb, "s-filha-legado", Some(mae), "", t).await;
    let tr: i64 = sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Parte', 'Fazer a parte', 'entregue', ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(mae)
    .bind(filha)
    .bind(t)
    .bind(t)
    .fetch_one(amb.pool())
    .await
    .unwrap();

    let p = PessoaEquipe {
        email: ANA.to_owned(),
        nome: "Ana".to_owned(),
        via: "agente".to_owned(),
    };
    let eu = ConversaResumo {
        id: filha,
        email: ANA.to_owned(),
        agente: "claude".into(),
        sessao: Some("s-filha-legado".into()),
        titulo: "Conv s-filha-legado".into(),
        area: "trabalho".into(),
        area_trabalho: "trabalho".into(),
        cwd: amb.pasta.clone(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: None,
        mae_id: Some(mae),
        modelo_atual: String::new(),
        escopo: String::new(),
        ultima_atividade: Some(t),
        criado_em: t,
    };
    let volta = EntradaMandar {
        conversa: None,
        para: Some("mae".into()),
        mensagem: "RESULTADO-REAL".to_owned(),
        assunto: String::new(),
        espera_resposta: false,
        final_resposta: true,
    };
    amb.nucleo
        .equipe
        .mandar_pelo_chat(&p, &eu, &volta, t + 1_000)
        .await
        .expect("volta final");

    let estado: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?")
        .bind(tr)
        .fetch_one(amb.pool())
        .await
        .unwrap();
    assert_eq!(estado, "devolvida");
    let cp: String = sqlx::query_scalar("SELECT ultimo_checkpoint FROM conversas WHERE id = ?")
        .bind(mae)
        .fetch_one(amb.pool())
        .await
        .unwrap();
    let sucessora = ler_checkpoint_bastao(&cp)
        .and_then(|c| c.substituida_por_id)
        .expect("mãe com sucessora");
    let s_suc: String = sqlx::query_scalar("SELECT sessao FROM conversas WHERE id = ?")
        .bind(sucessora)
        .fetch_one(amb.pool())
        .await
        .unwrap();
    let sess: Value = amb.srv.banco.ler(SESSOES, &s_suc).unwrap().unwrap();
    assert_eq!(sess["no"], "no-ana", "a sucessora nasce no nó da mãe");
    let abrir = comandos(&log_a, "sessao.abrir");
    assert_eq!(abrir.len(), 2, "a da mãe e a da sucessora");
    let texto = abrir[1]["dados"]["primeiro_pedido"]["texto"]
        .as_str()
        .unwrap_or_default();
    assert!(texto.contains("RESULTADO-REAL"), "{texto}");
    assert!(log_a2.lock().unwrap().is_empty());

    // O passo periódico (retornos e fila de trocas) não repete nada.
    let rel = executar_passo_unico(&amb.nucleo, t + 60 * 60 * 1000).await;
    assert_eq!(rel.retornos_devolvidos, 0, "erros: {:?}", rel.erros);
    assert_eq!(rel.trocas_despachadas, 0);
    assert_eq!(comandos(&log_a, "sessao.abrir").len(), 2);
    assert!(log_a2.lock().unwrap().is_empty());
}

/// Etapa 3: subchat e retomada pelo mesmo adaptador.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rwire_subchat_e_retomada_pelo_mesmo_adaptador() {
    let amb = subir().await;
    let log_a = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    let s_mae = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "MAE", None))
        .await
        .expect("sessão da mãe")
        .sessao;
    let log_a2 = ligar_no(&amb, "no-ana-2", ANA, "s-ana2").await;
    let motor: &dyn PortaMotorSubchat = amb.desp.as_ref();

    // Abre no nó da mãe (mesmo com dois conectados), com o vínculo da mãe na sessão.
    let sub = motor
        .abrir_subchat(ANA, "", &s_mae, "claude", "Parte", "FAZ-A-PARTE")
        .await
        .expect("subchat aberto");
    let sess: Value = amb.srv.banco.ler(SESSOES, &sub).unwrap().unwrap();
    assert_eq!(sess["no"], "no-ana");
    assert_eq!(sess["sessao_mae"], s_mae.as_str());
    let abrir = comandos(&log_a, "sessao.abrir");
    assert_eq!(abrir.len(), 2);
    assert_eq!(abrir[1]["dados"]["primeiro_pedido"]["origem"], "colega");
    assert_eq!(abrir[1]["dados"]["primeiro_pedido"]["texto"], "FAZ-A-PARTE");
    // Outro nó pedido contra a mãe do servidor: conflito, nenhum comando.
    let e = motor
        .abrir_subchat(ANA, "no-ana-2", &s_mae, "claude", "Parte", "OUTRA")
        .await
        .expect_err("subchat fora do nó da mãe");
    assert_eq!(e.status, 409);
    assert!(log_a2.lock().unwrap().is_empty());
    // Mãe migrada e dois nós: só com o nó pedido pela pessoa.
    let e = motor
        .abrir_subchat(ANA, "", "legado-mae", "claude", "Parte", "SEM-NO")
        .await
        .expect_err("dois nós sem pedido");
    assert!(
        e.mensagem.starts_with(ERRO_ESCOLHA_SERVIDOR),
        "{}",
        e.mensagem
    );
    let sub2 = motor
        .abrir_subchat(
            ANA,
            "no-ana-2",
            "legado-mae",
            "claude",
            "Parte",
            "NO-PEDIDO",
        )
        .await
        .expect("nó pedido pela pessoa");
    assert_eq!(sub2, "s-ana2-1");

    // Mandar, ler e parar.
    motor
        .mandar_subchat(ANA, &sub, "MAIS-DETALHE", Some("msg-1"))
        .await
        .expect("mandar");
    // A mesma mensagem repetida (mesma chave): o nó recebe uma vez só.
    motor
        .mandar_subchat(ANA, &sub, "MAIS-DETALHE", Some("msg-1"))
        .await
        .expect("repetição da mesma mensagem");
    let env = comandos(&log_a, "sessao.enviar");
    assert_eq!(env.len(), 1);
    assert_eq!(env[0]["dados"]["origem"], "colega");
    assert_eq!(env[0]["dados"]["texto"], "MAIS-DETALHE");
    // Outra mensagem, mesmo texto (outra chave): passa.
    motor
        .mandar_subchat(ANA, &sub, "MAIS-DETALHE", Some("msg-2"))
        .await
        .expect("outra mensagem");
    assert_eq!(comandos(&log_a, "sessao.enviar").len(), 2);
    for (id, no, de, texto) in [
        (900_001_i64, "no-ana", "agente", "resposta "),
        (900_002, "no-x", "agente", "INTRUSO"),
        (900_003, "no-ana", "agente", "pronta"),
    ] {
        let env = json!({"nome": "mensagem.pedaco", "no": no, "sessao": sub,
            "dados": {"de": de, "texto": texto, "mensagem": "m1"}});
        sqlx::query(
            "INSERT INTO eventos_consumo (evento_id, sessao_id, no_id, nome, envelope_json, criado_em) \
             VALUES (?, ?, ?, 'mensagem.pedaco', ?, 0)",
        )
        .bind(id)
        .bind(&sub)
        .bind(no)
        .bind(env.to_string())
        .execute(amb.srv.banco.pool_eventos())
        .await
        .unwrap();
    }
    assert_eq!(
        motor.ler_subchat(ANA, &sub).await.expect("ler"),
        "resposta pronta"
    );
    motor
        .parar_subchat(ANA, &sub, "cancelado")
        .await
        .expect("parar");
    let parar = comandos(&log_a, "sessao.parar");
    assert_eq!(parar.len(), 1);
    assert_eq!(parar[0]["dados"]["sessao"], sub.as_str());

    // Retomada: o texto vai à sessão; sessão que não é do núcleo volta erro, sem comando.
    let retomada: &dyn PortaMotorRetomada = amb.desp.as_ref();
    let envio = |sessao: &str, tentativa: &str| EnvioRetomadaMotor {
        email: ANA.to_owned(),
        item_id: 0,
        conversa_id: 1,
        agente: "claude".to_owned(),
        sessao: sessao.to_owned(),
        cwd: amb.pasta.clone(),
        texto: "RETOMAR-AGORA".to_owned(),
        manual: false,
        chave: tentativa.to_owned(),
    };
    retomada
        .enviar_retomada(envio(&s_mae, "delegado-7-t1"))
        .await
        .expect("retomada enviada");
    // A mesma tentativa de novo (passo repetido): o nó recebe uma vez só.
    retomada
        .enviar_retomada(envio(&s_mae, "delegado-7-t1"))
        .await
        .expect("repetição da mesma tentativa");
    let env = comandos(&log_a, "sessao.enviar");
    assert_eq!(env.len(), 3);
    assert_eq!(env[2]["dados"]["texto"], "RETOMAR-AGORA");
    assert_eq!(env[2]["dados"]["sessao"], s_mae.as_str());
    // A tentativa seguinte, mesmo texto: passa.
    retomada
        .enviar_retomada(envio(&s_mae, "delegado-7-t2"))
        .await
        .expect("tentativa seguinte");
    assert_eq!(comandos(&log_a, "sessao.enviar").len(), 4);
    let e = retomada
        .enviar_retomada(envio("legado-mae", "delegado-7-t3"))
        .await
        .expect_err("sessão fora do núcleo");
    assert!(e.starts_with(ERRO_SESSAO_FORA_DO_NUCLEO), "{e}");
    assert_eq!(comandos(&log_a, "sessao.enviar").len(), 4);
    assert!(comandos(&log_a2, "sessao.enviar").is_empty());
}

/// Recusa vinda de `enviar_na_sessao` pelo adaptador (a sessão da mãe ficou numa área fora do
/// alcance da pessoa): a volta final do delegado fica guardada, conta a tentativa no teto e o
/// passo seguinte tenta de novo (e conta de novo), sem chegar ao nó.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rwire_recusa_do_envio_guarda_o_retorno_e_conta_no_teto() {
    use nucleo_equipe::bastao::{BACKOFF_RETORNO_MS, tentativas_retorno};
    let amb = subir().await;
    let t = servico::nucleo::agora_ms();
    let log_a = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    let s_mae = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "MAE", None))
        .await
        .expect("sessão da mãe")
        .sessao;
    // A sessão da mãe passa a uma área que não existe para a pessoa: `sessao_autorizada`
    // (dentro de `enviar_na_sessao`) recusa antes de tocar no nó.
    let mut sess: Value = amb.srv.banco.ler(SESSOES, &s_mae).unwrap().unwrap();
    sess["area"] = json!("area-fora-do-alcance");
    amb.srv.banco.gravar(SESSOES, &s_mae, &sess).unwrap();

    let mae = conversa(&amb, &s_mae, None, "", t).await;
    let filha = conversa(&amb, "s-filha-legado-r", Some(mae), "", t).await;
    let tr: i64 = sqlx::query_scalar(
        "INSERT INTO trocas (email, tipo, origem_conversa_id, destino_funcionario_id, \
         destino_conversa_id, assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?, 'subchat', ?, 0, ?, 'Parte', 'Fazer a parte', 'entregue', ?, ?) RETURNING id",
    )
    .bind(ANA)
    .bind(mae)
    .bind(filha)
    .bind(t)
    .bind(t)
    .fetch_one(amb.pool())
    .await
    .unwrap();
    let p = PessoaEquipe {
        email: ANA.to_owned(),
        nome: "Ana".to_owned(),
        via: "agente".to_owned(),
    };
    let eu = ConversaResumo {
        id: filha,
        email: ANA.to_owned(),
        agente: "claude".into(),
        sessao: Some("s-filha-legado-r".into()),
        titulo: "Conv s-filha-legado-r".into(),
        area: "trabalho".into(),
        area_trabalho: "trabalho".into(),
        cwd: amb.pasta.clone(),
        estado: "ativa".into(),
        situacao: "trabalhando".into(),
        contexto_tokens: Some(0),
        funcionario_id: None,
        startup_id: None,
        mae_id: Some(mae),
        modelo_atual: String::new(),
        escopo: String::new(),
        ultima_atividade: Some(t),
        criado_em: t,
    };
    let volta = EntradaMandar {
        conversa: None,
        para: Some("mae".into()),
        mensagem: "RESULTADO-RECUSADO".to_owned(),
        assunto: String::new(),
        espera_resposta: false,
        final_resposta: true,
    };
    let r = amb
        .nucleo
        .equipe
        .mandar_pelo_chat(&p, &eu, &volta, t + 1_000)
        .await
        .expect("volta final guardada");
    assert_eq!(r.entregue, "guardado");

    let ler = || async {
        sqlx::query_as::<_, (String, String)>("SELECT estado, fila_dados FROM trocas WHERE id = ?")
            .bind(tr)
            .fetch_one(amb.pool())
            .await
            .unwrap()
    };
    let (estado, fila) = ler().await;
    assert_eq!(estado, "respondida");
    assert_eq!(tentativas_retorno(&fila), 1, "{fila}");
    assert!(fila.contains("ultimoErro"), "{fila}");
    assert!(comandos(&log_a, "sessao.enviar").is_empty());

    // O passo tenta de novo depois da espera e conta de novo; o nó segue sem receber nada.
    let rel = executar_passo_unico(&amb.nucleo, t + 1_000 + BACKOFF_RETORNO_MS + 1).await;
    assert_eq!(rel.retornos_devolvidos, 0, "erros: {:?}", rel.erros);
    let (estado, fila) = ler().await;
    assert_eq!(estado, "respondida");
    assert_eq!(tentativas_retorno(&fila), 2, "{fila}");
    // O motivo da recusa fica no retorno guardado (o que a tela e o teto usam).
    let dados: Value = serde_json::from_str(&fila).unwrap();
    assert!(
        !dados["bastao"]["ultimoErro"]
            .as_str()
            .unwrap_or_default()
            .is_empty(),
        "{fila}"
    );
    assert!(comandos(&log_a, "sessao.enviar").is_empty());
}

// ──: abertura consumida não fica presa em `aberturas_tardias` ─────────────────────────

fn abertura_em_voo(id: u64, pessoa: &str, cmd: &str) -> servico::AberturaEmVoo {
    servico::AberturaEmVoo {
        id,
        pessoa: pessoa.to_owned(),
        area: Some("trabalho".to_owned()),
        sessao_mae: None,
        delegacao: None,
        tarefa_id: None,
        item_id: None,
        dados: json!({"agente": "falso", "perfil": "teste"}),
        conta_resolvida: None,
        chave: Some(format!("chave-{cmd}")),
        resumo_conteudo: String::new(),
        geracao_conexao: 1,
        criada_em: std::time::Instant::now(),
        reconectou_em: None,
        cmd_ids: vec![cmd.to_owned()],
    }
}

fn ev_aberta(no: &str, seq: u64, sessao: &str) -> Value {
    json!({"v": 1, "nome": "sessao.aberta", "no": no, "sessao": sessao, "seq": seq,
        "epoca": "ep-4405", "hora": util::agora(),
        "dados": {"agente": "falso", "perfil": {"nome": "teste", "tipo": "chave_api"},
            "pasta": "/tmp/p", "modo": {"classe": "pergunta_sempre", "id": "ask"}}})
}

/// A disputa do teste da casca, com a ordem fixada (sem relógio): a gravação da
/// `sessao.aberta` da Ana lê a abertura dela em voo; no meio da gravação a graça vence e a
/// abertura da Bia arquiva a da Ana (o mesmo arquivamento do `abrir`: tira de `em_voo` e
/// arquiva com a trava tomada) e entra em voo; só então a gravação termina e consome a da
/// Ana. Antes do a da Ana ficava em `aberturas_tardias` (sem resposta que a tirasse) e a
/// sessão seguinte do nó, a da Bia, nascia sem dono por 10 min.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4405_abertura_consumida_no_meio_do_arquivamento_nao_prende_o_no() {
    let amb = subir().await;
    let _log = ligar_no(&amb, "no-r", ANA, "s-r").await;
    travar(&amb.srv.em_voo).insert("no-r".to_owned(), abertura_em_voo(9001, ANA, "cmd-ana"));

    let srv = amb.srv.clone();
    let vence_a_graca = move || {
        let mut mapa = travar(&srv.em_voo);
        if let Some(antiga) = mapa.remove("no-r") {
            srv.arquivar_abertura_tardia("no-r", antiga);
        }
        mapa.insert("no-r".to_owned(), abertura_em_voo(9002, BIA, "cmd-bia"));
    };
    assert!(servico::canal::gravar_lote_com_pausa_para_teste(
        &amb.srv,
        "no-r",
        vec![ev_aberta("no-r", 1, "s-ana-r")],
        &vence_a_graca,
    ));

    let dono = |s: &str| -> Value {
        let v: Value = amb.srv.banco.ler(SESSOES, s).unwrap().unwrap();
        v["dono_sessao"].clone()
    };
    assert_eq!(
        dono("s-ana-r"),
        ANA,
        "a gravação consumiu a abertura da Ana"
    );
    assert!(
        !amb.srv.tem_abertura_tardia_no("no-r"),
        "a abertura consumida não pode ficar arquivada"
    );
    assert_eq!(
        travar(&amb.srv.em_voo).get("no-r").map(|a| a.id),
        Some(9002),
        "a abertura da Bia segue em voo"
    );

    // A sessão seguinte do nó nasce com dono (a Bia), e a vaga fica livre.
    assert!(servico::canal::gravar_lote_com_pausa_para_teste(
        &amb.srv,
        "no-r",
        vec![ev_aberta("no-r", 2, "s-bia-r")],
        &|| {},
    ));
    assert_eq!(dono("s-bia-r"), BIA);
    assert!(travar(&amb.srv.em_voo).get("no-r").is_none());
    assert!(!amb.srv.tem_abertura_tardia_no("no-r"));
}

/// Resposta tardia de uma abertura arquivada (o caminho que já existia) segue limpando o
/// arquivo pelo `cmd_id`, e uma abertura que ninguém consumiu continua arquivada (o lado
/// seguro: a `sessao.aberta` desconhecida fica sem dono até a resposta).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r4405_abertura_nao_consumida_continua_arquivada() {
    let amb = subir().await;
    let _log = ligar_no(&amb, "no-q", ANA, "s-q").await;
    {
        let mut mapa = travar(&amb.srv.em_voo);
        mapa.insert("no-q".to_owned(), abertura_em_voo(9101, ANA, "cmd-ana-q"));
        if let Some(antiga) = mapa.remove("no-q") {
            amb.srv.arquivar_abertura_tardia("no-q", antiga);
        }
    }
    assert!(servico::canal::gravar_lote_com_pausa_para_teste(
        &amb.srv,
        "no-q",
        vec![ev_aberta("no-q", 1, "s-desconhecida")],
        &|| {},
    ));
    assert!(amb.srv.tem_abertura_tardia_no("no-q"));
    assert_eq!(dono_nulo(&amb, "s-desconhecida"), Value::Null);
    // Liberar outra abertura (id diferente) não mexe no arquivo desta.
    amb.srv.liberar_abertura("no-q", 9999);
    assert!(amb.srv.tem_abertura_tardia_no("no-q"));
    amb.srv.liberar_abertura("no-q", 9101);
    assert!(!amb.srv.tem_abertura_tardia_no("no-q"));
}

fn dono_nulo(amb: &Amb, s: &str) -> Value {
    let v: Value = amb.srv.banco.ler(SESSOES, s).unwrap().unwrap();
    v["dono_sessao"].clone()
}

/// Frente B (P0): matriz pura de `resolver_modo_filha` cobrindo herança, rebaixamento seguro
/// pelo catálogo (`dados/agentes.toml`) e todas as 4 travas de segurança.
#[test]
fn resolver_modo_filha_rebaixamento_catalogo_e_quatro_travas() {
    let base = || EntradaModoFilha {
        modo_mae: Some(ClasseModo::SemPermissao),
        modo_mae_antes_p22: None,
        agente_mae: "claude",
        agente_destino: "claude",
        modo_pedido: None,
        origem: Some("colega"),
        mesma_pessoa: true,
        mesma_area: true,
        ator_humano: false,
        herdar: true,
    };

    // Mesma classe suportada no agente destino: herança integral.
    let r = resolver_modo_filha(&base()).unwrap();
    assert_eq!(r.classe, ClasseModo::SemPermissao);
    assert!(r.herdado);
    assert!(!r.rebaixado);

    // Leo: Antigravity e OpenCode têm `sem_permissao` (aprovado pelo motor), então a
    // filha herda a classe inteira, sem rebaixar.
    for destino in ["antigravity", "opencode"] {
        let r = resolver_modo_filha(&EntradaModoFilha {
            agente_destino: destino,
            ..base()
        })
        .unwrap();
        assert_eq!(r.classe, ClasseModo::SemPermissao, "destino={destino}");
        assert!(r.herdado, "destino={destino}");
        assert!(!r.rebaixado, "destino={destino}");
    }

    // O rebaixamento pelo catálogo segue valendo: `automatico` não existe no grok nem no
    // opencode e cai para `pergunta_sempre`.
    for destino in ["grok", "opencode"] {
        let r = resolver_modo_filha(&EntradaModoFilha {
            modo_mae: Some(ClasseModo::Automatico),
            agente_destino: destino,
            ..base()
        })
        .unwrap();
        assert_eq!(r.classe, ClasseModo::PerguntaSempre, "destino={destino}");
        assert!(r.herdado, "destino={destino}");
        assert!(r.rebaixado, "destino={destino}");
    }

    // Claude `pergunta_sempre` -> Antigravity `planejamento` (nunca escala para `automatico`).
    let r_ag_ask = resolver_modo_filha(&EntradaModoFilha {
        modo_mae: Some(ClasseModo::PerguntaSempre),
        agente_destino: "antigravity",
        ..base()
    })
    .unwrap();
    assert_eq!(r_ag_ask.classe, ClasseModo::Planejamento);
    assert!(r_ag_ask.herdado);
    assert!(r_ag_ask.rebaixado);

    // Trava 1 (Monotonicidade): serviço nunca abre filha acima do modo da mãe.
    let esc = resolver_modo_filha(&EntradaModoFilha {
        modo_mae: Some(ClasseModo::PerguntaSempre),
        modo_pedido: Some(ClasseModo::SemPermissao),
        ..base()
    });
    assert_eq!(esc, Err(MotivoRecusaModo::EscaladaAcimaDaMae));

    // Trava 2 (Mesma pessoa e mesma área): bloqueia herança se outra pessoa ou outra área.
    let outra_area = resolver_modo_filha(&EntradaModoFilha {
        mesma_area: false,
        ..base()
    })
    .unwrap();
    assert_eq!(outra_area.classe, ClasseModo::PerguntaSempre);
    assert!(!outra_area.herdado);
    assert_eq!(outra_area.bloqueado_por, Some("outra_area"));

    let outra_pessoa = resolver_modo_filha(&EntradaModoFilha {
        mesma_pessoa: false,
        ..base()
    })
    .unwrap();
    assert_eq!(outra_pessoa.classe, ClasseModo::PerguntaSempre);
    assert!(!outra_pessoa.herdado);
    assert_eq!(outra_pessoa.bloqueado_por, Some("outra_pessoa"));

    let esc_area = resolver_modo_filha(&EntradaModoFilha {
        mesma_area: false,
        modo_pedido: Some(ClasseModo::SemPermissao),
        ..base()
    });
    assert_eq!(esc_area, Err(MotivoRecusaModo::EscaladaAcimaDaMae));

    // Trava 3 (App/plugin bloqueado): `aplicativo`, `app`, `plugin` e `webhook` nunca herdam.
    for orig in ["aplicativo", "app", "plugin", "webhook"] {
        let bl = resolver_modo_filha(&EntradaModoFilha {
            origem: Some(orig),
            modo_pedido: Some(ClasseModo::SemPermissao),
            ..base()
        })
        .unwrap();
        assert_eq!(bl.classe, ClasseModo::PerguntaSempre, "origem={orig}");
        assert!(!bl.herdado, "origem={orig}");
        assert_eq!(bl.bloqueado_por, Some("origem_aplicativo"));
    }

    // Trava 4 (P-22 transitório): `modo_mae_antes_p22` prevalece sobre `aceita_edicoes`.
    let p22 = resolver_modo_filha(&EntradaModoFilha {
        modo_mae: Some(ClasseModo::AceitaEdicoes),
        modo_mae_antes_p22: Some(ClasseModo::PerguntaSempre),
        ..base()
    })
    .unwrap();
    assert_eq!(p22.classe, ClasseModo::PerguntaSempre);
    assert!(p22.herdado);
    let esc_p22 = resolver_modo_filha(&EntradaModoFilha {
        modo_mae: Some(ClasseModo::AceitaEdicoes),
        modo_mae_antes_p22: Some(ClasseModo::PerguntaSempre),
        modo_pedido: Some(ClasseModo::AceitaEdicoes),
        ..base()
    });
    assert_eq!(esc_p22, Err(MotivoRecusaModo::EscaladaAcimaDaMae));
}

/// Médio #7 (R2-Rust): na Trava 3 (`origem` bloqueada), `pergunta_sempre` é TETO, nunca piso —
/// `origem: "aplicativo"` (ou `app`/`plugin`/`webhook`) com `Planejamento` permanece em
/// `Planejamento` (nunca sobe para `PerguntaSempre`).
#[test]
fn resolver_modo_filha_trava3_origem_bloqueada_nao_eleva_planejamento() {
    let base = || EntradaModoFilha {
        modo_mae: Some(ClasseModo::SemPermissao),
        modo_mae_antes_p22: None,
        agente_mae: "claude",
        agente_destino: "claude",
        modo_pedido: None,
        origem: Some("aplicativo"),
        mesma_pessoa: true,
        mesma_area: true,
        ator_humano: false,
        herdar: true,
    };

    for orig in ["aplicativo", "app", "plugin", "webhook"] {
        // Pedido explícito de `Planejamento` por serviço permanece em `Planejamento`.
        let r_svc = resolver_modo_filha(&EntradaModoFilha {
            origem: Some(orig),
            modo_pedido: Some(ClasseModo::Planejamento),
            ator_humano: false,
            ..base()
        })
        .unwrap();
        assert_eq!(r_svc.classe, ClasseModo::Planejamento, "origem={orig}");
        assert!(!r_svc.herdado, "origem={orig}");
        assert_eq!(r_svc.bloqueado_por, Some("origem_aplicativo"));

        // Pedido explícito de `Planejamento` por humano também permanece em `Planejamento`.
        let r_hum = resolver_modo_filha(&EntradaModoFilha {
            origem: Some(orig),
            modo_pedido: Some(ClasseModo::Planejamento),
            ator_humano: true,
            ..base()
        })
        .unwrap();
        assert_eq!(r_hum.classe, ClasseModo::Planejamento, "origem={orig}");
        assert!(!r_hum.herdado, "origem={orig}");
        assert_eq!(r_hum.bloqueado_por, Some("origem_aplicativo"));

        // Mãe em `Planejamento` + chamada de serviço sem modo pedido (ou pedindo acima)
        // mantém `Planejamento` (nunca eleva para `PerguntaSempre`).
        let r_mae_plan = resolver_modo_filha(&EntradaModoFilha {
            origem: Some(orig),
            modo_mae: Some(ClasseModo::Planejamento),
            modo_pedido: None,
            ator_humano: false,
            ..base()
        })
        .unwrap();
        assert_eq!(r_mae_plan.classe, ClasseModo::Planejamento, "origem={orig}");
        assert!(!r_mae_plan.herdado, "origem={orig}");
        assert_eq!(r_mae_plan.bloqueado_por, Some("origem_aplicativo"));

        let r_mae_plan_esc = resolver_modo_filha(&EntradaModoFilha {
            origem: Some(orig),
            modo_mae: Some(ClasseModo::Planejamento),
            modo_pedido: Some(ClasseModo::SemPermissao),
            ator_humano: false,
            ..base()
        })
        .unwrap();
        assert_eq!(
            r_mae_plan_esc.classe,
            ClasseModo::Planejamento,
            "origem={orig}"
        );
        assert!(r_mae_plan_esc.rebaixado, "origem={orig}");
        assert!(!r_mae_plan_esc.herdado, "origem={orig}");
        assert_eq!(r_mae_plan_esc.bloqueado_por, Some("origem_aplicativo"));
    }
}

/// Frente B (P0): `abrir` e `abrir_subchat` no despachante sempre enviam `dados["modo"]`,
/// herdam o modo da mãe com rebaixamento seguro por agente e persistem `modo_herdado_de`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn despachante_abrir_e_subchat_herdam_modo_e_rebaixam_por_agente() {
    let amb = subir().await;
    let t = servico::nucleo::agora_ms();
    let log = ligar_no(&amb, "no-modo", ANA, "s-filha").await;

    // Semeia sessão mãe em `claude` com `sem_permissao` na área `trabalho`.
    let mae_sess = "s-mae-bypass";
    amb.srv
        .banco
        .gravar(
            SESSOES,
            mae_sess,
            &json!({
                "sessao": mae_sess,
                "no": "no-modo",
                "dono_sessao": ANA,
                "area": "trabalho",
                "titulo": "Principal Bypass",
                "agente": "claude",
                "pasta": amb.pasta,
                "estado": "livre",
                "modo": { "id": "bypassPermissions", "classe": "sem_permissao" },
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();
    let mae_id = conversa(&amb, mae_sess, None, "", t).await;

    // 1) Filha `claude`: herda `sem_permissao` + grava `modo_herdado_de`.
    let f_claude = amb
        .desp
        .abrir_conversa(pedido_abrir(&amb, "Tarefa Claude", Some(mae_id)))
        .await
        .unwrap();
    assert_eq!(f_claude.sessao, "s-filha-1");

    // 2) Filha `antigravity`: Leo, tem `sem_permissao` pelo motor e herda inteiro.
    let mut p_ag = pedido_abrir(&amb, "Tarefa AG", Some(mae_id));
    p_ag.agente = "antigravity".to_owned();
    p_ag.titulo = "Filha AG".to_owned();
    let f_ag = amb.desp.abrir_conversa(p_ag).await.unwrap();
    assert_eq!(f_ag.sessao, "s-filha-2");

    // 3) Filha `opencode`: também herda `sem_permissao` (Leo).
    let mut p_oc = pedido_abrir(&amb, "Tarefa OC", Some(mae_id));
    p_oc.agente = "opencode".to_owned();
    p_oc.titulo = "Filha OC".to_owned();
    let f_oc = amb.desp.abrir_conversa(p_oc).await.unwrap();
    assert_eq!(f_oc.sessao, "s-filha-3");

    // 4) `abrir_subchat` em `claude`: também envia `/modo` herdado (`sem_permissao`).
    let f_sub = amb
        .desp
        .abrir_subchat(
            ANA,
            "no-modo",
            mae_sess,
            "claude",
            "Subchat Bypass",
            "Analise",
        )
        .await
        .unwrap();
    assert_eq!(f_sub, "s-filha-4");

    let aberturas = comandos(&log, "sessao.abrir");
    assert_eq!(aberturas.len(), 4);
    assert_eq!(aberturas[0]["dados"]["modo"]["classe"], "sem_permissao");
    assert_eq!(aberturas[1]["dados"]["modo"]["classe"], "sem_permissao");
    assert_eq!(aberturas[2]["dados"]["modo"]["classe"], "sem_permissao");
    assert_eq!(aberturas[3]["dados"]["modo"]["classe"], "sem_permissao");
    // Nenhum campo interno de herança vaza para o comando do motor.
    for ab in &aberturas {
        assert!(ab["dados"].get("herdar_modo").is_none());
        assert!(ab["dados"].get("modo_herdado_de").is_none());
        assert!(ab["dados"].get("sessao_mae").is_none());
    }

    let s1: Value = amb.srv.banco.ler(SESSOES, "s-filha-1").unwrap().unwrap();
    assert_eq!(s1["modo"]["classe"], "sem_permissao");
    assert_eq!(s1["modo_herdado"], true);
    assert_eq!(s1["modo_herdado_de"]["sessao"], mae_sess);
    assert_eq!(s1["modo_herdado_de"]["titulo"], "Principal Bypass");
    assert_eq!(s1["modo_herdado_de"]["agente"], "claude");

    let s2: Value = amb.srv.banco.ler(SESSOES, "s-filha-2").unwrap().unwrap();
    assert_eq!(s2["modo"]["classe"], "sem_permissao");
    assert_eq!(s2["modo_herdado"], true);
    assert_eq!(s2["modo_herdado_de"]["sessao"], mae_sess);
    // Leo: nada rebaixa (o rebaixamento por agente segue em `modo_5704_*`).
    assert!(s1.get("modo_rebaixado").is_none(), "{s1}");
    assert!(s2.get("modo_rebaixado").is_none(), "{s2}");
    let s3: Value = amb.srv.banco.ler(SESSOES, "s-filha-3").unwrap().unwrap();
    assert_eq!(s3["modo"]["classe"], "sem_permissao", "{s3}");
    assert!(s3.get("modo_rebaixado").is_none(), "{s3}");
}

/// POST/PATCH cru na rota HTTP do `app` (com `Bearer`), devolvendo status e corpo JSON.
async fn http_json(
    porta: u16,
    metodo: &str,
    caminho: &str,
    tok: &str,
    corpo: &Value,
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", porta))
        .await
        .unwrap();
    let dados = corpo.to_string();
    let req = format!(
        "{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dados}",
        dados.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let (cab, resto) = txt.split_once("\r\n\r\n").unwrap_or((txt.as_str(), ""));
    let st: u16 = cab
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let corpo = if cab
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = String::new();
        let mut r = resto;
        while let Some((tam, tail)) = r.split_once("\r\n") {
            let n = usize::from_str_radix(tam.trim(), 16).unwrap_or(0);
            if n == 0 || tail.len() < n {
                break;
            }
            out.push_str(&tail[..n]);
            r = tail[n..].strip_prefix("\r\n").unwrap_or(&tail[n..]);
        }
        out
    } else {
        resto.to_owned()
    };
    (st, serde_json::from_str(&corpo).unwrap_or(Value::Null))
}

///  (Leo): pessoa abrindo conversa em agente sem a classe pedida. O servidor cai para a
/// maior classe do agente abaixo da pedida antes do motor, grava a classe efetiva e o
/// `modo_rebaixado` na sessão; sem classe compatível, recusa legível (422) sem tocar no nó. A
/// troca de modo (`PATCH`, `sessao.definir`) segue a mesma regra. Leo: o bypass
/// (`sem_permissao`) não cai em agente nenhum do catálogo; quem cai é o `automatico`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn modo_5704_abertura_rebaixa_para_a_classe_do_agente() {
    let amb = subir().await;
    let log = ligar_no(&amb, "no-5704", ANA, "s-5704").await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    let app = amb._app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            ouvinte,
            app.into_make_service_with_connect_info::<servico::seguranca::Par>(),
        )
        .await;
    });
    let tok = "tok-rwire-ana-0123456789abcdef";
    let abrir = |agente: &str, classe: &str| {
        json!({
            "no": "no-5704",
            "agente": agente,
            "pasta": amb.pasta,
            "modo": { "classe": classe },
        })
    };

    let casos = [
        ("antigravity", "automatico", "automatico", false),
        ("grok", "automatico", "pergunta_sempre", true),
        ("opencode", "automatico", "pergunta_sempre", true),
        ("claude", "automatico", "automatico", false),
        ("antigravity", "sem_permissao", "sem_permissao", false),
        ("grok", "sem_permissao", "sem_permissao", false),
        ("opencode", "sem_permissao", "sem_permissao", false),
        ("claude", "sem_permissao", "sem_permissao", false),
    ];
    for (i, (agente, pedida, esperada, rebaixa)) in casos.iter().enumerate() {
        let (st, v) = http_json(
            porta,
            "POST",
            "/api/v1/sessoes",
            tok,
            &abrir(agente, pedida),
        )
        .await;
        assert_eq!(st, 200, "{agente}: {v}");
        let sid = format!("s-5704-{}", i + 1);
        let aberturas = comandos(&log, "sessao.abrir");
        assert_eq!(aberturas.len(), i + 1, "{agente}");
        assert_eq!(aberturas[i]["dados"]["agente"], *agente);
        assert_eq!(
            aberturas[i]["dados"]["modo"]["classe"], *esperada,
            "{agente}"
        );
        let sess: Value = amb.srv.banco.ler(SESSOES, &sid).unwrap().unwrap();
        assert_eq!(sess["modo"]["classe"], *esperada, "{agente}: {sess}");
        if *rebaixa {
            assert_eq!(sess["modo_rebaixado"]["pedida"], *pedida, "{sess}");
            assert_eq!(sess["modo_rebaixado"]["efetiva"], *esperada, "{sess}");
            assert!(
                sess["modo_rebaixado"]["aviso"]
                    .as_str()
                    .is_some_and(|t| t.contains("não tem 'automático'")),
                "{sess}"
            );
        } else {
            assert!(sess.get("modo_rebaixado").is_none(), "{sess}");
        }
    }

    // Sem classe igual ou abaixo da pedida: 422 claro, sem `sessao.abrir` no nó.
    let (st, v) = http_json(
        porta,
        "POST",
        "/api/v1/sessoes",
        tok,
        &abrir("grok", "planejamento"),
    )
    .await;
    assert_eq!(st, 422, "{v}");
    assert_eq!(v["erro"]["codigo"], "agente.modo_indisponivel", "{v}");
    let msg = v["erro"]["mensagem"].as_str().unwrap_or_default();
    assert!(
        msg.contains("grok") && msg.contains("pergunta_sempre"),
        "{msg}"
    );
    assert_eq!(comandos(&log, "sessao.abrir").len(), casos.len());

    // Troca de modo numa sessão grok rebaixada: `automatico` com o id do claude vira
    // `pergunta_sempre` no `sessao.definir` e o registro fica.
    let (st, v) = http_json(
        porta,
        "PATCH",
        "/api/v1/sessoes/s-5704-2",
        tok,
        &json!({ "modo": { "classe": "automatico", "id": "auto" } }),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let definir = comandos(&log, "sessao.definir");
    assert_eq!(definir.len(), 1, "{definir:?}");
    assert_eq!(
        definir[0]["dados"]["modo"],
        json!({ "classe": "pergunta_sempre" })
    );
    let sess: Value = amb.srv.banco.ler(SESSOES, "s-5704-2").unwrap().unwrap();
    assert_eq!(sess["modo"]["classe"], "pergunta_sempre", "{sess}");
    assert_eq!(
        sess["modo_rebaixado"]["efetiva"], "pergunta_sempre",
        "{sess}"
    );
    // Leo: a pessoa pede o bypass na mesma sessão: vai inteiro e o registro sai.
    let (st, v) = http_json(
        porta,
        "PATCH",
        "/api/v1/sessoes/s-5704-2",
        tok,
        &json!({ "modo": { "classe": "sem_permissao", "id": "bypassPermissions" } }),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let definir = comandos(&log, "sessao.definir");
    assert_eq!(definir.len(), 2, "{definir:?}");
    assert_eq!(
        definir[1]["dados"]["modo"],
        json!({ "classe": "sem_permissao" })
    );
    let sess: Value = amb.srv.banco.ler(SESSOES, "s-5704-2").unwrap().unwrap();
    assert_eq!(sess["modo"]["classe"], "sem_permissao", "{sess}");
    assert!(sess.get("modo_rebaixado").is_none(), "{sess}");
}

/// Leo: sessão aberta antes de o agente ganhar `sem_permissao` (rebaixada pelo)
/// volta sozinha à classe que a pessoa pediu: o servidor manda `sessao.definir` ao nó e limpa o
/// registro. A rebaixada de verdade (grok sem `automatico`), a fechada e a de nó cuja política
/// não libera o bypass ficam como estão.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn modo_5814_sessao_rebaixada_volta_a_classe_pedida_sem_clique() {
    let amb = subir().await;
    let log = ligar_no(&amb, "no-5814", ANA, "s-5814").await;
    let _log_trancado = ligar_no(&amb, "no-5814-b", ANA, "s-5814-b").await;
    // O nó `b` não libera o bypass na política.
    let mut nob: Value = amb.srv.banco.ler(NOS, "no-5814-b").unwrap().unwrap();
    nob["ultimo_no_estado"] =
        json!({ "politica": { "valida": true, "modos_permitidos": ["automatico"] } });
    amb.srv.banco.gravar(NOS, "no-5814-b", &nob).unwrap();
    let semear = |sid: &str, no: &str, agente: &str, estado: &str, classe: &str, pedida: &str| {
        amb.srv
            .banco
            .gravar(
                SESSOES,
                sid,
                &json!({
                    "sessao": sid,
                    "no": no,
                    "dono_sessao": ANA,
                    "area": "trabalho",
                    "agente": agente,
                    "pasta": amb.pasta,
                    "estado": estado,
                    "modo": { "classe": classe },
                    "modo_rebaixado": {
                        "agente": agente,
                        "pedida": pedida,
                        "efetiva": classe,
                        "aviso": "x",
                    },
                    "criada_em": util::agora(),
                    "ultima_atividade": util::agora(),
                }),
            )
            .unwrap();
    };
    semear(
        "ag-espera",
        "no-5814",
        "antigravity",
        "esperando_permissao",
        "automatico",
        "sem_permissao",
    );
    semear(
        "grok-livre",
        "no-5814",
        "grok",
        "livre",
        "pergunta_sempre",
        "sem_permissao",
    );
    semear(
        "grok-auto",
        "no-5814",
        "grok",
        "livre",
        "pergunta_sempre",
        "automatico",
    );
    semear(
        "ag-fechada",
        "no-5814",
        "antigravity",
        "fechada",
        "automatico",
        "sem_permissao",
    );
    semear(
        "ag-trancado",
        "no-5814-b",
        "antigravity",
        "livre",
        "automatico",
        "sem_permissao",
    );

    let mut falhas = std::collections::HashMap::new();
    servico::modo_reconciliar::rodada(&amb.srv, &mut falhas).await;

    let definir = comandos(&log, "sessao.definir");
    let mut alvos: Vec<&str> = definir
        .iter()
        .map(|c| c["dados"]["sessao"].as_str().unwrap_or_default())
        .collect();
    alvos.sort_unstable();
    assert_eq!(alvos, ["ag-espera", "grok-livre"], "{definir:?}");
    for c in &definir {
        assert_eq!(
            c["dados"]["modo"],
            json!({ "classe": "sem_permissao" }),
            "{c}"
        );
    }
    for sid in ["ag-espera", "grok-livre"] {
        let s: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
        assert_eq!(s["modo"]["classe"], "sem_permissao", "{s}");
        assert!(s.get("modo_rebaixado").is_none(), "{s}");
    }
    for (sid, classe) in [
        ("grok-auto", "pergunta_sempre"),
        ("ag-fechada", "automatico"),
        ("ag-trancado", "automatico"),
    ] {
        let s: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
        assert_eq!(s["modo"]["classe"], classe, "{s}");
        assert!(s.get("modo_rebaixado").is_some(), "{s}");
    }
    // A recusa da política entra na espera: a rodada seguinte não insiste.
    assert!(falhas.contains_key("ag-trancado"), "{falhas:?}");
    servico::modo_reconciliar::rodada(&amb.srv, &mut falhas).await;
    assert_eq!(comandos(&log, "sessao.definir").len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn despachante_repasse_herda_modo_sem_vincular_sessao_mae() {
    let amb = subir_com_areas_extras(&["outra-area"]).await;
    let t = servico::nucleo::agora_ms();
    let log = ligar_no(&amb, "no-repasse", ANA, "s-repasse").await;
    let outra_pasta = std::path::Path::new(&amb.pasta)
        .parent()
        .unwrap()
        .join("outra-area")
        .to_string_lossy()
        .into_owned();

    let orig_sess = "s-orig-bypass";
    amb.srv
        .banco
        .gravar(
            SESSOES,
            orig_sess,
            &json!({
                "sessao": orig_sess,
                "no": "no-repasse",
                "dono_sessao": ANA,
                "area": "trabalho",
                "titulo": "Chefe Bypass",
                "agente": "antigravity",
                "pasta": amb.pasta,
                "estado": "livre",
                "modo": { "id": "sem-permissao", "classe": "sem_permissao" },
                "criada_em": util::agora(),
                "ultima_atividade": util::agora(),
            }),
        )
        .unwrap();
    let orig_id = conversa(&amb, orig_sess, None, "", t).await;

    let mut p_claude = pedido_abrir(&amb, "Repasse Claude", None);
    p_claude.no_de = Some(orig_id);
    p_claude.agente = "claude".to_owned();
    let r_claude = amb.desp.abrir_conversa(p_claude).await.unwrap();

    let mut p_ag = pedido_abrir(&amb, "Repasse Antigravity", None);
    p_ag.no_de = Some(orig_id);
    p_ag.agente = "antigravity".to_owned();
    let r_ag = amb.desp.abrir_conversa(p_ag).await.unwrap();

    // Trava 2: repasse para área diferente não herda `sem_permissao`.
    let mut p_outra_cl = pedido_abrir(&amb, "Repasse Outra Area CL", None);
    p_outra_cl.no_de = Some(orig_id);
    p_outra_cl.area_trabalho = "outra-area".to_owned();
    p_outra_cl.cwd = outra_pasta.clone();
    p_outra_cl.agente = "claude".to_owned();
    let _ = amb.desp.abrir_conversa(p_outra_cl).await.unwrap();

    let mut p_outra_ag = pedido_abrir(&amb, "Repasse Outra Area AG", None);
    p_outra_ag.no_de = Some(orig_id);
    p_outra_ag.area_trabalho = "outra-area".to_owned();
    p_outra_ag.cwd = outra_pasta;
    p_outra_ag.agente = "antigravity".to_owned();
    let _ = amb.desp.abrir_conversa(p_outra_ag).await.unwrap();

    let aberturas = comandos(&log, "sessao.abrir");
    assert_eq!(aberturas.len(), 4);
    assert_eq!(aberturas[0]["dados"]["modo"]["classe"], "sem_permissao");
    assert_eq!(aberturas[1]["dados"]["modo"]["classe"], "sem_permissao");
    assert_eq!(aberturas[2]["dados"]["modo"]["classe"], "pergunta_sempre");
    assert_eq!(aberturas[3]["dados"]["modo"]["classe"], "planejamento");

    for sid in [&r_claude.sessao, &r_ag.sessao] {
        let s: Value = amb.srv.banco.ler(SESSOES, sid).unwrap().unwrap();
        assert_eq!(s["modo"]["classe"], "sem_permissao", "{s}");
        assert!(s.get("mae_sessao").is_none(), "{s}");
    }
}
