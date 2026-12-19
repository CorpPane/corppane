//! M1 (reservas de modelo): a conversa de funcionário leva a reserva dele na sessão do
//! servidor, que o failover por limite (`agentes_limites`, passo 2) segue.
//! - abertura pelo despachante real da equipe: a lista vai para a sessão logo depois de
//!   aberta, só com o que a conta da pessoa tem no nó (provedor com conta; medido, o modelo);
//! - cada `sessao.enviar` (rota da tela e despachante) refaz a lista de agora: troca no
//!   limite desligada = lista vazia; religada, volta;
//! - sessão sem conversa de funcionário fica como está.
//!
//! M2: a troca aplicada pelo failover vai para a conversa (modelo, limite limpo), para o
//! registro da equipe (`troca-modelo`) e para a sessão como mensagem automática (`origem`
//! `aplicativo`, depois de `fila.soltar`), com o nome do produto pela constante.
//!
//! M4 + M5 + M-rotas: pelas rotas `/api/v1/equipe` (admin, `X-Nucleo-Acao`, `Idempotency-Key`,
//! snake_case), a lista posta à mão (no agente medido, só o que a conta oferece; versão velha =
//! 409), a prévia em massa pelo benchmark (manual fica de fora), a aplicação (prévia usada ou
//! vencida = 409; de outro dono = 404) e o desfazer; a ficha (409 com `detalhes.atual`, campos
//! sem coluna recusados nomeando o campo, `projeto_id` → startup), as preferências de modelo
//! (`economia` → custo-benefício), os agentes citáveis e o replay da chave de idempotência.
//!
//! Nó falso como em `fatia_r_despachante.rs`; servidor HTTP real como em `m5_pasta_area.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nucleo_equipe::empresa::{
    EntradaConfigEmpresa, EntradaFuncionario, NOME_DO_PRODUTO, PessoaEquipe,
};
use nucleo_equipe::trocas::{DespachanteConversas, PedidoAbrirConversa, PedidoEnviarConversa};
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::despachante::DespachanteEquipeSrv;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio, sha256_hex};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use sqlx::SqlitePool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana@exemplo.com";
/// Hash argon2id só de forma (o mesmo dos outros testes de contas): nunca é conferido aqui.
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
const TOK_ANA: &str = "tok-m1-reserva-ana-0123456789abcdef";
/// M4/M5: a mesma ana com papel de administrador (as rotas da lista e da aplicação em massa).
const TOK_ANA_ADM: &str = "tok-m5-reserva-ana-adm-0123456789ab";
const ORIGEM_OK: &str = "https://tela.exemplo";

struct Amb {
    srv: Arc<Srv>,
    nucleo: Arc<NucleoDominio>,
    desp: Arc<DespachanteEquipeSrv>,
    pasta: String,
    porta: u16,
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

/// Um ambiente abre por vez (mesma correção de arranjo de `conversa_entre_agentes.rs`).
/// Cada `subir` migra o conjunto de bancos inteiro no perfil de teste, e o `Srv::novo` espera a
/// primeira conexão com o prazo padrão do pool do sqlx (30 s, `acquire_timeout`). Na tarefa 331,
/// com a máquina carregada, os 4 testes passaram desse prazo juntos, antes de qualquer asserção;
/// o mesmo código tinha subido na tarefa 305. A abertura em série tira a disputa do arranjo, e o
/// prazo de produção fica como está.
static ABRINDO: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn subir() -> Amb {
    let _abrindo = ABRINDO
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta = raiz.join("trabalho").to_string_lossy().into_owned();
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
            token(TOK_ANA, ANA),
            Token {
                papel: Papel::Administrador,
                ..token(TOK_ANA_ADM, ANA)
            },
        ],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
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
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: raiz.join("trabalho"),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec![ANA.to_owned()],
        }],
        navegador: Default::default(),
        terminal: Default::default(),
        apps: Default::default(),
        origens_apps_permitidas: Vec::new(),
        permitir_token_pessoa_teste: true,
        cadernos: Default::default(),
        instalacao: Default::default(),
        gasto: Default::default(),
        distribuicao: Default::default(),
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
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });
    Amb {
        srv,
        nucleo,
        desp,
        pasta,
        porta,
        _dir: dir,
    }
}

type Log = Arc<Mutex<Vec<Value>>>;

/// Nó falso conectado: responde `sessao.abrir` com `<prefixo>-<n>` e `sessao.enviar` com ok.
async fn ligar_no(amb: &Amb, no_id: &str, dono: &str, prefixo: &str) -> Log {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-m1",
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

/// A ana com uma conta pessoal de Antigravity no nó, medida só com o Gemini 4 Neon. Sem
/// conta de Claude nem de Grok: nada deles entra na reserva.
async fn conta_antigravity(amb: &Amb, no_id: &str) {
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    // Conta local ativa precisa de `senha_hash` (CHECK da 049); se a ana já existe como convite
    // pendente (membro de área), vira ativa com a senha de demonstração.
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, \
          atualizado_em) \
         VALUES (?1, ?1, 'Ana', 'usuario', 'completo', 'local', 'ativa', ?2, ?3, ?3) \
         ON CONFLICT(pessoa) DO UPDATE SET estado = 'ativa', \
             senha_hash = COALESCE(auth_contas.senha_hash, excluded.senha_hash), \
             atualizado_em = excluded.atualizado_em",
    )
    .bind(ANA)
    .bind(HASH_SENHA_DEMO)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    // O nó da ana em `nos_usuarios_so` (o perfil exige, pelo isolamento): `ligar_no` só o grava
    // se a ana já existia em `auth_contas`, e o teste das rotas v1 nem liga o nó.
    sqlx::query(
        "INSERT INTO nos_usuarios_so \
         (no_id, dono_pessoa, usuario_so_fixado, sistema_op, impressao_chave_no, pareado_em) \
         VALUES (?1, ?2, 'leo', 'linux', ?3, ?4) \
         ON CONFLICT(no_id) DO NOTHING",
    )
    .bind(no_id)
    .bind(ANA)
    .bind(util::sha256_hex(no_id.as_bytes()))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES ('conta-m1-ag', 'pessoal', ?1, 'antigravity', 'login_assinatura', 'Gemini da Ana', \
                 'dono', 'ativa', 0, 'ativa', '', 'vigente', 'a•••@exemplo.com', ?1, \
                 'titular_reauth', ?3, 'etag-12345678', ?2, ?2, ?2)",
    )
    .bind(ANA)
    .bind(agora)
    .bind(util::sha256_hex(b"desafio-m1"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, opcoes_json, \
          opcoes_medidas_em, criado_em, atualizado_em) \
         VALUES ('conta-m1-ag', ?1, 'gemini-ana', 'importado_pasta', 'pronto', ?2, ?3, ?4, ?4, ?4)",
    )
    .bind(no_id)
    .bind(ANA)
    .bind(
        json!({"modelos": [{"id": "gemini-4-neon", "nome": "Gemini 4 Neon"}],
               "esforcos": ["low", "medium", "high"]})
        .to_string(),
    )
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
}

async fn conversa_de(amb: &Amb, sessao: &str, func: Option<i64>, modelo: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, funcionario_id, modelo_atual, criado_em, atualizado_em) \
         VALUES (?, 'claude', ?, 'Conv', 'trabalho', 'trabalho', 'ativa', 1, ?, ?, ?, 1, 1) \
         RETURNING id",
    )
    .bind(ANA)
    .bind(sessao)
    .bind(&amb.pasta)
    .bind(func)
    .bind(modelo)
    .fetch_one(amb.pool())
    .await
    .unwrap()
}

fn reserva_de(amb: &Amb, sessao: &str) -> Value {
    let s: Value = amb.srv.banco.ler(SESSOES, sessao).unwrap().unwrap();
    s["reserva"].clone()
}

async fn trocar_no_limite(amb: &Amb, ligada: bool) {
    let p = PessoaEquipe {
        email: ANA.to_owned(),
        nome: "Ana".to_owned(),
        via: "teste".to_owned(),
    };
    amb.nucleo
        .equipe
        .configurar_empresa(
            &p,
            &EntradaConfigEmpresa {
                troca_no_limite: Some(ligada),
                ..EntradaConfigEmpresa::default()
            },
            servico::nucleo::agora_ms(),
        )
        .await
        .unwrap();
}

/// `POST /api/v1/sessoes/{s}/mensagens` como a tela, com o token da ana. Devolve o status.
async fn enviar_pela_tela(amb: &Amb, sessao: &str, texto: &str, chave: &str) -> u16 {
    let corpo = json!({"texto": texto}).to_string();
    let s = format!(
        "POST /api/v1/sessoes/{sessao}/mensagens HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
         Connection: close\r\nContent-Length: {}\r\nAuthorization: Bearer {TOK_ANA}\r\n\
         Origin: {ORIGEM_OK}\r\nIdempotency-Key: {chave}\r\nContent-Type: application/json\r\n\r\n",
        amb.porta,
        corpo.len()
    );
    let mut c = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    c.write_all(corpo.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_reserva_do_funcionario_vai_para_a_sessao_e_acompanha_cada_envio() {
    let amb = subir().await;
    let log = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    conta_antigravity(&amb, "no-ana").await;
    let t = servico::nucleo::agora_ms();
    let func = amb
        .nucleo
        .equipe
        .salvar_funcionario(
            &PessoaEquipe {
                email: ANA.to_owned(),
                nome: "Ana".to_owned(),
                via: "teste".to_owned(),
            },
            &EntradaFuncionario {
                slug: Some("exec-m1".into()),
                nome: Some("Executor M1".into()),
                especialidade: Some("geral".into()),
                ..EntradaFuncionario::default()
            },
            &Default::default(),
            t,
        )
        .await
        .unwrap();

    // Abertura pelo despachante, já no 1º do ranking (Claude Fable): a reserva é o ranking
    // depois dele, só com o que a conta tem (o Antigravity medido só com o Neon; Claude sem
    // conta fica de fora).
    let aberta = amb
        .desp
        .abrir_conversa(PedidoAbrirConversa {
            email: ANA.to_owned(),
            pedido: "PEDIDO-M1".to_owned(),
            agente: "claude".to_owned(),
            modelo: "fable".to_owned(),
            esforco: "max".to_owned(),
            cwd: amb.pasta.clone(),
            titulo: "@exec-m1".to_owned(),
            funcionario_id: Some(func.id),
            startup_id: None,
            mae_id: None,
            area: "trabalho".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            no_de: None,
            de: None,
        })
        .await
        .expect("abre no nó da ana");
    assert_eq!(aberta.sessao, "s-ana-1");
    let abrir: Vec<Value> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|v| v["nome"] == "sessao.abrir")
        .cloned()
        .collect();
    assert_eq!(abrir.len(), 1);
    assert!(
        abrir[0]["dados"].get("reserva").is_none(),
        "a lista não entra no corpo da abertura (chave de idempotência)"
    );
    let esperada = json!([{"agente": "antigravity", "modelo": "gemini-4-neon", "esforco": "high"}]);
    assert_eq!(reserva_de(&amb, "s-ana-1"), esperada);

    // A equipe grava a conversa (aqui à mão, como `despachar_conversa_func`).
    let conv = conversa_de(&amb, "s-ana-1", Some(func.id), "fable").await;

    // Troca no limite desligada: o próximo envio pela rota da tela tira a lista.
    trocar_no_limite(&amb, false).await;
    assert_eq!(
        enviar_pela_tela(&amb, "s-ana-1", "OI-1", "m1-tela-envio-000000000001").await,
        200
    );
    assert_eq!(reserva_de(&amb, "s-ana-1"), json!([]));

    // Religada: o envio do despachante (colega) traz a lista de volta.
    trocar_no_limite(&amb, true).await;
    amb.desp
        .enviar_conversa(PedidoEnviarConversa {
            email: ANA.to_owned(),
            conversa_id: conv,
            agente: "claude".to_owned(),
            sessao: "s-ana-1".to_owned(),
            texto: "OI-DO-COLEGA".to_owned(),
            cwd: amb.pasta.clone(),
            de: None,
        })
        .await
        .expect("envio aceito");
    assert_eq!(reserva_de(&amb, "s-ana-1"), esperada);

    // Sessão sem conversa de funcionário: a reserva dela não é mexida.
    let outra = amb
        .desp
        .abrir_conversa(PedidoAbrirConversa {
            funcionario_id: None,
            titulo: "Sem funcionário".to_owned(),
            pedido: "PEDIDO-LIVRE".to_owned(),
            email: ANA.to_owned(),
            agente: "claude".to_owned(),
            modelo: String::new(),
            esforco: String::new(),
            cwd: amb.pasta.clone(),
            startup_id: None,
            mae_id: None,
            area: "trabalho".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            no_de: None,
            de: None,
        })
        .await
        .expect("abre");
    assert!(reserva_de(&amb, &outra.sessao).is_null());
    conversa_de(&amb, &outra.sessao, None, "").await;
    assert_eq!(
        enviar_pela_tela(&amb, &outra.sessao, "OI-2", "m1-tela-envio-000000000002").await,
        200
    );
    assert!(reserva_de(&amb, &outra.sessao).is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_troca_aplicada_vai_para_conversa_registro_e_sessao() {
    let amb = subir().await;
    let log = ligar_no(&amb, "no-ana", ANA, "s-ana").await;
    let t = 1_800_000_000_000i64;
    let aberta = amb
        .desp
        .abrir_conversa(PedidoAbrirConversa {
            email: ANA.to_owned(),
            pedido: "PEDIDO-M2".to_owned(),
            agente: "claude".to_owned(),
            modelo: "fable".to_owned(),
            esforco: String::new(),
            cwd: amb.pasta.clone(),
            titulo: "Conversa M2".to_owned(),
            funcionario_id: None,
            startup_id: None,
            mae_id: None,
            area: "trabalho".to_owned(),
            area_trabalho: "trabalho".to_owned(),
            no_de: None,
            de: None,
        })
        .await
        .expect("abre");
    let conv = conversa_de(&amb, &aberta.sessao, None, "fable").await;
    sqlx::query("UPDATE conversas SET limite = '{\"tipo\":\"limitado\"}' WHERE id = ?")
        .bind(conv)
        .execute(amb.pool())
        .await
        .unwrap();

    let ev = json!({
        "sessao_id": aberta.sessao,
        "provedor": "claude",
        "de_conta_id": "",
        "para_conta_id": "",
        "modelo": "opus",
        "motivo": "limitado",
    });
    let texto = servico::reserva_modelos::registrar_e_avisar_troca(&amb.srv, &ev, "no-ana", t)
        .await
        .expect("aviso mandado");
    assert!(texto.starts_with(&format!("[Mensagem automática do {NOME_DO_PRODUTO}] ")));
    assert!(texto.contains("Claude Fable 5.2") && texto.contains("Claude Opus 5.5"));
    assert!(!texto.contains("Orquestrador"));

    // A fila da sessão solta antes, e o aviso entra como aplicativo, nunca como pessoa.
    let cmds: Vec<Value> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|v| v["dados"]["sessao"] == aberta.sessao.as_str())
        .filter(|v| v["nome"] != "sessao.abrir")
        .cloned()
        .collect();
    let nomes: Vec<&str> = cmds.iter().filter_map(|v| v["nome"].as_str()).collect();
    assert_eq!(nomes, ["fila.soltar", "sessao.enviar"]);
    assert_eq!(cmds[1]["dados"]["origem"], "aplicativo");
    assert_eq!(cmds[1]["dados"]["texto"], texto.as_str());

    let (modelo, limite): (String, String) =
        sqlx::query_as("SELECT modelo_atual, limite FROM conversas WHERE id = ?")
            .bind(conv)
            .fetch_one(amb.pool())
            .await
            .unwrap();
    assert_eq!((modelo.as_str(), limite.as_str()), ("opus", ""));
    let (acao, alvo, em): (String, String, i64) = sqlx::query_as(
        "SELECT acao, alvo, em FROM registro WHERE email = ? AND acao = 'troca-modelo'",
    )
    .bind(ANA)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(
        (acao.as_str(), alvo, em),
        ("troca-modelo", conv.to_string(), t)
    );

    // : a última troca fica legível na sessão (detalhe e lista), para a faixa da conversa
    // sobreviver a recarregar a página.
    let caminho = format!("/sessoes/{}", aberta.sessao);
    let (st, r) = v1_com(&amb, TOK_ANA, "GET", &caminho, None, None).await;
    assert_eq!(st, 200, "{r}");
    let troca = &r["sessao"]["trocou_por_limite"];
    assert_eq!(troca["de_modelo"], json!("fable"), "{r}");
    assert_eq!(troca["para_modelo"], json!("opus"), "{r}");
    assert_eq!(troca["motivo"], json!("limitado"), "{r}");
    assert_eq!(troca["quando"], json!(t), "{r}");
    assert!(
        troca["detalhe"]
            .as_str()
            .is_some_and(|d| d.contains("Opus")),
        "{r}"
    );
    let (st, r) = v1_com(&amb, TOK_ANA, "GET", "/sessoes", None, None).await;
    assert_eq!(st, 200, "{r}");
    let item = r["sessoes"]
        .as_array()
        .and_then(|l| l.iter().find(|x| x["sessao"] == aberta.sessao.as_str()))
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(
        item["trocou_por_limite"]["para_modelo"],
        json!("opus"),
        "{r}"
    );

    // Sessão sem conversa do Orquestrador: nem registro nem aviso.
    let antes = log.lock().unwrap().len();
    let fora = json!({"sessao_id": "s-sem-conversa", "provedor": "claude", "modelo": "opus",
                      "motivo": "limitado"});
    assert!(
        servico::reserva_modelos::registrar_e_avisar_troca(&amb.srv, &fora, "no-ana", t)
            .await
            .is_none()
    );
    assert_eq!(log.lock().unwrap().len(), antes);
}

/// `/api/v1/...` com o token dado, `X-Nucleo-Acao: 1` e a `Idempotency-Key` dada (ou uma nova).
/// Devolve o status e o corpo em JSON.
async fn v1_com(
    amb: &Amb,
    tok: &str,
    metodo: &str,
    caminho: &str,
    corpo: Option<Value>,
    chave: Option<&str>,
) -> (u16, Value) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let nova = format!(
        "chave-m-rotas-{:012}-abcdef",
        N.fetch_add(1, Ordering::SeqCst)
    );
    let chave = chave.unwrap_or(&nova);
    let corpo = corpo.map(|c| c.to_string()).unwrap_or_default();
    // Caminho que já começa com `/api/` vai como está (a leitura `/api/orq/equipe`).
    let prefixo = if caminho.starts_with("/api/") {
        ""
    } else {
        "/api/v1"
    };
    let s = format!(
        "{metodo} {prefixo}{caminho} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\
         Content-Length: {}\r\nAuthorization: Bearer {tok}\r\nOrigin: {ORIGEM_OK}\r\n\
         X-Nucleo-Acao: 1\r\nIdempotency-Key: {chave}\r\nContent-Type: application/json\r\n\r\n",
        amb.porta,
        corpo.len()
    );
    let mut c = TcpStream::connect(("127.0.0.1", amb.porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    c.write_all(corpo.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let (cab, resto) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let resto = if cab
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        // Junta os pedaços (tamanho em hexa numa linha, pedaço na outra).
        let mut out = String::new();
        let mut linhas = resto.split("\r\n");
        while let Some(t) = linhas.next() {
            if usize::from_str_radix(t.trim(), 16).unwrap_or(0) == 0 {
                break;
            }
            out.push_str(linhas.next().unwrap_or(""));
        }
        out
    } else {
        resto.to_owned()
    };
    (status, serde_json::from_str(&resto).unwrap_or(Value::Null))
}

/// O funcionário `slug` na leitura da equipe (`/api/orq/equipe`, camelCase).
fn na_equipe<'a>(v: &'a Value, slug: &str) -> Option<&'a Value> {
    match v {
        Value::Object(o) => {
            if o.get("slug").and_then(Value::as_str) == Some(slug) && o.contains_key("listaVale") {
                return Some(v);
            }
            o.values().find_map(|x| na_equipe(x, slug))
        }
        Value::Array(l) => l.iter().find_map(|x| na_equipe(x, slug)),
        _ => None,
    }
}

async fn id_do_slug(amb: &Amb, slug: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM funcionarios WHERE slug = ?")
        .bind(slug)
        .fetch_one(amb.pool())
        .await
        .unwrap()
}

/// `/api/v1/...` como a admin da ana, com chave nova.
async fn v1(amb: &Amb, metodo: &str, caminho: &str, corpo: Option<Value>) -> (u16, Value) {
    v1_com(amb, TOK_ANA_ADM, metodo, caminho, corpo, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m4_m5_lista_manual_previa_aplicar_e_desfazer_pelas_rotas_v1() {
    let amb = subir().await;
    // A ana só tem conta do Antigravity (Gemini 4 Neon medido no nó).
    conta_antigravity(&amb, "no-ana").await;
    for slug in ["ui-manual", "ui-livre"] {
        let (st, r) = v1(
            &amb,
            "POST",
            "/equipe/funcionarios",
            Some(json!({"identificador": slug, "nome": slug, "harness": "", "modelo": ""})),
        )
        .await;
        assert_eq!(st, 201, "{r}");
    }
    let manual = id_do_slug(&amb, "ui-manual").await;
    let livre = id_do_slug(&amb, "ui-livre").await;
    sqlx::query("UPDATE funcionarios SET especialidade = 'frontend_ui'")
        .execute(amb.pool())
        .await
        .unwrap();

    // M4: lista à mão (pelo slug). Modelo que a conta medida não oferece: 400. Versão velha: 409.
    let (st, r) = v1(&amb, "GET", "/equipe/funcionarios/ui-manual/reserva", None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["funcionario_id"], json!(manual));
    let v0 = r["reserva"]["versao"].as_i64().unwrap();
    let (st, r) = v1(
        &amb,
        "PUT",
        "/equipe/funcionarios/ui-manual/reserva",
        Some(json!({"itens": [{"agente": "antigravity", "modelo": "gemini-4-hydrogen"}]})),
    )
    .await;
    assert_eq!(st, 400, "{r}");
    let lista = json!([{"agente": "antigravity", "modelo": "gemini-4-neon", "esforco": "high"}]);
    let (st, r) = v1(
        &amb,
        "PUT",
        &format!("/equipe/funcionarios/{manual}/reserva"),
        Some(json!({"itens": lista, "versao_base": v0})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["reserva"]["manual"], json!(true));
    assert_eq!(r["reserva"]["harness"], json!("antigravity"));
    assert_eq!(r["reserva"]["lista"][0]["origem"], json!("manual"));
    let (st, r) = v1(
        &amb,
        "PUT",
        &format!("/equipe/funcionarios/{manual}/reserva"),
        Some(json!({"itens": [], "versao_base": v0})),
    )
    .await;
    assert_eq!(st, 409, "{r}");
    // : o 409 diz o motivo (lista fechada) e traz a reserva como está no banco.
    assert_eq!(r["erro"]["codigo"], json!("equipe.conflito"), "{r}");
    assert_eq!(
        r["erro"]["detalhes"]["motivo"],
        json!("versao_divergente"),
        "{r}"
    );
    assert_eq!(r["erro"]["detalhes"]["atual"]["manual"], json!(true), "{r}");
    assert_eq!(
        r["erro"]["detalhes"]["atual"]["lista"][0]["origem"],
        json!("manual"),
        "{r}"
    );

    // : a tela não manda mais modelo, esforço, `modo_padrao` nem `modelo_catalogo_id` na
    // ficha existente. O PATCH só com os campos da ficha deixa a lista intacta (e valendo).
    let (_, antes) = v1(
        &amb,
        "GET",
        &format!("/equipe/funcionarios/{manual}/reserva"),
        None,
    )
    .await;
    let (st, r) = v1(
        &amb,
        "PATCH",
        &format!("/equipe/funcionarios/{manual}"),
        Some(json!({"nome": "UI à mão", "cargo": "Telas", "instrucoes": "Sem pressa."})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (_, depois) = v1(
        &amb,
        "GET",
        &format!("/equipe/funcionarios/{manual}/reserva"),
        None,
    )
    .await;
    assert_eq!(
        depois["reserva"]["lista"], antes["reserva"]["lista"],
        "{depois}"
    );
    assert_eq!(depois["reserva"]["lista_vale"], json!(true), "{depois}");
    assert_eq!(depois["reserva"]["manual"], json!(true), "{depois}");
    assert_eq!(depois["reserva"]["harness"], antes["reserva"]["harness"]);
    assert_eq!(depois["reserva"]["esforco"], antes["reserva"]["esforco"]);

    // : a leitura da equipe (a dos cartões) mostra manual, lista_vale e a origem de cada
    // item também a quem não é administrador (só leitura).
    let (st, r) = v1_com(
        &amb,
        TOK_ANA,
        "GET",
        "/api/orq/equipe?sem_memorias=1",
        None,
        None,
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let f = na_equipe(&r, "ui-manual").unwrap_or_else(|| panic!("{r}"));
    assert_eq!(f["manual"], json!(true), "{f}");
    assert_eq!(f["listaVale"], json!(true), "{f}");
    assert_eq!(f["listaModelos"][0]["origem"], json!("manual"), "{f}");
    let f = na_equipe(&r, "ui-livre").unwrap_or_else(|| panic!("{r}"));
    assert_eq!(f["manual"], json!(false), "{f}");
    assert_eq!(f["listaModelos"], json!([]), "{f}");

    // M5: prévia em economia (= custo-benefício); o manual fica de fora; só o que a conta tem.
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/reservas/previa",
        Some(json!({"perfil": "economia"})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let previa = r["previa"]["id"].as_i64().unwrap();
    let itens = r["previa"]["itens"].as_array().unwrap().clone();
    let de = |id: i64| {
        itens
            .iter()
            .find(|i| i["funcionario_id"] == json!(id))
            .cloned()
            .unwrap()
    };
    assert_eq!(de(manual)["pulado"], json!(true));
    assert_eq!(de(manual)["manual"], json!(true));
    assert_eq!(de(livre)["pulado"], json!(false));
    assert_eq!(de(livre)["perfil"], json!("custo_beneficio"));
    let depois = de(livre)["depois"].as_array().unwrap().clone();
    assert!(!depois.is_empty());
    assert!(
        depois.iter().all(|i| i["agente"] == json!("antigravity")),
        "{depois:?}"
    );

    // Aplica; aplicar de novo (chave nova): 409.
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/reservas/aplicar",
        Some(json!({"previa_id": previa})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["aplicacao"]["estado"], json!("aplicada"));
    let (_, r) = v1(&amb, "GET", "/equipe/funcionarios/ui-livre/reserva", None).await;
    assert_eq!(r["reserva"]["lista"][0]["origem"], json!("benchmark"));
    assert_eq!(r["reserva"]["lista"][0]["aplicacao_id"], json!(previa));
    let (_, r) = v1(&amb, "GET", "/equipe/funcionarios/ui-manual/reserva", None).await;
    assert_eq!(r["reserva"]["lista"][0]["origem"], json!("manual"));
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/reservas/aplicar",
        Some(json!({"previa_id": previa})),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(
        r["erro"]["detalhes"]["motivo"],
        json!("previa_ja_aplicada"),
        "{r}"
    );
    assert_eq!(
        r["erro"]["detalhes"]["atual"]["estado"],
        json!("aplicada"),
        "{r}"
    );

    // Prévia vencida: 409. Prévia de outra pessoa: 404 (sem dizer que existe).
    let mut ids = Vec::new();
    for dono in [ANA, "bia@exemplo.com"] {
        ids.push(
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO equipe_aplicacoes (dono, perfil, estado, criada_em, expira_em) \
                 VALUES (?, 'desempenho', 'previa', 1, 2) RETURNING id",
            )
            .bind(dono)
            .fetch_one(amb.pool())
            .await
            .unwrap(),
        );
    }
    for (id, esperado) in [(ids[0], 409), (ids[1], 404)] {
        let (st, r) = v1(
            &amb,
            "POST",
            "/equipe/reservas/aplicar",
            Some(json!({"previa_id": id})),
        )
        .await;
        assert_eq!(st, esperado, "{r}");
        if esperado == 409 {
            assert_eq!(
                r["erro"]["detalhes"]["motivo"],
                json!("previa_vencida"),
                "{r}"
            );
        }
    }

    // : a aplicação de outro administrador aparece (com o nome dele) e qualquer
    // administrador desfaz; a prévia dele não aparece. Desfazer volta ao benchmark.
    let da_bia: i64 = sqlx::query_scalar(
        "INSERT INTO equipe_aplicacoes (dono, dono_nome, perfil, estado, criada_em, expira_em, \
         aplicada_em) VALUES ('bia@exemplo.com', 'Bia', 'desempenho', 'aplicada', 1, 2, 3) \
         RETURNING id",
    )
    .fetch_one(amb.pool())
    .await
    .unwrap();
    let (st, r) = v1(&amb, "GET", "/equipe/aplicacoes", None).await;
    assert_eq!(st, 200, "{r}");
    let todas = r["aplicacoes"].as_array().unwrap();
    assert!(todas.iter().any(|a| a["id"] == json!(previa)));
    assert!(todas.iter().all(|a| a["id"] != json!(ids[1])));
    assert!(
        todas
            .iter()
            .any(|a| a["id"] == json!(da_bia) && a["dono_nome"] == json!("Bia")),
        "{r}"
    );
    let (st, r) = v1(
        &amb,
        "POST",
        &format!("/equipe/aplicacoes/{da_bia}/desfazer"),
        None,
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["aplicacao"]["desfeita_por"], json!(ANA), "{r}");
    // : o nome de quem desfez também, na resposta e na lista.
    // (O nome vem da identidade do token: aqui pode ser vazio; o domínio testa o valor.)
    let nome_ana = r["aplicacao"]["desfeita_por_nome"].clone();
    assert!(nome_ana.is_string(), "{r}");
    let (_, r) = v1(&amb, "GET", "/equipe/aplicacoes", None).await;
    let linha = r["aplicacoes"]
        .as_array()
        .and_then(|l| l.iter().find(|a| a["id"] == json!(da_bia)))
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(linha["desfeita_por_nome"], nome_ana, "{r}");
    assert_eq!(linha["dono_nome"], json!("Bia"), "{r}");
    assert_eq!(linha["dono"], json!("bia@exemplo.com"), "{r}");
    let (st, r) = v1(
        &amb,
        "POST",
        &format!("/equipe/aplicacoes/{previa}/desfazer"),
        None,
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (_, r) = v1(&amb, "GET", "/equipe/funcionarios/ui-livre/reserva", None).await;
    assert_eq!(r["reserva"]["lista"], json!([]));
    assert_eq!(r["reserva"]["modo_modelo"], json!("benchmark"));
    let (st, r) = v1(
        &amb,
        "POST",
        &format!("/equipe/aplicacoes/{previa}/desfazer"),
        None,
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(r["erro"]["detalhes"]["motivo"], json!("ja_desfeita"), "{r}");

    // : recorte por setor e projeto no servidor (id ou slug); slug que não existe: 400.
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/reservas/previa",
        Some(json!({"setor_ids": ["nao-existe"]})),
    )
    .await;
    assert_eq!(st, 400, "{r}");
    assert!(r.to_string().contains("setor_ids"), "{r}");
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/reservas/previa",
        Some(json!({"projeto_ids": [987654], "funcionario_ids": [livre]})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["previa"]["itens"], json!([]), "{r}");
    assert_eq!(r["previa"]["filtro"]["projeto_ids"], json!([987654]), "{r}");

    // Sem papel de administrador: 403, nada gravado.
    let (st, _) = v1_com(
        &amb,
        TOK_ANA,
        "POST",
        "/equipe/reservas/previa",
        Some(json!({})),
        None,
    )
    .await;
    assert_eq!(st, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m_rotas_ficha_setor_projeto_modelos_e_agentes() {
    let amb = subir().await;

    // Setor e projeto (o projeto é a startup do domínio); a ficha liga os dois.
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/setores",
        Some(json!({"nome": "Design", "slug": "design", "descricao": "Telas"})),
    )
    .await;
    assert_eq!(st, 201, "{r}");
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/projetos",
        Some(json!({"nome": "Loja", "slug": "loja", "descricao": "", "pasta": "", "repos": [], "regras": "Sem pressa."})),
    )
    .await;
    assert_eq!(st, 201, "{r}");
    let projeto = r["projeto"]["id"].as_i64().unwrap();
    let (st, r) = v1(
        &amb,
        "PATCH",
        "/equipe/projetos/loja",
        Some(json!({"descricao": "Loja nova"})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["projeto"]["descricao"], json!("Loja nova"));
    assert_eq!(r["projeto"]["regras"], json!("Sem pressa."));

    // Criar com a mesma chave e o mesmo corpo: a resposta guardada, sem criar de novo.
    let ficha = json!({
        "identificador": "ana-ui", "nome": "Ana UI", "cargo": "Telas",
        "setor_id": "design", "projeto_id": projeto,
        "harness": "claude", "modelo": "opus", "esforco": "alto",
        "modo_padrao": "pergunta_sempre", "instrucoes": "Cuide do contraste.",
        "aparencia": {"cor": "mar", "olhos": "feliz", "acessorio": "nenhum"}
    });
    let chave = "chave-m-rotas-ficha-0123456789";
    let (st, r1) = v1_com(
        &amb,
        TOK_ANA_ADM,
        "POST",
        "/equipe/funcionarios",
        Some(ficha.clone()),
        Some(chave),
    )
    .await;
    assert_eq!(st, 201, "{r1}");
    let (st, r2) = v1_com(
        &amb,
        TOK_ANA_ADM,
        "POST",
        "/equipe/funcionarios",
        Some(ficha),
        Some(chave),
    )
    .await;
    assert_eq!(st, 201, "{r2}");
    assert_eq!(r1, r2);
    let f = &r1["funcionario"];
    assert_eq!(f["modo_modelo"], json!("fixo"));
    assert_eq!(f["esforco"], json!("high"));
    assert_eq!(f["startup_id"], json!(projeto));
    assert!(f["setor_id"].as_i64().is_some(), "{f}");
    assert_eq!(f["aparencia"]["olhos"], json!("feliz"));
    let versao = f["atualizado_em"].as_i64().unwrap();

    // Campos sem coluna: 400 nomeando o campo.
    for (campo, corpo) in [
        ("modo_padrao", json!({"modo_padrao": "planejamento"})),
        ("modelo_catalogo_id", json!({"modelo_catalogo_id": "x"})),
        ("cor_favorita", json!({"cor_favorita": "azul"})),
    ] {
        let (st, r) = v1(&amb, "PATCH", "/equipe/funcionarios/ana-ui", Some(corpo)).await;
        assert_eq!(st, 400, "{campo}: {r}");
        assert!(r.to_string().contains(campo), "{campo}: {r}");
    }

    // PATCH com a versão lida: ok; com a velha de novo: 409 com a ficha do servidor.
    let (st, r) = v1(
        &amb,
        "PATCH",
        "/equipe/funcionarios/ana-ui",
        Some(json!({"cargo": "Telas e copy", "projeto_id": null, "versao_base": versao})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["funcionario"]["startup_id"], Value::Null);
    let (st, r) = v1(
        &amb,
        "PATCH",
        "/equipe/funcionarios/ana-ui",
        Some(json!({"cargo": "Outro", "versao_base": versao})),
    )
    .await;
    assert_eq!(st, 409, "{r}");
    assert_eq!(
        r["erro"]["codigo"],
        json!("equipe.versao_divergente"),
        "{r}"
    );
    assert_eq!(
        r["erro"]["detalhes"]["atual"]["cargo"],
        json!("Telas e copy"),
        "{r}"
    );

    // Aparência (fusão da): `null` num campo limpa só ele; `"aparencia": null` no topo limpa
    // tudo nesta rota (o `presente` distingue ausente de `null`; ausente não mexe).
    let (st, r) = v1(
        &amb,
        "PATCH",
        "/equipe/funcionarios/ana-ui",
        Some(json!({"aparencia": {"olhos": null}})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        r["funcionario"]["aparencia"],
        json!({"cor": "mar", "acessorio": "nenhum"})
    );
    let (st, r) = v1(
        &amb,
        "PATCH",
        "/equipe/funcionarios/ana-ui",
        Some(json!({"cargo": "Telas e copy"})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["funcionario"]["aparencia"]["cor"], json!("mar"), "{r}");
    let (st, r) = v1(
        &amb,
        "PATCH",
        "/equipe/funcionarios/ana-ui",
        Some(json!({"aparencia": null})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["funcionario"]["aparencia"], Value::Null, "{r}");

    // Preferências: economia vira custo-benefício; reserva no limite e atualização automática desligadas.
    let (st, r) = v1(
        &amb,
        "PUT",
        "/equipe/modelos",
        Some(json!({
            "perfil": "economia",
            "reserva_no_limite": false,
            "atualizacao_automatica": false
        })),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["config"]["perfil_benchmark"], json!("custo_beneficio"));
    assert_eq!(r["config"]["troca_no_limite"], json!(false));
    assert_eq!(r["config"]["troca_automatica_benchmark"], json!(false));
    let (st, r) = v1(
        &amb,
        "PUT",
        "/equipe/modelos",
        Some(json!({"atualizacao_automatica": true})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["config"]["troca_automatica_benchmark"], json!(true));
    let (st, r) = v1(
        &amb,
        "PUT",
        "/equipe/modelos/frontend_ui",
        Some(json!({"fixar": {"harness": "claude", "modelo": "opus"}})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = v1(
        &amb,
        "PUT",
        "/equipe/modelos/frontend_ui",
        Some(json!({"soltar": true})),
    )
    .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = v1(
        &amb,
        "POST",
        "/equipe/modelos/frontend_ui/proposta",
        Some(json!({"decisao": "talvez"})),
    )
    .await;
    assert_eq!(st, 400, "{r}");

    // Agentes citáveis: login de pessoa basta.
    let (st, r) = v1_com(&amb, TOK_ANA, "GET", "/equipe/agentes", None, None).await;
    assert_eq!(st, 200, "{r}");
    assert!(
        r["agentes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == json!("ana-ui") && a["nome"] == json!("Ana UI")),
        "{r}"
    );
}
