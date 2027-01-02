//! : operador local `servico operar …` pelo soquete do serviço.
//!
//! Sobe o soquete do operador sobre um `Srv` de teste com um nó simulado e confere, por ação:
//! argumentos, ensaio que não grava, gravação igual à da rota (conta + perfil + auditoria com
//! `origem=operador_local`, desafio nulo; rotina pelo mesmo `alternar` da tela) e recusa de pessoa
//! que não é administradora. A recusa de uid errado é a conferência `SO_PEERCRED` do servidor e
//! do cliente; aqui se confere que o soquete nasce `0600`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

mod z14_comum;

use serde_json::{Value, json};
use servico::banco::NOS;
use servico::config::{AreaConfig, Config, Limites};
use servico::operador_local::{self as cli, OpcoesOperar};
use servico::retencao::Retencao;
use servico::{Conexao, Saida, Srv, montar_app, travar, util};
use tokio::sync::{mpsc, watch};

const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

struct Ambiente {
    srv: Arc<Srv>,
    soquete: std::path::PathBuf,
    log: Arc<Mutex<Vec<Value>>>,
    /// Liga: a prova de isolamento de provedor (sem `perfil`) volta `reprovado`.
    reprovar: Arc<AtomicBool>,
    /// Liga: o nó recusa `perfil.remover` (o perfil fica).
    recusar_remover: Arc<AtomicBool>,
    _parar: watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

async fn ambiente() -> Ambiente {
    ambiente_com(false).await
}

/// `agendador_ligado`: o executor A6 ligado (virar para o motor novo exige).
async fn ambiente_com(agendador_ligado: bool) -> Ambiente {
    ambiente_cfg(agendador_ligado, None).await
}

/// `area_real`: a área `trabalho` aponta para essa pasta (só leitura nos ensaios).
async fn ambiente_cfg(agendador_ligado: bool, area_real: Option<std::path::PathBuf>) -> Ambiente {
    ambiente_montar(agendador_ligado, area_real, &[]).await
}

/// : com `[cadernos.borda] hosts_webhook`.
async fn ambiente_hooks(hosts_webhook: &[&str]) -> Ambiente {
    ambiente_montar(false, None, hosts_webhook).await
}

async fn ambiente_montar(
    agendador_ligado: bool,
    area_real: Option<std::path::PathBuf>,
    hosts_webhook: &[&str],
) -> Ambiente {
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
    let (raiz, caminho_area) = match area_real {
        Some(a) => {
            let a = std::fs::canonicalize(a).unwrap();
            (a.parent().unwrap().to_path_buf(), a)
        }
        None => (raiz.clone(), raiz.join("trabalho")),
    };
    let mut cfg = Config {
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
        token: Vec::new(),
        origens_permitidas: Vec::new(),
        limites: Limites::default(),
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
            caminho: caminho_area,
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec![
                "adm@exemplo.com".to_owned(),
                "ana@exemplo.com".to_owned(),
                "adm".to_owned(),
            ],
        }],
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
    cfg.cadernos.c6_agenda.agendador_ligado = agendador_ligado;
    cfg.cadernos.borda.hosts_webhook = hosts_webhook.iter().map(|h| (*h).to_owned()).collect();
    let srv = Srv::novo(cfg).unwrap();
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    // `adm`: administradora com id que o C6 aceita como pessoa de item (sem `@`).
    // `auth_contas.email` exige `@` (CHECK) e é único: `adm` ganha e-mail próprio.
    for (p, email, papel) in [
        ("adm@exemplo.com", "adm@exemplo.com", "administrador"),
        ("ana@exemplo.com", "ana@exemplo.com", "usuario"),
        ("adm", "adm-c6@exemplo.com", "administrador"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?1, ?3, 'completo', 'local', 'ativa', ?4, ?5, ?5) \
             ON CONFLICT(pessoa) DO NOTHING",
        )
        .bind(p)
        .bind(email)
        .bind(papel)
        .bind(HASH_SENHA_DEMO)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }
    let nucleo =
        z14_comum::abrir_dominio(&srv, &["adm@exemplo.com", "ana@exemplo.com", "adm"]).await;
    // Liga o domínio ao `Srv` como o servidor faz (sem ouvir HTTP).
    let _app = montar_app(srv.clone(), Some(nucleo));

    // Nó simulado do administrador, conectado, com o provedor liberado.
    let no_id = "no-adm";
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": "adm@exemplo.com",
        "autorizados": [],
        "estado": "ativo",
        "maquina": "maq-no-adm",
        "usuario": "leo",
        "ultimo_no_estado": { "perfis": [
            { "perfil": "local-a", "agente": "claude", "tipo": "login_no_agente" },
            { "perfil": "local-b", "agente": "claude", "tipo": "login_no_agente" },
        ] },
        "criado_em": util::agora(),
    });
    srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&srv, no_id)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO agentes_provedores_nos (no_id, provedor, estado, motivo, prova_ok_em, atualizado_em) \
         VALUES (?1, 'claude', 'ligado', '', ?2, ?2)",
    )
    .bind(no_id)
    .bind(agora)
    .execute(pool)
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
    travar(&srv.conexoes).insert(no_id.to_owned(), con.clone());
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_c = log.clone();
    let reprovar = Arc::new(AtomicBool::new(false));
    let reprovar_c = reprovar.clone();
    let recusar_remover = Arc::new(AtomicBool::new(false));
    let recusar_c = recusar_remover.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            log_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            if v["nome"] == "perfil.remover" && recusar_c.load(Ordering::SeqCst) {
                let envelope = json!({ "v": 1, "tipo": "resposta", "id": id, "ok": false,
                    "erro": { "codigo": "perfil.em_manutencao", "mensagem": "Já há uma manutenção em andamento neste perfil." } });
                if let Some(p) = travar(&con.pendentes).remove(&id) {
                    let _ = p.resposta.send(envelope);
                }
                continue;
            }
            let resultado = match v["nome"].as_str().unwrap_or_default() {
                "perfil.importar" => json!({ "arquivos": 4, "bytes": 2048 }),
                "perfil.remover" | "perfil.gerir" => json!({}),
                "fila.soltar" => json!({ "retomou": true, "itens": 1 }),
                "perfil.conferir" if v["dados"]["perfil"].is_null() => json!({
                    "isolamento": if reprovar_c.load(Ordering::SeqCst) { "reprovado" } else { "ok" },
                }),
                _ => {
                    // Perfil local adotado: identidade própria; pasta importada: sempre a mesma.
                    let perfil = v["dados"]["perfil"].as_str().unwrap_or_default();
                    let rotulo = if perfil.starts_with("local-") {
                        format!("{perfil}@fornecedor.invalid")
                    } else {
                        "cli@fornecedor.invalid".to_owned()
                    };
                    json!({
                        "autenticado": true,
                        "isolamento": "ok",
                        "rotulo": rotulo,
                        "plano": "Max",
                    })
                }
            };
            let envelope =
                json!({ "v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado });
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(envelope);
            }
        }
    });

    let soquete = cli::caminho_soquete(&pasta_srv);
    let ouvinte = cli::abrir_soquete(&soquete).unwrap();
    let (parar_tx, parar_rx) = watch::channel(false);
    tokio::spawn(cli::servir(srv.clone(), ouvinte, parar_rx));
    Ambiente {
        srv,
        soquete,
        log,
        reprovar,
        recusar_remover,
        _parar: parar_tx,
        _dir: dir,
    }
}

fn opcoes(amb: &Ambiente, acao: &[&str], pessoa: &str, campos: &[&str]) -> OpcoesOperar {
    let s = amb.soquete.to_str().unwrap().to_owned();
    let mut a: Vec<&str> = acao.to_vec();
    a.extend_from_slice(&["--soquete", s.as_str(), "--pessoa", pessoa, "--json"]);
    a.extend_from_slice(campos);
    cli::parsear_args(&args(&a)).unwrap()
}

const IMPORTAR: &[&str] = &[
    "--provedor",
    "claude",
    "--no",
    "no-adm",
    "--caminho",
    "/tmp/staging/claude-1",
    "--apelido",
    "Claude 1",
    "--escopo",
    "pessoal",
];

async fn operar(amb: &Ambiente, op: &OpcoesOperar) -> Value {
    cli::pedir(&amb.soquete, &cli::montar_pedido(op))
        .await
        .unwrap()
}

async fn contar(srv: &Srv, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn registros_operador(srv: &Arc<Srv>) -> Vec<Value> {
    let s2 = srv.clone();
    tokio::task::spawn_blocking(move || s2.banco.auditoria().unwrap())
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r["tipo"] == "operador_local.acao")
        .collect()
}

async fn rotina_ligada(srv: &Srv, slug: &str) -> i64 {
    sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE slug = ?1")
        .bind(slug)
        .fetch_one(srv.banco.pool_nucleo())
        .await
        .unwrap()
}

#[test]
fn argumentos_do_operador() {
    let ok = args(&[
        "conta",
        "importar",
        "--soquete",
        "/tmp/x.sock",
        "--pessoa",
        "adm@exemplo.com",
        "--provedor",
        "claude",
        "--no",
        "no-1",
        "--risco-aceito",
        "--ensaiar",
    ]);
    let op = cli::parsear_args(&ok).unwrap();
    assert_eq!((op.grupo.as_str(), op.acao.as_str()), ("conta", "importar"));
    assert!(op.ensaiar && !op.json);
    let pedido = cli::montar_pedido(&op);
    assert_eq!(pedido["v"], 1);
    assert_eq!(pedido["pessoa"], "adm@exemplo.com");
    assert_eq!(pedido["dados"]["provedor"], "claude");
    assert_eq!(pedido["dados"]["no"], "no-1");
    assert_eq!(pedido["dados"]["risco_aceito"], true);
    assert!(pedido["dados"].get("pessoa").is_none());

    // Sem --pessoa, sem --config/--soquete, campo repetido, sem valor e sem grupo/ação.
    let sem_pessoa = args(&["rotina", "pausar", "--soquete", "/x", "--slug", "a"]);
    assert!(cli::parsear_args(&sem_pessoa).is_err());
    let sem_alvo = args(&["rotina", "pausar", "--pessoa", "a", "--slug", "a"]);
    assert!(cli::parsear_args(&sem_alvo).is_err());
    let repetido = args(&[
        "rotina",
        "pausar",
        "--soquete",
        "/x",
        "--pessoa",
        "a",
        "--slug",
        "a",
        "--slug",
        "b",
    ]);
    assert!(
        cli::parsear_args(&repetido)
            .unwrap_err()
            .contains("repetido")
    );
    let sem_valor = args(&[
        "rotina",
        "pausar",
        "--soquete",
        "/x",
        "--pessoa",
        "a",
        "--slug",
    ]);
    assert!(cli::parsear_args(&sem_valor).is_err());
    assert!(cli::parsear_args(&args(&["--pessoa", "a"])).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn soquete_0600_e_pessoa_nao_admin_recusada() {
    use std::os::unix::fs::PermissionsExt;
    let amb = ambiente().await;
    let modo = std::fs::metadata(&amb.soquete)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(modo, 0o600);

    // Pessoa que não é administradora: 403 em toda ação, sem falar com o nó nem gravar.
    for acao in [
        &["conta", "importar"][..],
        &["conta", "adotar"][..],
        &["rotina", "pausar"][..],
    ] {
        let campos: &[&str] = match acao[0] {
            "rotina" => &["--slug", "qualquer"],
            _ if acao[1] == "adotar" => &[
                "--no",
                "no-adm",
                "--perfil",
                "local-a",
                "--apelido",
                "A",
                "--escopo",
                "pessoal",
            ],
            _ => IMPORTAR,
        };
        let r = operar(&amb, &opcoes(&amb, acao, "ana@exemplo.com", campos)).await;
        assert_eq!(r["ok"], false, "{acao:?}: {r}");
        assert_eq!(r["status"], 403);
        assert_eq!(r["erro"]["codigo"], "operador.pessoa_nao_administradora");
    }
    assert!(amb.log.lock().unwrap().is_empty());
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM agentes_contas WHERE tipo <> 'sem_conta'"
        )
        .await,
        0
    );
    // Ação desconhecida: 400 antes de qualquer coisa.
    let r = operar(
        &amb,
        &opcoes(&amb, &["lote", "explodir"], "adm@exemplo.com", &[]),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "operador.acao_desconhecida");
    // Toda recusa ficou na auditoria com a origem.
    let regs = registros_operador(&amb.srv).await;
    assert_eq!(regs.len(), 4);
    assert!(
        regs.iter()
            .all(|r| r["origem"] == "operador_local" && r["resultado"] == "recusado")
    );
    assert!(
        regs.iter()
            .all(|r| r["dados"].get("caminho").is_none() || r["dados"]["caminho"] == "<omitido>")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conta_importar_ensaiar_gravar_e_identidade_repetida() {
    let amb = ambiente().await;

    // 1. Ensaio: importa no perfil temporário, confere, remove; nada no banco.
    let r = operar(&amb, &{
        let mut c = IMPORTAR.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["ensaio"], true);
    assert!(res["conta"].is_null());
    assert_eq!(res["importacao"]["arquivos"], 4);
    assert_eq!(res["conferencia"]["autenticado"], true);
    assert_eq!(res["perfil_temporario"]["removido"], true);
    let perfil_tmp = res["perfil_temporario"]["nome"]
        .as_str()
        .unwrap()
        .to_owned();
    {
        let log = amb.log.lock().unwrap();
        let nomes: Vec<&str> = log.iter().filter_map(|c| c["nome"].as_str()).collect();
        assert_eq!(
            nomes,
            ["perfil.importar", "perfil.conferir", "perfil.remover"]
        );
        assert_eq!(log[1]["dados"]["prova_isolamento"], true);
        assert_eq!(log[2]["dados"]["perfil"], perfil_tmp.as_str());
    }
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM agentes_contas WHERE tipo <> 'sem_conta'"
        )
        .await,
        0
    );
    assert_eq!(
        contar(&amb.srv, "SELECT COUNT(*) FROM agentes_contas_perfis").await,
        0
    );

    // 2. De verdade: o mesmo que a rota grava, sem desafio, com origem na auditoria de agentes.
    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", IMPORTAR),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let conta_id = r["resultado"]["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ciclo, tipo, hash, did, dono): (String, String, String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT ciclo, desafio_tipo, desafio_hash, desafio_id, dono_pessoa \
               FROM agentes_contas WHERE conta_id = ?1",
        )
        .bind(&conta_id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(ciclo, "vigente");
    assert_eq!(tipo, "admin_nivel3");
    assert!(did.is_none());
    assert_eq!(dono.as_deref(), Some("adm@exemplo.com"));
    // O hash é o do resumo canônico da rota.
    let resumo = json!({
        "provedor": "claude",
        "escopo_conta": "pessoal",
        "no_id": "no-adm",
        "caminho": "/tmp/staging/claude-1",
        "risco_aviso_versao": "",
    });
    assert_eq!(hash, util::sha256_hex(resumo.to_string().as_bytes()));
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM agentes_contas_perfis WHERE origem = 'importado_pasta'"
        )
        .await,
        1
    );
    let detalhe: String = sqlx::query_scalar(
        "SELECT detalhe FROM agentes_contas_auditoria \
          WHERE acao = 'perfil_importado' AND resultado = 'ok' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert!(detalhe.contains("origem=operador_local"), "{detalhe}");

    // 3. A mesma identidade de novo: o validador de identidade recusa (409) e não sobra conta.
    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", IMPORTAR),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["status"], 409);
    assert_eq!(r["erro"]["codigo"], "conta.ja_conectada");
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM agentes_contas WHERE tipo <> 'sem_conta'"
        )
        .await,
        1
    );

    // 4. O apelido `agentes importar` é o mesmo pedido.
    let mut a = vec![
        "--soquete".to_owned(),
        amb.soquete.to_str().unwrap().to_owned(),
    ];
    a.extend(args(&["--pessoa", "adm@exemplo.com"]));
    a.extend(args(IMPORTAR));
    let mut via_apelido = vec!["conta".to_owned(), "importar".to_owned()];
    via_apelido.extend(a);
    assert_eq!(cli::parsear_args(&via_apelido).unwrap().acao, "importar");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conta_adotar_ensaiar_e_gravar() {
    let amb = ambiente().await;
    let campos = |perfil: &'static str, escopo: &'static str| -> Vec<&'static str> {
        let mut c = vec![
            "--no",
            "no-adm",
            "--perfil",
            perfil,
            "--apelido",
            "Adotada",
            "--escopo",
            escopo,
        ];
        if escopo == "time" {
            c.push("--risco-aceito");
        }
        c
    };

    // Ensaio: confere no nó, valida identidade, não chama perfil.gerir nem grava.
    let mut c = campos("local-a", "pessoal");
    c.push("--ensaiar");
    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "adotar"], "adm@exemplo.com", &c),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true);
    assert_eq!(r["resultado"]["provedor"], "claude");
    {
        let log = amb.log.lock().unwrap();
        let nomes: Vec<&str> = log.iter().filter_map(|c| c["nome"].as_str()).collect();
        assert_eq!(nomes, ["perfil.conferir"]);
    }
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM agentes_contas WHERE tipo <> 'sem_conta'"
        )
        .await,
        0
    );

    // Conta do time sem --risco-aceito: a mesma recusa da rota.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conta", "adotar"],
            "adm@exemplo.com",
            &[
                "--no",
                "no-adm",
                "--perfil",
                "local-b",
                "--apelido",
                "T",
                "--escopo",
                "time",
            ],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "conta.risco_nao_aceito", "{r}");

    // De verdade: pessoal e do time; perfil gerido no nó, desafio nulo, tipo como na rota.
    for (perfil, escopo, tipo_esperado) in [
        ("local-a", "pessoal", "titular_reauth"),
        ("local-b", "time", "admin_nivel3"),
    ] {
        let r = operar(
            &amb,
            &opcoes(
                &amb,
                &["conta", "adotar"],
                "adm@exemplo.com",
                &campos(perfil, escopo),
            ),
        )
        .await;
        assert_eq!(r["ok"], true, "{perfil}: {r}");
        let conta_id = r["resultado"]["conta"]["conta_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (tipo, did, esc): (String, Option<String>, String) = sqlx::query_as(
            "SELECT desafio_tipo, desafio_id, escopo_conta FROM agentes_contas WHERE conta_id = ?1",
        )
        .bind(&conta_id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
        assert_eq!(tipo, tipo_esperado);
        assert!(did.is_none());
        assert_eq!(esc, escopo);
    }
    assert!(
        amb.log
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c["nome"] == "perfil.gerir")
            .count()
            == 2
    );
    let ok = registros_operador(&amb.srv)
        .await
        .into_iter()
        .filter(|r| r["resultado"] == "ok" && r["acao"] == "adotar")
        .count();
    assert_eq!(ok, 3, "ensaio + 2 adoções na auditoria");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_pausar_e_ligar_pelo_caminho_da_tela() {
    let amb = ambiente().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora_ms = util::agora_unix() * 1000;
    for (email, slug) in [
        ("adm@exemplo.com", "rot-adm"),
        ("ana@exemplo.com", "rot-ana"),
    ] {
        sqlx::query(
            "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, ligada, area_trabalho, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?2, ?2, '0 9 * * *', 1, 'trabalho', ?3, ?3)",
        )
        .bind(email)
        .bind(slug)
        .bind(agora_ms)
        .execute(pool)
        .await
        .unwrap();
    }

    // Ensaio: diz o que faria, não muda.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "pausar"],
            "adm@exemplo.com",
            &["--slug", "rot-adm", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true);
    assert_eq!(r["resultado"]["muda"], true);
    assert_eq!(rotina_ligada(&amb.srv, "rot-adm").await, 1);

    // Pausar e ligar de verdade (o mesmo `alternar` da rota de tela).
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "pausar"],
            "adm@exemplo.com",
            &["--slug", "rot-adm"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ligada"], false);
    assert_eq!(rotina_ligada(&amb.srv, "rot-adm").await, 0);
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "ligar"],
            "adm@exemplo.com",
            &["--slug", "rot-adm"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ligada"], true);
    assert!(r["resultado"]["proxima_em"].is_i64());
    assert_eq!(rotina_ligada(&amb.srv, "rot-adm").await, 1);
    // No histórico que a pessoa vê, a origem é o operador local, não a tela.
    let vias: Vec<(String, String)> =
        sqlx::query_as("SELECT acao, via FROM registro WHERE detalhe = 'rot-adm' ORDER BY id")
            .fetch_all(amb.srv.banco.pool_eventos())
            .await
            .unwrap();
    assert_eq!(
        vias,
        vec![
            ("rotina-pausar".to_string(), "operador_local".to_string()),
            ("rotina-ligar".to_string(), "operador_local".to_string()),
        ]
    );

    // Rotina de outra pessoa (pelo slug, só as da própria pessoa): 404, e a dela não muda.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "pausar"],
            "adm@exemplo.com",
            &["--slug", "rot-ana"],
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["status"], 404);
    assert_eq!(rotina_ligada(&amb.srv, "rot-ana").await, 1);
}

#[tokio::test]
async fn rotina_do_motor_novo_pausa_e_liga_pelo_c6() {
    use nucleo_agenda::c6::avisos::PoliticaAviso;
    use nucleo_agenda::c6::execucao::{
        CODIGO_SAIDA_RELIGADA, PoliticaConcorrencia, PoliticaMisfire,
    };
    use nucleo_agenda::c6::fontes_e_bastidores::{
        AutoridadeAgenda, DonoMotor, FonteAgenda, QuandoAgenda,
    };
    use nucleo_agenda::c6::repositorio::NovoItemAgendaC6;

    let amb = ambiente().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora_s = util::agora_unix();
    let rso: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, ligada, area_trabalho, criado_em, atualizado_em) \
         VALUES ('adm', 'rot-nova', 'rot-nova', 'rot-nova', '*/5 * * * *', 1, 'trabalho', ?1, ?1) \
         RETURNING id",
    )
    .bind(agora_s * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    let nucleo = amb.srv.nucleo().unwrap().clone();
    let item = nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::RotinaAgente,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: "rot-nova".to_owned(),
            nome: "Rotina nova".to_owned(),
            descricao: "Rotina do motor novo".to_owned(),
            rotina_so_id: Some(rso),
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            quando: QuandoAgenda::Cron {
                expressao: "*/5 * * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 300,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: None,
            agora_s,
        })
        .await
        .expect("criar item do motor novo");

    // Ensaio: diz o motor e o que faria, sem mudar.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "pausar"],
            "adm",
            &["--slug", "rot-nova", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["motor"], "novo");
    assert_eq!(r["resultado"]["muda"], true);
    assert_eq!(
        estado_c6(pool, &item.id, rso).await,
        (1, String::new(), 0, 1)
    );

    // Pausar: o item do C6 e o espelho param juntos.
    let r = operar(
        &amb,
        &opcoes(&amb, &["rotina", "pausar"], "adm", &["--slug", "rot-nova"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["motor"], "novo");
    assert_eq!(r["resultado"]["ligada"], false);
    assert_eq!(
        estado_c6(pool, &item.id, rso).await,
        (0, "manual".to_owned(), 0, 0)
    );

    // Ligar: zera as falhas e grava o marco 77 dizendo que foi o operador local.
    sqlx::query("UPDATE agenda_itens SET falhas_seguidas = 4 WHERE id = ?1")
        .bind(&item.id)
        .execute(pool)
        .await
        .unwrap();
    let r = operar(
        &amb,
        &opcoes(&amb, &["rotina", "ligar"], "adm", &["--slug", "rot-nova"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ligada"], true);
    assert_eq!(
        estado_c6(pool, &item.id, rso).await,
        (1, String::new(), 0, 1)
    );
    let marco: (i64, String) = sqlx::query_as(
        "SELECT codigo_saida, resumo_redigido FROM agenda_execucoes_hist \
          WHERE item_id = ?1 ORDER BY rowid DESC LIMIT 1",
    )
    .bind(&item.id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        marco,
        (
            i64::from(CODIGO_SAIDA_RELIGADA),
            nucleo_agenda::rotinas_so::RESUMO_RELIGADA_OPERADOR_LOCAL.to_owned()
        )
    );

    // No histórico que a pessoa vê, a origem é o operador local.
    let vias: Vec<(String, String)> =
        sqlx::query_as("SELECT acao, via FROM registro WHERE alvo = ?1 ORDER BY id")
            .bind(&item.id)
            .fetch_all(amb.srv.banco.pool_eventos())
            .await
            .unwrap();
    assert_eq!(
        vias,
        vec![
            (
                "agenda.item_pausado".to_owned(),
                "operador_local".to_owned()
            ),
            (
                "agenda.item_religado".to_owned(),
                "operador_local".to_owned()
            ),
        ]
    );
}

async fn estado_c6(pool: &sqlx::SqlitePool, item_id: &str, rso: i64) -> (i64, String, i64, i64) {
    let (ligada, suspensa, falhas): (i64, String, i64) = sqlx::query_as(
        "SELECT ligada, suspensa_por, falhas_seguidas FROM agenda_itens WHERE id = ?1",
    )
    .bind(item_id)
    .fetch_one(pool)
    .await
    .unwrap();
    let tela: i64 = sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE id = ?1")
        .bind(rso)
        .fetch_one(pool)
        .await
        .unwrap();
    (ligada, suspensa, falhas, tela)
}

// ------------------------------------------------------------ scripts aprovar e lote virar

const ADM: &str = "adm@exemplo.com";

/// Item da agenda importado no `lote`, com script pendente (`com_script`), e a linha de
/// `agenda_migracao_estado` com `importado_em` (o script nasce agora; importado antes dele é
/// script editado depois da importação). Devolve o hash do script (vazio sem script).
async fn semear_importado(
    amb: &Ambiente,
    id: &str,
    tipo: &str,
    lote: i64,
    com_script: bool,
    importado_em: Option<i64>,
) -> String {
    use nucleo_agenda::c6::execucao::ModoExecScript;
    use nucleo_agenda::c6::repositorio::NovoScriptC6;
    let pool = amb.srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agenda_itens (id, tipo, pessoa, slug, nome, cron_expr, dono_motor, etag, \
         criado_em, atualizado_em) VALUES (?1, ?2, ?3, ?4, 'Item op', '0 8 * * *', 'antigo', 'e', ?5, ?5)",
    )
    .bind(id)
    .bind(tipo)
    .bind(ADM)
    .bind(format!("slug-{id}"))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let mut hash = String::new();
    if com_script {
        let nucleo = amb.srv.nucleo().unwrap().clone();
        hash = nucleo
            .c6
            .salvar_proposta_script(
                &NovoScriptC6 {
                    item_id: id.to_owned(),
                    modo_exec: ModoExecScript::Argv,
                    executavel: "/usr/bin/env".to_owned(),
                    args: vec!["node".to_owned(), format!("scripts/{id}.mjs")],
                    comando_shell: String::new(),
                    cwd_rel: "scripts".to_owned(),
                    env_nao_secreto: std::collections::BTreeMap::new(),
                    chaves_refs: Vec::new(),
                    codigo_vazia: None,
                },
                agora,
            )
            .await
            .unwrap()
            .hash_exec_sha256;
    }
    if let Some(em) = importado_em {
        sqlx::query(
            "INSERT INTO agenda_migracao_estado \
             (origem_tipo, origem_chave, item_id, lote_virada, hash_origem_sha256, importado_em) \
             VALUES ('rotina_so', ?1, ?1, ?2, ?3, ?4)",
        )
        .bind(id)
        .bind(lote)
        .bind("cd".repeat(32))
        .bind(em)
        .execute(pool)
        .await
        .unwrap();
    }
    hash
}

async fn estado_aprov(amb: &Ambiente, id: &str) -> (String, Option<String>) {
    sqlx::query_as("SELECT estado_aprovacao, desafio_n3_id FROM agenda_scripts WHERE item_id = ?1")
        .bind(id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn dono_motor(amb: &Ambiente, id: &str) -> String {
    sqlx::query_scalar("SELECT dono_motor FROM agenda_itens WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn provas_do_operador(amb: &Ambiente) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'nivel3_confirmado' AND aparelho_id = 'operador_local'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap()
}

#[tokio::test]
async fn scripts_aprovar_so_sem_mudanca_desde_a_importacao() {
    let amb = ambiente().await;
    let depois = util::agora_unix() + 10;
    let h1 = semear_importado(&amb, "script-op-0001", "script", 1, true, Some(depois)).await;
    // Importado antes de o script ser gravado: editado depois da importação.
    semear_importado(
        &amb,
        "script-op-0002",
        "script",
        1,
        true,
        Some(depois - 1000),
    )
    .await;
    let h3 = semear_importado(
        &amb,
        "rotina-op-0003",
        "rotina_agente",
        1,
        true,
        Some(depois),
    )
    .await;
    // Sem linha de importação.
    semear_importado(&amb, "script-op-0004", "script", 1, true, None).await;

    // Ensaio: lista item, slug e sha256; nada muda e nenhuma prova é gerada.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "aprovar"],
            ADM,
            &["--lote", "1", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["ensaio"], true);
    assert_eq!(res["aprovaria"], 2);
    let itens = res["itens"].as_array().unwrap();
    assert_eq!(itens.len(), 3, "{res}");
    assert_eq!(itens[0]["item_id"], "rotina-op-0003");
    assert_eq!(itens[0]["sha256"], h3.as_str());
    assert_eq!(itens[0]["slug"], "slug-rotina-op-0003");
    assert_eq!(itens[2]["item_id"], "script-op-0002");
    assert_eq!(itens[2]["aprovavel"], false);
    assert_eq!(itens[2]["motivo"], "editado_depois_da_importacao");
    for id in [
        "script-op-0001",
        "script-op-0002",
        "rotina-op-0003",
        "script-op-0004",
    ] {
        assert_eq!(estado_aprov(&amb, id).await.0, "pendente_n3");
    }
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Um item alterado ou sem importação: recusado com o código do caso.
    for id in ["script-op-0002", "script-op-0004"] {
        let r = operar(
            &amb,
            &opcoes(&amb, &["scripts", "aprovar"], ADM, &["--item", id]),
        )
        .await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["status"], 409);
        assert_eq!(r["erro"]["codigo"], "script.mudou_desde_importacao");
    }

    // Pessoa que não é administradora: recusada antes de tudo.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "aprovar"],
            "ana@exemplo.com",
            &["--lote", "1"],
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "operador.pessoa_nao_administradora");

    // Gravar o lote: aprova os dois sem mudança, cada um com a sua prova consumida no C3.
    let r = operar(
        &amb,
        &opcoes(&amb, &["scripts", "aprovar"], ADM, &["--lote", "1"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["aprovados"].as_array().unwrap().len(), 2, "{res}");
    assert_eq!(res["aprovados"][1]["sha256"], h1.as_str());
    assert_eq!(res["recusados"].as_array().unwrap().len(), 1, "{res}");
    assert_eq!(res["recusados"][0]["item_id"], "script-op-0002");
    assert_eq!(
        res["recusados"][0]["codigo"],
        "script.mudou_desde_importacao"
    );
    for id in ["script-op-0001", "rotina-op-0003"] {
        let (estado, desafio) = estado_aprov(&amb, id).await;
        assert_eq!(estado, "aprovado", "{id}");
        let desafio = desafio.expect("desafio_n3_id");
        let (tipo, est, pessoa): (String, String, String) =
            sqlx::query_as("SELECT tipo, estado, pessoa FROM auth_desafios WHERE id = ?1")
                .bind(&desafio)
                .fetch_one(amb.srv.banco.pool_nucleo())
                .await
                .unwrap();
        assert_eq!(
            (tipo.as_str(), est.as_str(), pessoa.as_str()),
            ("admin_nivel3", "queimado", ADM)
        );
    }
    assert_eq!(estado_aprov(&amb, "script-op-0002").await.0, "pendente_n3");
    assert_eq!(provas_do_operador(&amb).await, 2);

    // De novo: nada a aprovar, nada recusado à toa.
    let r = operar(
        &amb,
        &opcoes(&amb, &["scripts", "aprovar"], ADM, &["--lote", "1"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["aprovados"].as_array().unwrap().len(), 0);
    assert_eq!(provas_do_operador(&amb).await, 2);

    let regs = registros_operador(&amb.srv).await;
    assert!(
        regs.iter()
            .any(|r| r["grupo"] == "scripts" && r["resultado"] == "ok")
    );
}

/// Cofre pessoal de `dono` com a chave `nome` = `valor` (pelo C5, como a tela grava).
async fn chave_no_cofre(amb: &Ambiente, dono: &str, nome: &str, valor: &str) {
    use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
    use nucleo_arquivos_eventos::c5::repositorio::{
        EscopoChaveC5, EscopoCofreC5, PedidoCriarCofre, PedidoSalvarChave, ProvedorCofre,
    };
    let nucleo = amb.srv.nucleo().unwrap().clone();
    let t = util::agora_unix();
    let cofre = nucleo
        .c5
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            dono,
            true,
            &nucleo.cofre,
            &PedidoCriarCofre {
                nome: format!("pessoal-{}", nome.to_ascii_lowercase()),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 10,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            t,
        )
        .await
        .expect("criar cofre pessoal");
    nucleo
        .c5
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            dono,
            true,
            &nucleo.cofre,
            &PedidoSalvarChave {
                nome: nome.to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some(dono.to_owned()),
                cofre_id: cofre.id.clone(),
                valor: valor.to_owned(),
                servico: "teste".to_owned(),
                finalidade: "execucao".to_owned(),
                expira_em: None,
            },
            t,
        )
        .await
        .expect("salvar chave");
}

async fn script_gravado(amb: &Ambiente, id: &str) -> (String, String, String, i64) {
    sqlx::query_as(
        "SELECT chaves_refs_json, estado_aprovacao, hash_exec_sha256, atualizado_em \
           FROM agenda_scripts WHERE item_id = ?1",
    )
    .bind(id)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// `scripts chaves`: grava `chaves_refs` e reaprova pela regra da; chave fora do
/// cofre do dono, item de outra pessoa e ensaio não mudam nada; repetir não grava de novo.
#[tokio::test]
async fn scripts_chaves_grava_reaprova_e_recusa_sem_mudar() {
    use nucleo_arquivos_eventos::c5::PapelConta;
    use nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta;
    let amb = ambiente().await;
    let depois = util::agora_unix() + 10;
    let id = "script-op-ch01";
    let h0 = semear_importado(&amb, id, "script", 0, true, Some(depois)).await;
    chave_no_cofre(&amb, ADM, "GH_TOKEN", "ghp-valor-de-teste-6135").await;
    let antes = script_gravado(&amb, id).await;
    assert_eq!(antes.0, "[]");
    let chaves = |extra: &[&str]| {
        let mut v = vec!["--item", id];
        v.extend_from_slice(extra);
        opcoes(&amb, &["scripts", "chaves"], ADM, &v)
    };

    // 4) Ensaio: mostra o que faria, sem gravar nem gerar prova.
    let r = operar(&amb, &chaves(&["--chaves", "GH_TOKEN", "--ensaiar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], true, "{r}");
    assert_eq!(r["resultado"]["chaves_depois"], json!(["GH_TOKEN"]), "{r}");
    assert_eq!(script_gravado(&amb, id).await, antes);
    assert_eq!(provas_do_operador(&amb).await, 0);

    // 2) Chave ausente (sozinha ou junto de uma presente): recusa com código próprio, nada muda.
    for lista in ["OUTRA_CHAVE", "GH_TOKEN,OUTRA_CHAVE"] {
        for ensaio in [false, true] {
            let mut extra = vec!["--chaves", lista];
            if ensaio {
                extra.push("--ensaiar");
            }
            let r = operar(&amb, &chaves(&extra)).await;
            assert_eq!(r["ok"], false, "{lista}: {r}");
            assert_eq!(r["erro"]["codigo"], "script.chave_ausente_no_cofre", "{r}");
            assert_eq!(
                r["erro"]["detalhes"]["ausentes"],
                json!(["OUTRA_CHAVE"]),
                "{r}"
            );
        }
    }
    // Nome reservado ou inválido: recusa antes do cofre.
    for ruim in ["NUCLEO_X", "ORQ_RUNTIME", "com espaço"] {
        let r = operar(&amb, &chaves(&["--chaves", ruim])).await;
        assert_eq!(r["ok"], false, "{ruim}: {r}");
    }
    assert_eq!(script_gravado(&amb, id).await, antes);
    assert_eq!(provas_do_operador(&amb).await, 0);

    // 3) Item de outra pessoa: recusa (as chaves saem do cofre do dono).
    let alheio = "script-op-ch02";
    semear_importado(&amb, alheio, "script", 0, true, Some(depois)).await;
    sqlx::query("UPDATE agenda_itens SET pessoa = 'ana@exemplo.com' WHERE id = ?1")
        .bind(alheio)
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let antes_alheio = script_gravado(&amb, alheio).await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "chaves"],
            ADM,
            &["--item", alheio, "--chaves", "GH_TOKEN"],
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["status"], 403, "{r}");
    assert_eq!(script_gravado(&amb, alheio).await, antes_alheio);
    assert_eq!(provas_do_operador(&amb).await, 0);

    // 1) Chave presente: grava, reaprova (selo novo) e o executor a acha.
    let r = operar(&amb, &chaves(&["--chaves", "GH_TOKEN"])).await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["muda"], true, "{r}");
    assert_eq!(res["chaves_antes"], json!([]), "{r}");
    assert_eq!(res["chaves_depois"], json!(["GH_TOKEN"]), "{r}");
    assert_eq!(res["sha256_antes"], h0.as_str(), "{r}");
    let h1 = res["sha256"].as_str().unwrap().to_owned();
    assert_ne!(h1, h0, "chaves_refs entram no hash");
    let depois_1 = script_gravado(&amb, id).await;
    assert_eq!(depois_1.0, r#"["GH_TOKEN"]"#);
    assert_eq!(depois_1.1, "aprovado");
    assert_eq!(depois_1.2, h1);
    // Duas provas do operador: editar e aprovar.
    assert_eq!(provas_do_operador(&amb).await, 2);
    let nucleo = amb.srv.nucleo().unwrap().clone();
    let verificado = nucleo
        .c6
        .verificar_script_para_execucao(id, &nucleo.chave_aprovacao)
        .await;
    assert!(verificado.is_ok(), "selo do script reaprovado");
    // A mesma resolução que o executor faz antes do spawn (`resolver_chaves_script`).
    let resolvida = nucleo
        .c5
        .resolver_chave_por_nome(
            ADM,
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &nucleo.cofre,
            "GH_TOKEN",
            util::agora_unix(),
        )
        .await
        .expect("chave do dono resolvida");
    assert_eq!(resolvida.valor_aberto, "ghp-valor-de-teste-6135");
    // O valor nunca vai à auditoria do operador.
    let regs = registros_operador(&amb.srv).await;
    assert!(
        regs.iter()
            .any(|x| x["grupo"] == "scripts" && x["acao"] == "chaves" && x["resultado"] == "ok")
    );
    assert!(
        !regs
            .iter()
            .any(|x| x.to_string().contains("ghp-valor-de-teste-6135"))
    );

    // 5) Repetir: mesmo resultado, sem nova gravação nem prova.
    let r = operar(&amb, &chaves(&["--chaves", "GH_TOKEN,GH_TOKEN"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], false, "{r}");
    assert_eq!(r["resultado"]["sha256"], h1.as_str(), "{r}");
    assert_eq!(script_gravado(&amb, id).await, depois_1);
    assert_eq!(provas_do_operador(&amb).await, 2);
}

/// `scripts chaves` em rotina de agente: com `gate_cmd`, grava as chaves no gate e
/// reaprova com as ações da rotina (`agenda.rotina.gate.editar` e `agenda.rotina.aprovar`), e o
/// selo passa na verificação do executor; sem `gate_cmd`, recusa com código próprio sem gravar.
#[tokio::test]
async fn scripts_chaves_rotina_com_gate_grava_e_sem_gate_recusa() {
    let amb = ambiente().await;
    let depois = util::agora_unix() + 10;
    chave_no_cofre(&amb, ADM, "PAINEL_LEITURA_CLIENT_ID", "id-de-teste-6144").await;
    chave_no_cofre(
        &amb,
        ADM,
        "PAINEL_LEITURA_CLIENT_SECRET",
        "segredo-de-teste-6144",
    )
    .await;
    let lista = "PAINEL_LEITURA_CLIENT_ID,PAINEL_LEITURA_CLIENT_SECRET";
    let nomes = json!(["PAINEL_LEITURA_CLIENT_ID", "PAINEL_LEITURA_CLIENT_SECRET"]);
    let desafios = |acao: &'static str| {
        let pool = amb.srv.banco.pool_nucleo().clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM auth_desafios WHERE acao_codigo = ?1",
            )
            .bind(acao)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // Rotina sem gate_cmd: não há comando que receba chaves.
    let sem_gate = "rotina-op-ch03";
    semear_importado(&amb, sem_gate, "rotina_agente", 0, false, Some(depois)).await;
    for extra in [&["--ensaiar"][..], &[][..]] {
        let mut v = vec!["--item", sem_gate, "--chaves", lista];
        v.extend_from_slice(extra);
        let r = operar(&amb, &opcoes(&amb, &["scripts", "chaves"], ADM, &v)).await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["erro"]["codigo"], "rotina.sem_gate_cmd", "{r}");
    }
    let linhas: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agenda_scripts WHERE item_id = ?1")
        .bind(sem_gate)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(linhas, 0);
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Rotina com gate_cmd: ensaio não grava; o real grava e reaprova com as ações da rotina.
    let id = "rotina-op-ch04";
    let h0 = semear_importado(&amb, id, "rotina_agente", 0, true, Some(depois)).await;
    let antes = script_gravado(&amb, id).await;
    let chaves = |extra: &[&str]| {
        let mut v = vec!["--item", id, "--chaves", lista];
        v.extend_from_slice(extra);
        opcoes(&amb, &["scripts", "chaves"], ADM, &v)
    };
    let r = operar(&amb, &chaves(&["--ensaiar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(r["resultado"]["tipo"], "rotina_agente", "{r}");
    assert_eq!(r["resultado"]["chaves_depois"], nomes, "{r}");
    assert_eq!(script_gravado(&amb, id).await, antes);
    assert_eq!(provas_do_operador(&amb).await, 0);

    let r = operar(&amb, &chaves(&[])).await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["muda"], true, "{r}");
    assert_eq!(res["tipo"], "rotina_agente", "{r}");
    assert_eq!(res["sha256_antes"], h0.as_str(), "{r}");
    let h1 = res["sha256"].as_str().unwrap().to_owned();
    assert_ne!(h1, h0, "chaves_refs entram no hash do gate");
    let gravado = script_gravado(&amb, id).await;
    assert_eq!(
        gravado.0,
        r#"["PAINEL_LEITURA_CLIENT_ID","PAINEL_LEITURA_CLIENT_SECRET"]"#
    );
    assert_eq!(gravado.1, "aprovado");
    assert_eq!(gravado.2, h1);
    assert_eq!(provas_do_operador(&amb).await, 2);
    assert_eq!(desafios("agenda.rotina.gate.editar").await, 1);
    assert_eq!(desafios("agenda.rotina.aprovar").await, 1);
    assert_eq!(desafios("agenda.script.editar").await, 0);
    assert_eq!(desafios("agenda.script.aprovar").await, 0);
    let nucleo = amb.srv.nucleo().unwrap().clone();
    let verificado = nucleo
        .c6
        .verificar_script_para_execucao(id, &nucleo.chave_aprovacao)
        .await;
    assert!(verificado.is_ok(), "selo do gate reaprovado");

    // Repetir não grava nem gera prova.
    let r = operar(&amb, &chaves(&[])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], false, "{r}");
    assert_eq!(script_gravado(&amb, id).await, gravado);
    assert_eq!(provas_do_operador(&amb).await, 2);
}

async fn env_gravado(amb: &Ambiente, id: &str) -> (String, String, String) {
    sqlx::query_as(
        "SELECT env_nao_secreto_json, estado_aprovacao, hash_exec_sha256 \
           FROM agenda_scripts WHERE item_id = ?1",
    )
    .bind(id)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// `scripts env`: grava `env_nao_secreto` e reaprova pelo caminho do `scripts chaves`;
/// nome ou valor com cara de segredo dá `409 script.env_parece_segredo` sem gravar e sem o valor
/// na resposta nem na auditoria; nome reservado, repetido ou acima do teto é recusado; `--remover`
/// tira; repetir não grava de novo.
#[tokio::test]
async fn scripts_env_grava_reaprova_e_recusa_segredo() {
    let amb = ambiente().await;
    let depois = util::agora_unix() + 10;
    let id = "script-op-env01";
    let h0 = semear_importado(&amb, id, "script", 0, true, Some(depois)).await;
    let antes = env_gravado(&amb, id).await;
    assert_eq!(antes.0, "{}");
    let env = |extra: &[&str]| {
        let mut v = vec!["--item", id];
        v.extend_from_slice(extra);
        opcoes(&amb, &["scripts", "env"], ADM, &v)
    };

    // Ensaio: diz o que faria (só nomes), sem gravar nem gerar prova.
    let r = operar(&amb, &env(&["--env", "MODO=leitura", "--ensaiar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], true, "{r}");
    assert_eq!(r["resultado"]["env_depois"], json!(["MODO"]), "{r}");
    assert_eq!(env_gravado(&amb, id).await, antes);
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Cara de segredo, pelo nome ou pelo valor (o redator do C6): 409, nada grava, sem o valor.
    let valor_chave = "sk-proj-abcdefghijklmnopqrstuv6231";
    let valor_url = "https://usuario:senha6231xyz@exemplo.com/caminho";
    for (lista, pelo, valor) in [
        ("GH_TOKEN=abc".to_owned(), "nome", "abc"),
        ("API_KEY=qualquer".to_owned(), "nome", "qualquer"),
        ("DB_PASSWORD=x1".to_owned(), "nome", "x1"),
        ("SENHA_PAINEL=y2".to_owned(), "nome", "y2"),
        (
            format!("MODO=ok,CONFIG_X={valor_chave}"),
            "valor",
            valor_chave,
        ),
        (format!("ORIGEM={valor_url}"), "valor", valor_url),
    ] {
        for ensaio in [false, true] {
            let mut extra = vec!["--env", lista.as_str()];
            if ensaio {
                extra.push("--ensaiar");
            }
            let r = operar(&amb, &env(&extra)).await;
            assert_eq!(r["ok"], false, "{lista}: {r}");
            assert_eq!(r["status"], 409, "{r}");
            assert_eq!(r["erro"]["codigo"], "script.env_parece_segredo", "{r}");
            assert_eq!(r["erro"]["detalhes"]["pelo"], pelo, "{r}");
            assert!(
                r["erro"]["mensagem"]
                    .as_str()
                    .unwrap()
                    .contains("scripts chaves"),
                "{r}"
            );
            if pelo == "valor" {
                assert!(!r.to_string().contains(valor), "valor na resposta: {r}");
            }
        }
    }
    // Nome reservado, inválido, repetido, nos dois lados, ou sem nada: 400.
    for extra in [
        &["--env", "NUCLEO_DADOS_DIR=/tmp"][..],
        &["--env", "ORQ_RUNTIME=corppane"][..],
        &["--env", "PATH=/bin"][..],
        &["--env", "minusculo=1"][..],
        &["--env", "A=1,A=2"][..],
        &["--env", "A=1", "--remover", "A"][..],
        &["--remover", "nao valido"][..],
        &[][..],
    ] {
        let r = operar(&amb, &env(extra)).await;
        assert_eq!(r["ok"], false, "{extra:?}: {r}");
        assert_eq!(r["status"], 400, "{extra:?}: {r}");
    }
    // Teto de entradas por pedido (32) e de tamanho do valor (8 KiB, o do C6).
    let muitas = (0..33)
        .map(|i| format!("V{i}=1"))
        .collect::<Vec<_>>()
        .join(",");
    let r = operar(&amb, &env(&["--env", &muitas])).await;
    assert_eq!(r["status"], 400, "{r}");
    let grande = format!("GRANDE={}", "a".repeat(8 * 1024 + 1));
    let r = operar(&amb, &env(&["--env", &grande])).await;
    assert_eq!(r["status"], 400, "{r}");
    assert_eq!(env_gravado(&amb, id).await, antes);
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Grava: a vírgula sem `NOME=` depois fica no valor; reaprova com selo novo.
    let r = operar(&amb, &env(&["--env", "MODO=leitura,LISTA=a,b,c"])).await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["muda"], true, "{r}");
    assert_eq!(res["env_antes"], json!([]), "{r}");
    assert_eq!(res["env_depois"], json!(["LISTA", "MODO"]), "{r}");
    assert_eq!(res["sha256_antes"], h0.as_str(), "{r}");
    let h1 = res["sha256"].as_str().unwrap().to_owned();
    assert_ne!(h1, h0, "env_nao_secreto entra no hash");
    let g1 = env_gravado(&amb, id).await;
    let mapa: Value = serde_json::from_str(&g1.0).unwrap();
    assert_eq!(mapa, json!({ "LISTA": "a,b,c", "MODO": "leitura" }));
    assert_eq!(g1.1, "aprovado");
    assert_eq!(g1.2, h1);
    assert_eq!(provas_do_operador(&amb).await, 2);
    let nucleo = amb.srv.nucleo().unwrap().clone();
    assert!(
        nucleo
            .c6
            .verificar_script_para_execucao(id, &nucleo.chave_aprovacao)
            .await
            .is_ok(),
        "selo do script reaprovado"
    );

    // Repetir o mesmo mapa não grava nem gera prova.
    let r = operar(&amb, &env(&["--env", "MODO=leitura"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], false, "{r}");
    assert_eq!(env_gravado(&amb, id).await, g1);
    assert_eq!(provas_do_operador(&amb).await, 2);

    // `--remover` tira (e troca junto); reaprova de novo.
    let r = operar(&amb, &env(&["--remover", "LISTA", "--env", "MODO=escrita"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["env_depois"], json!(["MODO"]), "{r}");
    let g2 = env_gravado(&amb, id).await;
    let mapa: Value = serde_json::from_str(&g2.0).unwrap();
    assert_eq!(mapa, json!({ "MODO": "escrita" }));
    assert_eq!(g2.1, "aprovado");
    assert_eq!(provas_do_operador(&amb).await, 4);

    // Rotina sem gate_cmd: recusa própria; item de outra pessoa: 403.
    let sem_gate = "rotina-op-env02";
    semear_importado(&amb, sem_gate, "rotina_agente", 0, false, Some(depois)).await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "env"],
            ADM,
            &["--item", sem_gate, "--env", "MODO=1"],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "rotina.sem_gate_cmd", "{r}");
    let alheio = "script-op-env03";
    semear_importado(&amb, alheio, "script", 0, true, Some(depois)).await;
    sqlx::query("UPDATE agenda_itens SET pessoa = 'ana@exemplo.com' WHERE id = ?1")
        .bind(alheio)
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "env"],
            ADM,
            &["--item", alheio, "--env", "MODO=1"],
        ),
    )
    .await;
    assert_eq!(r["status"], 403, "{r}");

    // A auditoria do operador guarda só os nomes do `--env`, nunca valor (nem o recusado).
    let regs = serde_json::to_string(&registros_operador(&amb.srv).await).unwrap();
    assert!(regs.contains("\"acao\":\"env\""), "{regs}");
    for v in [valor_chave, valor_url, "leitura", "escrita"] {
        assert!(!regs.contains(v), "{v} na auditoria");
    }
}

/// Regressão (01/01/2027, incidente `so-melhores-tech` / `so-publicados-indice`):
/// `scripts env`, `scripts chaves` e `scripts aprovar` nunca podem religar um item pausado
/// manualmente (`agenda_itens.ligada = 0, suspensa_por = 'manual'`), seja vinculado a `rotinas_so`
/// com `rotinas_so.ligada = 0` ou script autônomo (`rotina_so_id IS NULL`).
#[tokio::test]
async fn scripts_env_chaves_e_aprovar_preservam_item_pausado_manualmente() {
    let amb = ambiente().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora_s = util::agora_unix();
    let depois = agora_s + 10;
    chave_no_cofre(&amb, ADM, "GH_TOKEN", "ghp-pausa-teste-0101").await;

    // 1) Item vinculado a `rotinas_so` pausada (`rotinas_so.ligada = 0`, `agenda_itens.ligada = 0`,
    //    `suspensa_por = 'manual'`, já aprovado antes da pausa): reproduz o lote `CORPPANE_AREA_V2`.
    let id_rso = "migrs_pausa_rso_01";
    let _ = semear_importado(&amb, id_rso, "script", 1, true, Some(depois)).await;
    let r = operar(
        &amb,
        &opcoes(&amb, &["scripts", "aprovar"], ADM, &["--item", id_rso]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");

    let rso_id: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, ligada, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'so-melhores-tech-teste', 'Melhores Tech', 'teste', '7 12 * * *', 1, 'trabalho', ?2, ?2) \
         RETURNING id",
    )
    .bind(ADM)
    .bind(agora_s * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE agenda_itens SET dono_motor = 'novo', rotina_so_id = ?1 WHERE id = ?2",
    )
    .bind(rso_id)
    .bind(id_rso)
    .execute(pool)
    .await
    .unwrap();

    // Pausa manual via `pausar_ou_ligar_item(false)` (mesmo caminho da dúvida #103555 / tela).
    let nucleo = amb.srv.nucleo().unwrap().clone();
    let it_antes = nucleo.c6.obter_item(id_rso).await.unwrap().unwrap();
    let (_, mudou) = nucleo
        .c6
        .pausar_ou_ligar_item(
            id_rso,
            &it_antes.etag,
            false,
            ADM,
            "agenda",
            "",
            agora_s + 1,
        )
        .await
        .unwrap();
    assert!(mudou);
    assert_eq!(estado_c6(pool, id_rso, rso_id).await, (0, "manual".to_owned(), 0, 0));

    // Adiciona e remove `CORPPANE_AREA_V2` via `scripts env`: selo atualiza, pausa permanece intacta.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "env"],
            ADM,
            &["--item", id_rso, "--env", "CORPPANE_AREA_V2=1"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_aprov(&amb, id_rso).await.0, "aprovado");
    assert_eq!(
        estado_c6(pool, id_rso, rso_id).await,
        (0, "manual".to_owned(), 0, 0),
        "scripts env (--env) não pode religar rotina pausada"
    );

    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "env"],
            ADM,
            &["--item", id_rso, "--remover", "CORPPANE_AREA_V2"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_aprov(&amb, id_rso).await.0, "aprovado");
    assert_eq!(
        estado_c6(pool, id_rso, rso_id).await,
        (0, "manual".to_owned(), 0, 0),
        "scripts env (--remover) não pode religar rotina pausada"
    );

    // `scripts chaves` no mesmo item pausado também preserva pausa.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "chaves"],
            ADM,
            &["--item", id_rso, "--chaves", "GH_TOKEN"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_aprov(&amb, id_rso).await.0, "aprovado");
    assert_eq!(
        estado_c6(pool, id_rso, rso_id).await,
        (0, "manual".to_owned(), 0, 0),
        "scripts chaves não pode religar rotina pausada"
    );

    // 2) Script autônomo (`rotina_so_id IS NULL`) pausado manualmente via `pausar_ou_ligar_item`:
    //    `scripts env` e `scripts chaves` mantêm `ligada = 0, suspensa_por = 'manual'`.
    let id_solo = "migrs_pausa_solo_02";
    let _ = semear_importado(&amb, id_solo, "script", 1, true, Some(depois)).await;
    let it_solo = nucleo.c6.obter_item(id_solo).await.unwrap().unwrap();
    let _ = nucleo
        .c6
        .pausar_ou_ligar_item(
            id_solo,
            &it_solo.etag,
            false,
            ADM,
            "agenda",
            "",
            agora_s + 2,
        )
        .await
        .unwrap();
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "env"],
            ADM,
            &["--item", id_solo, "--env", "MODO=teste"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let (lig_solo, susp_solo): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(id_solo)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!((lig_solo, susp_solo.as_str()), (0, "manual"));

    // 3) `scripts aprovar` em item importado já pausado manualmente (`pendente_n3` + `manual`):
    //    aprova o selo sem religar o item.
    let id_ap = "migrs_pausa_aprov_03";
    let _ = semear_importado(&amb, id_ap, "script", 1, true, Some(depois)).await;
    let it_ap = nucleo.c6.obter_item(id_ap).await.unwrap().unwrap();
    let _ = nucleo
        .c6
        .pausar_ou_ligar_item(
            id_ap,
            &it_ap.etag,
            false,
            ADM,
            "agenda",
            "",
            agora_s + 3,
        )
        .await
        .unwrap();
    let r = operar(
        &amb,
        &opcoes(&amb, &["scripts", "aprovar"], ADM, &["--item", id_ap]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_aprov(&amb, id_ap).await.0, "aprovado");
    let (lig_ap, susp_ap): (i64, String) =
        sqlx::query_as("SELECT ligada, suspensa_por FROM agenda_itens WHERE id = ?1")
            .bind(id_ap)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!((lig_ap, susp_ap.as_str()), (0, "manual"));
}

/// Cofre local (`local_hkdf`) do escopo, como a tela cria.
async fn cofre_local(amb: &Ambiente, dono: &str, escopo_time: bool) -> String {
    use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
    use nucleo_arquivos_eventos::c5::repositorio::{
        EscopoCofreC5, PedidoCriarCofre, ProvedorCofre,
    };
    let nucleo = amb.srv.nucleo().unwrap().clone();
    nucleo
        .c5
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            dono,
            true,
            &nucleo.cofre,
            &PedidoCriarCofre {
                nome: if escopo_time {
                    "time-local"
                } else {
                    "pessoal-local"
                }
                .to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: if escopo_time {
                    EscopoCofreC5::Time
                } else {
                    EscopoCofreC5::Pessoal
                },
                prioridade: 10,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            util::agora_unix(),
        )
        .await
        .expect("criar cofre local")
        .id
}

/// O `servico operar cofre gravar` inteiro, como roda no terminal: argumentos, valor pela
/// entrada padrão e o texto que iria para stdout (`Ok`) ou stderr (`Err`). Roda numa thread
/// própria porque o cliente sobe o seu runtime.
fn cofre_cli(amb: &Ambiente, campos: &[&str], entrada: &str) -> Result<(String, bool), String> {
    let s = amb.soquete.to_str().unwrap().to_owned();
    let mut a: Vec<String> = [
        "cofre",
        "gravar",
        "--soquete",
        &s,
        "--pessoa",
        ADM,
        "--json",
    ]
    .iter()
    .map(|x| (*x).to_owned())
    .collect();
    a.extend(campos.iter().map(|x| (*x).to_owned()));
    let entrada = entrada.as_bytes().to_vec();
    std::thread::spawn(move || cli::cli_operar_com_entrada(&a, &mut std::io::Cursor::new(entrada)))
        .join()
        .unwrap()
}

async fn valor_resolvido(amb: &Ambiente, dono: &str, nome: &str) -> Option<String> {
    use nucleo_arquivos_eventos::c5::PapelConta;
    use nucleo_arquivos_eventos::c5::arquivos_e_previas::EscopoAcessoConta;
    let nucleo = amb.srv.nucleo().unwrap().clone();
    nucleo
        .c5
        .resolver_chave_por_nome(
            dono,
            PapelConta::Administrador,
            EscopoAcessoConta::Completo,
            &nucleo.cofre,
            nome,
            util::agora_unix(),
        )
        .await
        .ok()
        .map(|r| r.valor_aberto.to_string())
}

/// `cofre gravar`: o valor só entra pela entrada padrão (`--valor` é recusado no
/// cliente); grava no cofre local do escopo pelo repositório da tela, com prova Nível 3 do
/// operador; sem `--substituir`, nome existente dá 409; com ela, troca o valor e a versão; a
/// saída leva só nome, escopo e versão; o valor não aparece no stdout, no stderr, em nenhuma
/// tabela dos dois bancos, em nenhum arquivo da pasta de dados, no log nem na auditoria.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cofre_gravar_valor_so_pela_entrada_e_em_lugar_nenhum() {
    let amb = ambiente().await;
    let v1 = "valor-do-cofre-6231-primeiro-Q7x";
    let v2 = "valor-do-cofre-6231-segundo-Z9k";
    let v3 = "valor-do-cofre-6231-time-W4m";

    // `--valor` não existe: o segredo nunca vai em argumento.
    let e = cli::parsear_args(&args(&[
        "cofre",
        "gravar",
        "--soquete",
        "/x",
        "--pessoa",
        ADM,
        "--nome",
        "X_Y",
        "--escopo",
        "pessoal",
        "--valor",
        v1,
    ]))
    .unwrap_err();
    assert!(e.contains("entrada padrão"), "{e}");
    assert!(!e.contains(v1));

    // Entrada vazia: recusa no cliente, sem falar com o servidor.
    let e = cofre_cli(&amb, &["--nome", "PAINEL_X", "--escopo", "pessoal"], "\n").unwrap_err();
    assert!(e.contains("entrada padrão"), "{e}");

    // Sem cofre local do escopo: 409 próprio, nada gravado.
    let (saida, ok) = cofre_cli(&amb, &["--nome", "PAINEL_X", "--escopo", "pessoal"], v1).unwrap();
    assert!(!ok, "{saida}");
    assert!(saida.contains("cofre.sem_cofre_local"), "{saida}");
    assert!(!saida.contains(v1));
    let cofre_pessoal = cofre_local(&amb, ADM, false).await;
    let cofre_time = cofre_local(&amb, ADM, true).await;

    // Nome fora do padrão do C5 e escopo fora de pessoal|time: 400.
    for campos in [
        &["--nome", "minusculo", "--escopo", "pessoal"][..],
        &["--nome", "PAINEL_X", "--escopo", "restrito"][..],
    ] {
        let (saida, ok) = cofre_cli(&amb, campos, v1).unwrap();
        assert!(!ok, "{saida}");
        assert!(saida.contains("\"status\": 400"), "{saida}");
        assert!(!saida.contains(v1));
    }

    // Ensaio: diz o que faria, sem gravar nem gerar prova.
    let (saida, ok) = cofre_cli(
        &amb,
        &["--nome", "PAINEL_X", "--escopo", "pessoal", "--ensaiar"],
        v1,
    )
    .unwrap();
    assert!(ok, "{saida}");
    assert!(saida.contains("criaria"), "{saida}");
    assert!(!saida.contains(v1));
    assert_eq!(provas_do_operador(&amb).await, 0);
    assert_eq!(valor_resolvido(&amb, ADM, "PAINEL_X").await, None);

    // Grava (com quebra de linha final, como `echo` manda): saída só nome, escopo e versão.
    let (saida, ok) = cofre_cli(
        &amb,
        &["--nome", "PAINEL_X", "--escopo", "pessoal"],
        &format!("{v1}\n"),
    )
    .unwrap();
    assert!(ok, "{saida}");
    assert!(!saida.contains(v1), "valor no stdout: {saida}");
    let r: Value = serde_json::from_str(&saida).unwrap();
    let res = &r["resultado"];
    let mut campos: Vec<&str> = res
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    campos.sort_unstable();
    assert_eq!(campos, ["acao", "escopo", "nome", "ok", "versao"], "{r}");
    assert_eq!(res["nome"], "PAINEL_X");
    assert_eq!(res["escopo"], "pessoal");
    assert_eq!(res["acao"], "criada");
    let versao1 = res["versao"].as_str().unwrap().to_owned();
    assert_eq!(
        valor_resolvido(&amb, ADM, "PAINEL_X").await.as_deref(),
        Some(v1)
    );
    assert_eq!(provas_do_operador(&amb).await, 1);
    let (cofre_gravado,): (String,) = sqlx::query_as(
        "SELECT cofre_id FROM chaves_cofre WHERE nome = 'PAINEL_X' AND escopo = 'pessoal'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(cofre_gravado, cofre_pessoal);

    // De novo sem `--substituir`: 409, o valor antigo fica.
    let (saida, ok) = cofre_cli(&amb, &["--nome", "PAINEL_X", "--escopo", "pessoal"], v2).unwrap();
    assert!(!ok, "{saida}");
    assert!(saida.contains("chave.ja_existe"), "{saida}");
    assert!(!saida.contains(v2));
    assert_eq!(
        valor_resolvido(&amb, ADM, "PAINEL_X").await.as_deref(),
        Some(v1)
    );

    // Com `--substituir`: troca o valor e a versão.
    let (saida, ok) = cofre_cli(
        &amb,
        &["--nome", "PAINEL_X", "--escopo", "pessoal", "--substituir"],
        v2,
    )
    .unwrap();
    assert!(ok, "{saida}");
    assert!(!saida.contains(v2));
    let r: Value = serde_json::from_str(&saida).unwrap();
    assert_eq!(r["resultado"]["acao"], "substituida", "{r}");
    assert_ne!(r["resultado"]["versao"], versao1.as_str(), "{r}");
    assert_eq!(
        valor_resolvido(&amb, ADM, "PAINEL_X").await.as_deref(),
        Some(v2)
    );
    assert_eq!(provas_do_operador(&amb).await, 2);

    // Escopo time: vai para o cofre do time.
    let (saida, ok) = cofre_cli(&amb, &["--nome", "TIME_X", "--escopo", "time"], v3).unwrap();
    assert!(ok, "{saida}");
    assert!(!saida.contains(v3));
    let (cofre_gravado, dono): (String, String) =
        sqlx::query_as("SELECT cofre_id, dono_ou_app_id FROM chaves_cofre WHERE nome = 'TIME_X'")
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(
        (cofre_gravado.as_str(), dono.as_str()),
        (cofre_time.as_str(), "_")
    );
    assert_eq!(
        valor_resolvido(&amb, ADM, "TIME_X").await.as_deref(),
        Some(v3)
    );

    // Em lugar nenhum: tabelas dos dois bancos (cifrado não casa), arquivos da pasta de dados,
    // log capturado e auditoria do operador. Controle positivo: a varredura acha o nome.
    let regs = serde_json::to_string(&registros_operador(&amb.srv).await).unwrap();
    assert!(regs.contains("\"acao\":\"gravar\""), "{regs}");
    assert!(regs.contains("<omitido>"), "{regs}");
    for v in [v1, v2, v3] {
        assert_eq!(
            achar_em_todas_as_tabelas(amb.srv.banco.pool_nucleo(), v).await,
            Vec::<String>::new()
        );
        assert_eq!(
            achar_em_todas_as_tabelas(amb.srv.banco.pool_eventos(), v).await,
            Vec::<String>::new()
        );
        assert_eq!(
            achar_em_arquivos(amb._dir.path(), v.as_bytes()),
            Vec::<String>::new()
        );
        let log = serde_json::to_string(&*amb.log.lock().unwrap()).unwrap();
        assert!(!log.contains(v));
        assert!(!regs.contains(v));
    }
    assert!(
        !achar_em_todas_as_tabelas(amb.srv.banco.pool_nucleo(), "PAINEL_X")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn lote_virar_pelo_mesmo_caminho_do_botao() {
    let amb = ambiente_com(true).await;
    let depois = util::agora_unix() + 10;
    semear_importado(
        &amb,
        "rotina-op-0101",
        "rotina_agente",
        2,
        false,
        Some(depois),
    )
    .await;
    semear_importado(&amb, "script-op-0102", "script", 2, true, Some(depois)).await;
    // De outro lote: não entra.
    semear_importado(
        &amb,
        "rotina-op-0103",
        "rotina_agente",
        3,
        false,
        Some(depois),
    )
    .await;

    // Ensaio: os itens do lote no motor antigo e o script ainda sem aprovação.
    let r = operar(
        &amb,
        &opcoes(&amb, &["lote", "virar"], ADM, &["--lote", "2", "--ensaiar"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["itens"].as_array().unwrap().len(), 2, "{res}");
    assert_eq!(res["scripts_sem_aprovacao"][0]["item_id"], "script-op-0102");
    assert_eq!(dono_motor(&amb, "rotina-op-0101").await, "antigo");

    // Script sem aprovação: recusa sem virar nada e sem gerar prova.
    let r = operar(
        &amb,
        &opcoes(&amb, &["lote", "virar"], ADM, &["--lote", "2"]),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "agenda.scripts_sem_aprovacao");
    assert_eq!(dono_motor(&amb, "rotina-op-0101").await, "antigo");
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Aprova o script do lote e vira: os dois do lote 2 vão para o motor novo, o do 3 fica.
    let r = operar(
        &amb,
        &opcoes(&amb, &["scripts", "aprovar"], ADM, &["--lote", "2"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let r = operar(
        &amb,
        &opcoes(&amb, &["lote", "virar"], ADM, &["--lote", "2"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["trocados"], 2);
    assert_eq!(dono_motor(&amb, "rotina-op-0101").await, "novo");
    assert_eq!(dono_motor(&amb, "script-op-0102").await, "novo");
    assert_eq!(dono_motor(&amb, "rotina-op-0103").await, "antigo");
    // Uma prova para o script, uma para a virada.
    assert_eq!(provas_do_operador(&amb).await, 2);
    let virada: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_desafios \
          WHERE acao_codigo = 'agenda.dono_lote' AND estado = 'consumido' AND pessoa = ?1",
    )
    .bind(ADM)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(virada, 1);

    // Pessoa que não é administradora: recusada.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["lote", "virar"],
            "ana@exemplo.com",
            &["--lote", "3"],
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "operador.pessoa_nao_administradora");
    assert_eq!(dono_motor(&amb, "rotina-op-0103").await, "antigo");
}

///  (Leo): `lote virar --item` vira só os ids dados, com a prova só sobre eles; id fora
/// do lote ou que já não está no antigo recusa o pedido inteiro, sem virar nada nem gerar prova.
#[tokio::test]
async fn lote_virar_so_os_itens_dados_6373() {
    let amb = ambiente_com(true).await;
    let depois = util::agora_unix() + 10;
    for id in ["rotina-op-0301", "rotina-op-0302", "rotina-op-0303"] {
        semear_importado(&amb, id, "rotina_agente", 3, false, Some(depois)).await;
    }
    semear_importado(
        &amb,
        "rotina-op-0201",
        "rotina_agente",
        2,
        false,
        Some(depois),
    )
    .await;
    let virar = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut a = vec!["--lote", "3"];
        a.extend_from_slice(extra);
        a
    };

    // Id de outro lote: recusa tudo, nada vira e nenhuma prova é gerada.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["lote", "virar"],
            ADM,
            &virar(&["--item", "rotina-op-0301,rotina-op-0201"]),
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "agenda.item_fora_do_lote", "{r}");
    assert_eq!(dono_motor(&amb, "rotina-op-0301").await, "antigo");
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Lista vazia ou id fora do formato: recusa na entrada.
    for ruim in [",", "rotina op"] {
        let r = operar(
            &amb,
            &opcoes(&amb, &["lote", "virar"], ADM, &virar(&["--item", ruim])),
        )
        .await;
        assert_eq!(r["ok"], false, "{ruim}: {r}");
    }

    // Ensaio: só o escolhido, repetido conta uma vez.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["lote", "virar"],
            ADM,
            &virar(&["--item", "rotina-op-0302, rotina-op-0302", "--ensaiar"]),
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let res = &r["resultado"];
    assert_eq!(res["itens"].as_array().map(Vec::len), Some(1), "{res}");
    assert_eq!(res["itens"][0]["item_id"], "rotina-op-0302");
    assert_eq!(res["so_itens"][0], "rotina-op-0302");
    assert_eq!(dono_motor(&amb, "rotina-op-0302").await, "antigo");

    // Vira os dois dados; o terceiro do lote fica no antigo. Uma prova só, sobre os dois.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["lote", "virar"],
            ADM,
            &virar(&["--item", "rotina-op-0301,rotina-op-0302"]),
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["trocados"], 2, "{r}");
    assert_eq!(dono_motor(&amb, "rotina-op-0301").await, "novo");
    assert_eq!(dono_motor(&amb, "rotina-op-0302").await, "novo");
    assert_eq!(dono_motor(&amb, "rotina-op-0303").await, "antigo");
    assert_eq!(dono_motor(&amb, "rotina-op-0201").await, "antigo");
    assert_eq!(provas_do_operador(&amb).await, 1);

    // Já no novo: recusa com o dono atual, sem nova prova; o do lote que sobrou segue no antigo.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["lote", "virar"],
            ADM,
            &virar(&["--item", "rotina-op-0301,rotina-op-0303"]),
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "agenda.item_fora_do_antigo", "{r}");
    assert_eq!(dono_motor(&amb, "rotina-op-0303").await, "antigo");
    assert_eq!(provas_do_operador(&amb).await, 1);
}

async fn linha_provedor(amb: &Ambiente) -> Option<(String, Option<i64>)> {
    sqlx::query_as(
        "SELECT estado, prova_ok_em FROM agentes_provedores_nos \
          WHERE no_id = 'no-adm' AND provedor = 'claude'",
    )
    .fetch_optional(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

async fn sem_linha_do_provedor(amb: &Ambiente) {
    sqlx::query(
        "DELETE FROM agentes_provedores_nos WHERE no_id = 'no-adm' AND provedor = 'claude'",
    )
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

const PROVAR: &[&str] = &["--provedor", "claude", "--no", "no-adm"];

/// `provedor provar`: ensaio não grava em `agentes_provedores_nos`; prova aprovada grava `ligado` +
/// `prova_ok_em`, audita `prova_isolamento` e permite importar conta por assinatura.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provedor_provar_aprovada_destrava_e_ensaio_nao_grava() {
    let amb = ambiente().await;
    sem_linha_do_provedor(&amb).await;

    let r = operar(&amb, &{
        let mut c = PROVAR.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["provedor", "provar"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true);
    assert_eq!(r["resultado"]["aprovada"], true);
    assert!(linha_provedor(&amb).await.is_none(), "ensaio não grava");
    {
        let log = amb.log.lock().unwrap();
        let ult = log.last().unwrap();
        assert_eq!(ult["nome"], "perfil.conferir");
        assert_eq!(ult["dados"]["prova_isolamento"], true);
        assert_eq!(ult["dados"]["agente"], "claude");
    }

    let r = operar(
        &amb,
        &opcoes(&amb, &["provedor", "provar"], "adm@exemplo.com", PROVAR),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["aprovada"], true);
    let (estado, prova) = linha_provedor(&amb).await.expect("linha gravada");
    assert_eq!(estado, "ligado");
    assert!(prova.is_some());
    // A auditoria de agentes mora no banco de eventos.
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agentes_contas_auditoria WHERE acao = 'prova_isolamento' \
          AND resultado = 'ok' AND detalhe LIKE '%operador_local%'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 1);

    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", IMPORTAR),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
}

/// : prova reprovada desliga o provedor no nó e a importação segue recusada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provedor_provar_reprovada_nao_destrava() {
    let amb = ambiente().await;
    sem_linha_do_provedor(&amb).await;
    amb.reprovar.store(true, Ordering::SeqCst);

    let r = operar(
        &amb,
        &opcoes(&amb, &["provedor", "provar"], "adm@exemplo.com", PROVAR),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["aprovada"], false);
    assert_eq!(r["resultado"]["isolamento"], "reprovado");
    let (estado, prova) = linha_provedor(&amb).await.expect("linha gravada");
    assert_eq!(estado, "desligado");
    assert!(prova.is_none());

    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", IMPORTAR),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    // Linha `desligado` no nó: a importação recusa antes do catálogo, com o motivo da prova.
    assert_eq!(r["erro"]["codigo"], "provedor.desligado_no_no", "{r}");
    assert_eq!(
        r["erro"]["detalhes"]["motivo"], "isolamento_reprovado",
        "{r}"
    );
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM agentes_contas WHERE tipo <> 'sem_conta'"
        )
        .await,
        0
    );
}

/// Detalhes da auditoria de agentes com a ação e o detalhe começando por `prefixo` (a lista de
/// ações da tabela é fechada: o que é do operador se distingue pelo detalhe).
async fn detalhe_auditoria(amb: &Ambiente, acao: &str, prefixo: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT detalhe FROM agentes_contas_auditoria \
          WHERE acao = ?1 AND substr(detalhe, 1, length(?2)) = ?2 ORDER BY id",
    )
    .bind(acao)
    .bind(prefixo)
    .fetch_all(amb.srv.banco.pool_eventos())
    .await
    .unwrap()
}

///  item 3: `conta pausar|ligar|remover` pelo miolo das rotas, auditado com operador_local.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conta_pausar_ligar_e_remover_pelo_operador() {
    let amb = ambiente().await;
    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", IMPORTAR),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let conta_id = r["resultado"]["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let pausada = |amb: &Ambiente| {
        let pool = amb.srv.banco.pool_nucleo().clone();
        let id = conta_id.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT pausada FROM agentes_contas WHERE conta_id = ?1")
                .bind(id)
                .fetch_optional(&pool)
                .await
                .unwrap()
        }
    };
    let conta = ["--conta", conta_id.as_str()];

    let r = operar(&amb, &{
        let mut c = conta.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["conta", "pausar"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(pausada(&amb).await, Some(0), "ensaio não pausa");

    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "pausar"], "adm@exemplo.com", &conta),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(pausada(&amb).await, Some(1));
    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "ligar"], "adm@exemplo.com", &conta),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(pausada(&amb).await, Some(0));
    let det = detalhe_auditoria(&amb, "conta_pausada", "").await;
    assert_eq!(det, ["origem=operador_local pausada"]);
    assert_eq!(
        detalhe_auditoria(&amb, "conta_ativada", "").await,
        ["origem=operador_local ativada"]
    );

    // Conta de outra pessoa: 404, sem oráculo.
    let r = operar(&amb, &opcoes(&amb, &["conta", "pausar"], "adm", &conta)).await;
    assert_eq!(r["erro"]["codigo"], "conta.nao_encontrada", "{r}");

    let r = operar(&amb, &{
        let mut c = conta.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["conta", "remover"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert!(pausada(&amb).await.is_some(), "ensaio não remove");

    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "remover"], "adm@exemplo.com", &conta),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let ciclo: Option<String> =
        sqlx::query_scalar("SELECT ciclo FROM agentes_contas WHERE conta_id = ?1")
            .bind(&conta_id)
            .fetch_optional(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    assert!(
        ciclo.is_none() || ciclo.as_deref() == Some("removendo"),
        "{ciclo:?}"
    );
    assert_eq!(
        detalhe_auditoria(&amb, "conta_removida", "origem=").await,
        ["origem=operador_local remocao_pedida"]
    );
}

///  item 2: ensaio que não consegue tirar o perfil temporário falha alto e diz como limpar;
/// `perfil remover` tira o órfão e recusa perfil de conta cadastrada ou fora do padrão.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensaio_sem_limpeza_falha_alto_e_perfil_orfao_sai_pelo_operador() {
    let amb = ambiente().await;
    amb.recusar_remover.store(true, Ordering::SeqCst);
    let r = operar(&amb, &{
        let mut c = IMPORTAR.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "perfil.ensaio_nao_limpo", "{r}");
    assert_eq!(r["erro"]["detalhes"]["motivo"], "perfil.em_manutencao");
    let perfil = r["erro"]["detalhes"]["perfil"].as_str().unwrap().to_owned();
    assert!(perfil.starts_with("c10-ct_"), "{perfil}");
    {
        let log = amb.log.lock().unwrap();
        let remocoes = log.iter().filter(|c| c["nome"] == "perfil.remover").count();
        assert_eq!(remocoes, 4, "uma tentativa e três de novo");
    }
    assert_eq!(
        detalhe_auditoria(
            &amb,
            "perfil_removido",
            "origem=operador_local ensaio perfil_temporario="
        )
        .await
        .len(),
        1
    );

    // Perfil fora do padrão da importação: recusado antes do nó.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["perfil", "remover"],
            "adm@exemplo.com",
            &["--no", "no-adm", "--perfil", "local-a"],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "contrato.campo_invalido", "{r}");

    // O órfão sai pelo operador quando o nó deixa.
    amb.recusar_remover.store(false, Ordering::SeqCst);
    let campos = ["--no", "no-adm", "--perfil", perfil.as_str()];
    let r = operar(&amb, &{
        let mut c = campos.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["perfil", "remover"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["resultado"]["orfao"], true, "{r}");
    let r = operar(
        &amb,
        &opcoes(&amb, &["perfil", "remover"], "adm@exemplo.com", &campos),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["removido"], true);
    {
        let log = amb.log.lock().unwrap();
        let ult = log.last().unwrap();
        assert_eq!(ult["nome"], "perfil.remover");
        assert_eq!(ult["dados"]["perfil"], perfil.as_str());
    }
    assert_eq!(
        detalhe_auditoria(
            &amb,
            "perfil_removido",
            "origem=operador_local perfil_orfao="
        )
        .await,
        [format!("origem=operador_local perfil_orfao={perfil}")]
    );

    // Perfil de conta cadastrada não é órfão.
    let r = operar(
        &amb,
        &opcoes(&amb, &["conta", "importar"], "adm@exemplo.com", IMPORTAR),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let conta_id = r["resultado"]["conta"]["conta_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let perfil_conta = format!("c10-{conta_id}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["perfil", "remover"],
            "adm@exemplo.com",
            &["--no", "no-adm", "--perfil", perfil_conta.as_str()],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "perfil.nao_orfao", "{r}");
}

/// Semeia uma conversa da `adm@exemplo.com` e devolve o id.
async fn semear_conversa(amb: &Ambiente, estado: &str, sessao: Option<&str>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, estado, sessao, aberta, escopo, criado_em, atualizado_em) \
         VALUES ('adm@exemplo.com', ?1, ?2, 1, '[\"a\"]', 1, 1) RETURNING id",
    )
    .bind(estado)
    .bind(sessao)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

async fn semear_item(amb: &Ambiente, conversa: i64, estado: &str, erro: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO itens (email, texto, estado, conversa_id, erro, criado_em) \
         VALUES ('adm@exemplo.com', 'pedido', ?1, ?2, ?3, 1) RETURNING id",
    )
    .bind(estado)
    .bind(conversa)
    .bind(erro)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

async fn linha_conversa(amb: &Ambiente, id: i64) -> (String, i64, String) {
    sqlx::query_as("SELECT estado, aberta, escopo FROM conversas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn estado_item(amb: &Ambiente, id: i64) -> (String, String) {
    sqlx::query_as("SELECT estado, erro FROM itens WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// : `conversa arquivar` arquiva conversa `nascendo` sem sessão com itens em erro (ensaio
/// não grava), cancela os itens (o "Rotear de novo" não os pega mais), para a retomada e anota
/// com `via = operador_local`; recusa conversa ativa, com sessão e com item vivo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conversa_arquivar_so_nascendo_sem_sessao_com_itens_mortos() {
    let amb = ambiente().await;
    let nascendo = semear_conversa(&amb, "nascendo", None).await;
    let i1 = semear_item(&amb, nascendo, "erro", "agente não abriu").await;
    let i2 = semear_item(&amb, nascendo, "erro", "").await;
    let i3 = semear_item(&amb, nascendo, "cancelado", "").await;
    sqlx::query(
        "INSERT INTO retomadas (email, item_id, conversa_id, estado, criado_em, atualizado_em) \
         VALUES ('adm@exemplo.com', ?1, ?2, 'retomada', 1, 1)",
    )
    .bind(i1)
    .bind(nascendo)
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let id_txt = nascendo.to_string();

    // Ensaio: diz o que faria e não grava.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", &id_txt, "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true);
    assert_eq!(r["resultado"]["itens_cancelados"], json!([i1, i2]));
    assert_eq!(r["resultado"]["itens_ja_cancelados"], json!([i3]));
    assert_eq!(linha_conversa(&amb, nascendo).await.0, "nascendo");
    assert_eq!(estado_item(&amb, i1).await.0, "erro");

    // De verdade.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", &id_txt],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(r["resultado"]["ensaio"].is_null(), "{r}");
    assert!(r["resultado"]["registro_falhou"].is_null(), "{r}");
    assert_eq!(
        linha_conversa(&amb, nascendo).await,
        ("arquivada".to_owned(), 0, String::new())
    );
    for i in [i1, i2, i3] {
        assert_eq!(
            estado_item(&amb, i).await,
            ("cancelado".to_owned(), String::new())
        );
    }
    let motivo: String = sqlx::query_scalar("SELECT motivo FROM itens WHERE id = ?1")
        .bind(i1)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert!(motivo.contains("agente não abriu"), "{motivo}");
    let ret: String = sqlx::query_scalar("SELECT estado FROM retomadas WHERE item_id = ?1")
        .bind(i1)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(ret, "parada");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE via = 'operador_local' \
          AND acao = 'conversa-arquivada' AND alvo = ?1",
    )
    .bind(&id_txt)
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 1);

    // O "Rotear de novo" não ressuscita item cancelado.
    let regras = amb.srv.nucleo().unwrap().regras_vivas().await.unwrap();
    assert!(
        regras
            .rotear_de_novo(
                &nucleo_agenda::agendados::PessoaAgenda {
                    email: "adm@exemplo.com".to_owned(),
                    nome: "Adm".to_owned(),
                    via: "tela".to_owned(),
                    usuario: "adm".to_owned(),
                    eh_ponte: false,
                },
                i1,
                2,
            )
            .await
            .unwrap_err()
            .mensagem
            .contains("rotear de novo")
    );

    // Já arquivada: não é mais nascendo.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", &id_txt],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "conversa.nao_nascendo", "{r}");

    // Conversa ativa: recusada e intocada.
    let ativa = semear_conversa(&amb, "ativa", Some("s-1")).await;
    let ia = semear_item(&amb, ativa, "erro", "x").await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", &ativa.to_string()],
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["status"], 409, "{r}");
    assert_eq!(r["erro"]["codigo"], "conversa.nao_nascendo", "{r}");
    assert_eq!(r["erro"]["detalhes"]["estado"], "ativa", "{r}");
    assert_eq!(linha_conversa(&amb, ativa).await.0, "ativa");
    assert_eq!(estado_item(&amb, ia).await.0, "erro");

    // Nascendo com sessão e nascendo com item vivo: recusadas.
    let com_sessao = semear_conversa(&amb, "nascendo", Some("s-2")).await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", &com_sessao.to_string()],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "conversa.com_sessao", "{r}");
    let viva = semear_conversa(&amb, "nascendo", None).await;
    let iv = semear_item(&amb, viva, "pendente", "").await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", &viva.to_string()],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "conversa.item_vivo", "{r}");
    assert_eq!(r["erro"]["detalhes"]["item_id"], iv, "{r}");
    assert_eq!(linha_conversa(&amb, viva).await.0, "nascendo");

    // Conversa de outra pessoa (ou inexistente) não se acha.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["conversa", "arquivar"],
            "adm@exemplo.com",
            &["--conversa", "999999"],
        ),
    )
    .await;
    assert_eq!(r["status"], 404, "{r}");
    assert_eq!(r["erro"]["codigo"], "conversa.nao_encontrada", "{r}");
}

/// : `legado sincronizar` pelo soquete. Ensaio não grava; a rodada de verdade traz a
/// conversa do snapshot e o mapa; a segunda não escreve nada; origem viva (`-wal`) e pessoa que
/// não é administradora são recusadas, e tudo fica na auditoria do operador.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legado_sincronizar_ensaio_gravar_e_repetir() {
    let amb = ambiente().await;
    let origem = amb.srv.cfg.pasta_dados.join("antigo-snap.db");
    {
        use sqlx::Connection;
        let op = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&origem)
            .create_if_missing(true);
        let mut c = sqlx::sqlite::SqliteConnection::connect_with(&op)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!(
            "../src/legado_sincronizar/ddl_antigo_teste.sql"
        ))
        .execute(&mut c)
        .await
        .unwrap();
        sqlx::raw_sql(
            "INSERT INTO conversas (id, email, titulo, criado_em, atualizado_em) \
             VALUES (424242, 'adm@exemplo.com', 'do antigo', 10, 10)",
        )
        .execute(&mut c)
        .await
        .unwrap();
        c.close().await.unwrap();
    }
    let caminho = origem.to_str().unwrap().to_owned();
    let campos = ["--origem", caminho.as_str()];
    let titulo = "SELECT COUNT(*) FROM conversas WHERE id = 424242";

    let mut op = opcoes(&amb, &["legado", "sincronizar"], "adm@exemplo.com", &campos);
    op.ensaiar = true;
    let r = operar(&amb, &op).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true);
    assert_eq!(r["resultado"]["tabelas"]["conversas"]["importada"], 1);
    assert_eq!(contar(&amb.srv, titulo).await, 0);
    assert_eq!(
        contar(&amb.srv, "SELECT COUNT(*) FROM legado_mapa").await,
        0
    );

    let op = opcoes(&amb, &["legado", "sincronizar"], "adm@exemplo.com", &campos);
    let r = operar(&amb, &op).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["confere"], true);
    assert_eq!(contar(&amb.srv, titulo).await, 1);
    assert_eq!(
        contar(&amb.srv, "SELECT COUNT(*) FROM legado_mapa").await,
        1
    );
    assert_eq!(
        contar(&amb.srv, "SELECT COUNT(*) FROM legado_sincronizacoes").await,
        1
    );
    // Segunda rodada sem mudança: nenhuma escrita.
    let r = operar(&amb, &op).await;
    assert_eq!(r["resultado"]["escritas"], 0, "{r}");
    assert_eq!(
        contar(&amb.srv, "SELECT COUNT(*) FROM legado_sincronizacoes").await,
        1
    );

    // Pessoa que não administra: 403 antes de abrir a origem.
    let r = operar(
        &amb,
        &opcoes(&amb, &["legado", "sincronizar"], "ana@exemplo.com", &campos),
    )
    .await;
    assert_eq!(r["status"], 403);
    // Origem com -wal ao lado (banco vivo): recusada sem gravar.
    let mut wal = origem.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::write(&wal, b"").unwrap();
    let r = operar(&amb, &op).await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["erro"]["codigo"], "legado.sincronizar_falhou");

    let regs = registros_operador(&amb.srv).await;
    let legado: Vec<&Value> = regs.iter().filter(|r| r["grupo"] == "legado").collect();
    assert_eq!(legado.len(), 5);
    assert!(legado.iter().all(|r| r["origem"] == "operador_local"));
}

// =========================================================================
// : app publicar e rotina webhook
// =========================================================================

fn manifesto_app(nome: &str, porta: u16, com_backup: bool) -> Value {
    let mut tarefas = vec![json!({
        "id": "sincronizar",
        "titulo": "Sincronizar",
        "intervalo_min": 15,
        "comando": ["/bin/sh", "-c", "echo ok"],
        "timeout_min": 10,
        "recuperar_perdida": false
    })];
    if com_backup {
        tarefas.push(json!({
            "id": "backup",
            "titulo": "Backup diário",
            "cron": "45 6 * * *",
            "comando": ["/bin/sh", "-c", "echo backup"],
            "timeout_min": 10,
            "recuperar_perdida": true
        }));
    }
    json!({
        "versao_manifesto": 1,
        "nome": nome,
        "titulo": "App de teste",
        "descricao": "App publicado pelo operador local",
        "visibilidade_areas": "area_origem",
        "acesso_padrao": "area",
        "papeis": ["admin", "leitura"],
        "transporte": { "tipo": "tcp_loopback", "porta": porta },
        "comandos": { "iniciar": ["node", "servidor.ts"] },
        "saude": { "caminho": "/saude", "timeout_inicial_s": 60, "intervalo_s": 30 },
        "tarefas_periodicas": tarefas
    })
}

/// Grava o manifesto fora da área (como os de `T5-manifestos/`) e devolve o caminho.
fn arquivo_manifesto(amb: &Ambiente, nome_arq: &str, m: &Value) -> String {
    let p = amb._dir.path().join(nome_arq);
    std::fs::write(&p, serde_json::to_vec_pretty(m).unwrap()).unwrap();
    p.to_str().unwrap().to_owned()
}

async fn timers_ligados(amb: &Ambiente, app: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT id FROM agenda_itens WHERE tipo = 'app_timer' AND app_slug = ?1 AND ligada = 1 \
          ORDER BY id",
    )
    .bind(app)
    .fetch_all(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// `app publicar`: ensaio valida e diz versão e timers sem gravar; publicar grava pela mesma via
/// da rota (versão, `app_timer` selados, Nível 3 `apps.publicar` gerado pelo operador); a 2ª
/// publicação tira o timer que saiu do manifesto; manifesto com nome divergente é recusado; o
/// `registro` guarda só o sha256 do manifesto.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_publicar_ensaio_publicacao_e_troca_de_timers() {
    let amb = ambiente().await;
    let raiz_area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    std::fs::create_dir_all(raiz_area.join("apps/vitrine-t")).unwrap();
    let m1 = arquivo_manifesto(&amb, "m1.json", &manifesto_app("vitrine-t", 18891, true));

    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "publicar"],
            "adm",
            &["--app", "vitrine-t", "--manifesto", &m1, "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["area_id"], "trabalho", "{r}");
    assert_eq!(e["pasta_rel"], "apps/vitrine-t", "{r}");
    assert_eq!(e["versao_nova"], 1, "{r}");
    assert!(e["estado_atual"].is_null(), "{r}");
    assert_eq!(e["publicaria"], true, "{r}");
    assert_eq!(e["timers"]["entram"].as_array().unwrap().len(), 2, "{r}");
    assert_eq!(e["timers"]["saem"], json!([]), "{r}");
    assert_eq!(
        contar(
            &amb.srv,
            "SELECT COUNT(*) FROM apps_hospedados WHERE slug = 'vitrine-t'"
        )
        .await,
        0,
        "ensaio não grava"
    );
    assert!(timers_ligados(&amb, "vitrine-t").await.is_empty());

    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "publicar"],
            "adm",
            &["--app", "vitrine-t", "--manifesto", &m1],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["versao_ativa"], 1, "{r}");
    assert_eq!(r["resultado"]["estado"], "no_ar", "{r}");
    assert_eq!(
        timers_ligados(&amb, "vitrine-t").await,
        vec![
            "app_timer:vitrine-t:backup".to_owned(),
            "app_timer:vitrine-t:sincronizar".to_owned()
        ]
    );
    let n3: i64 = contar(
        &amb.srv,
        "SELECT COUNT(*) FROM auth_desafios WHERE pessoa = 'adm' AND tipo = 'admin_nivel3' \
          AND acao_codigo = 'apps.publicar'",
    )
    .await;
    assert_eq!(n3, 1, "uma prova Nível 3 de apps.publicar");

    // 2ª versão sem o backup: o ensaio diz que ele sai; publicar desliga.
    let m2 = arquivo_manifesto(&amb, "m2.json", &manifesto_app("vitrine-t", 18891, false));
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "publicar"],
            "adm",
            &["--app", "vitrine-t", "--manifesto", &m2, "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["versao_ativa"], 1, "{r}");
    assert_eq!(e["versao_nova"], 2, "{r}");
    assert_eq!(e["timers"]["entram"], json!([]), "{r}");
    assert_eq!(e["timers"]["ficam"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!(
        e["timers"]["saem"][0]["id"], "app_timer:vitrine-t:backup",
        "{r}"
    );
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "publicar"],
            "adm",
            &["--app", "vitrine-t", "--manifesto", &m2],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["versao_ativa"], 2, "{r}");
    assert_eq!(
        timers_ligados(&amb, "vitrine-t").await,
        vec!["app_timer:vitrine-t:sincronizar".to_owned()]
    );

    // Nome do manifesto diferente do --app: recusa antes de qualquer prova.
    let m3 = arquivo_manifesto(&amb, "m3.json", &manifesto_app("outro-app", 18892, false));
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "publicar"],
            "adm",
            &["--app", "vitrine-t", "--manifesto", &m3],
        ),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["erro"]["codigo"], "app.manifesto_invalido", "{r}");

    // Pasta que nenhuma área tem: 404 claro.
    let m4 = arquivo_manifesto(&amb, "m4.json", &manifesto_app("sem-pasta", 18893, false));
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "publicar"],
            "adm",
            &["--app", "sem-pasta", "--manifesto", &m4, "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "app.pasta_nao_encontrada", "{r}");

    // O registro do operador guarda o sha256 do manifesto, não o conteúdo.
    let regs = registros_operador(&amb.srv).await;
    let publicar: Vec<&Value> = regs.iter().filter(|r| r["grupo"] == "app").collect();
    assert!(!publicar.is_empty());
    for r in publicar {
        let m = r["dados"]["manifesto"].as_str().unwrap();
        assert!(m.starts_with("sha256:"), "{r}");
    }

    // Arquivo grande demais é recusado no cliente.
    let grande = amb._dir.path().join("grande.json");
    std::fs::write(&grande, vec![b' '; 64 * 1024 + 1]).unwrap();
    let s = amb.soquete.to_str().unwrap().to_owned();
    let erro = cli::parsear_args(&args(&[
        "app",
        "publicar",
        "--soquete",
        &s,
        "--pessoa",
        "adm",
        "--app",
        "x",
        "--manifesto",
        grande.to_str().unwrap(),
    ]))
    .unwrap_err();
    assert!(erro.contains("64 KiB"), "{erro}");
}

/// Rotina no C6 ligada a `rotinas_so`, da pessoa `adm`.
async fn semear_rotina_c6(amb: &Ambiente, slug: &str) -> i64 {
    use nucleo_agenda::c6::avisos::PoliticaAviso;
    use nucleo_agenda::c6::execucao::{PoliticaConcorrencia, PoliticaMisfire};
    use nucleo_agenda::c6::fontes_e_bastidores::{
        AutoridadeAgenda, DonoMotor, FonteAgenda, QuandoAgenda,
    };
    use nucleo_agenda::c6::repositorio::NovoItemAgendaC6;
    let agora_s = util::agora_unix();
    let rso: i64 = sqlx::query_scalar(
        "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, ligada, area_trabalho, criado_em, atualizado_em) \
         VALUES ('adm', ?1, ?1, ?1, '*/5 * * * *', 1, 'trabalho', ?2, ?2) RETURNING id",
    )
    .bind(slug)
    .bind(agora_s * 1000)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    amb.srv
        .nucleo()
        .unwrap()
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::RotinaAgente,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: slug.to_owned(),
            nome: "Rotina com webhook".to_owned(),
            descricao: "Rotina do teste de webhook".to_owned(),
            rotina_so_id: Some(rso),
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor: DonoMotor::Antigo,
            ligada: true,
            quando: QuandoAgenda::Cron {
                expressao: "*/5 * * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 300,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: None,
            agora_s,
        })
        .await
        .expect("criar item da rotina");
    rso
}

async fn webhook_da_rotina(amb: &Ambiente, rso: i64) -> (String, String) {
    sqlx::query_as("SELECT webhook_hash, webhook_dica FROM rotinas_so WHERE id = ?1")
        .bind(rso)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// Quantas células de texto, em todas as tabelas do banco, contêm `agulha`.
async fn achar_em_todas_as_tabelas(pool: &sqlx::SqlitePool, agulha: &str) -> Vec<String> {
    let tabelas: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut achados = Vec::new();
    for t in tabelas {
        let colunas: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?1)")
            .bind(&t)
            .fetch_all(pool)
            .await
            .unwrap();
        if colunas.is_empty() {
            continue;
        }
        let cond = colunas
            .iter()
            .map(|c| {
                format!(
                    "instr(CAST(\"{}\" AS TEXT), ?1) > 0",
                    c.replace('"', "\"\"")
                )
            })
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!(
            "SELECT COUNT(*) FROM \"{}\" WHERE {cond}",
            t.replace('"', "\"\"")
        );
        let n: i64 = match sqlx::query_scalar(&sql).bind(agulha).fetch_one(pool).await {
            Ok(n) => n,
            // Tabela virtual (FTS) sem leitura direta: o arquivo do banco é varrido à parte.
            Err(_) => continue,
        };
        if n > 0 {
            achados.push(t);
        }
    }
    achados
}

/// Arquivos (bancos, WAL, logs) da pasta de dados do teste que contêm `agulha`.
fn achar_em_arquivos(raiz: &std::path::Path, agulha: &[u8]) -> Vec<String> {
    let mut achados = Vec::new();
    let mut pilha = vec![raiz.to_path_buf()];
    while let Some(d) = pilha.pop() {
        let Ok(it) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in it.flatten() {
            let p = e.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if m.is_dir() {
                pilha.push(p);
            } else if m.is_file()
                && let Ok(b) = std::fs::read(&p)
                && b.windows(agulha.len()).any(|w| w == agulha)
            {
                achados.push(p.display().to_string());
            }
        }
    }
    achados
}

/// `rotina webhook`: ensaio não gera; gerar devolve o token uma vez e grava só hash e dica; o
/// token não está em nenhuma tabela dos dois bancos (registro, auditorias, outbox), em nenhum
/// arquivo da pasta de dados nem no log capturado do nó; rodar de novo gira o token e o anterior
/// deixa de bater com o hash; rotina sem item no C6 e rotina inexistente são recusadas.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_webhook_token_uma_vez_e_fora_de_auditoria_e_log() {
    use nucleo_agenda::rotinas_so::hash_token_webhook;
    let amb = ambiente().await;
    let rso = semear_rotina_c6(&amb, "rot-wh").await;

    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "webhook"],
            "adm",
            &["--slug", "rot-wh", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["existe"], true, "{r}");
    assert_eq!(r["resultado"]["tem_webhook"], false, "{r}");
    assert!(r["resultado"]["token"].is_null(), "{r}");
    assert_eq!(webhook_da_rotina(&amb, rso).await.0, "", "ensaio não gera");

    let r = operar(
        &amb,
        &opcoes(&amb, &["rotina", "webhook"], "adm", &["--slug", "rot-wh"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let token1 = r["resultado"]["token"].as_str().unwrap().to_owned();
    assert_eq!(token1.len(), 43, "{r}");
    let (hash1, dica1) = webhook_da_rotina(&amb, rso).await;
    assert_eq!(hash1, hash_token_webhook(&token1));
    assert_eq!(dica1, token1[token1.len() - 4..]);

    // O ensaio agora vê o webhook.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "webhook"],
            "adm",
            &["--slug", "rot-wh", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["resultado"]["tem_webhook"], true, "{r}");

    // Gira: token novo, o anterior não bate mais.
    let r = operar(
        &amb,
        &opcoes(&amb, &["rotina", "webhook"], "adm", &["--slug", "rot-wh"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let token2 = r["resultado"]["token"].as_str().unwrap().to_owned();
    assert_ne!(token1, token2);
    let (hash2, _) = webhook_da_rotina(&amb, rso).await;
    assert_eq!(hash2, hash_token_webhook(&token2));
    assert_ne!(hash2, hash_token_webhook(&token1), "o token anterior caiu");

    // Rotina só no motor antigo (sem item no C6) e rotina inexistente.
    sqlx::query(
        "INSERT INTO rotinas_so (email, slug, nome, descricao, cron, ligada, area_trabalho, criado_em, atualizado_em) \
         VALUES ('adm', 'rot-velha', 'rot-velha', '', '*/5 * * * *', 1, 'trabalho', 1, 1)",
    )
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "webhook"],
            "adm",
            &["--slug", "rot-velha"],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "rotina.sem_item_c6", "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "webhook"],
            "adm",
            &["--slug", "nao-existe"],
        ),
    )
    .await;
    assert_eq!(r["status"], 404, "{r}");
    assert_eq!(r["erro"]["codigo"], "rotina.nao_encontrada", "{r}");

    // Nenhum dos dois tokens ficou em lugar nenhum: tabelas dos dois bancos (o registro passa
    // pelo outbox), arquivos da pasta de dados (bancos e WAL) e log capturado.
    let _ = registros_operador(&amb.srv).await; // drena o outbox para o registro
    for tok in [&token1, &token2] {
        assert_eq!(
            achar_em_todas_as_tabelas(amb.srv.banco.pool_nucleo(), tok).await,
            Vec::<String>::new()
        );
        assert_eq!(
            achar_em_todas_as_tabelas(amb.srv.banco.pool_eventos(), tok).await,
            Vec::<String>::new()
        );
        assert_eq!(
            achar_em_arquivos(amb._dir.path(), tok.as_bytes()),
            Vec::<String>::new()
        );
        let log = serde_json::to_string(&*amb.log.lock().unwrap()).unwrap();
        assert!(!log.contains(tok.as_str()));
        let regs = serde_json::to_string(&registros_operador(&amb.srv).await).unwrap();
        assert!(!regs.contains(tok.as_str()));
    }
    // Controle positivo: a varredura acha o que está gravado (o hash), então ela enxerga os
    // bancos de verdade.
    assert!(
        !achar_em_todas_as_tabelas(amb.srv.banco.pool_nucleo(), &hash2)
            .await
            .is_empty()
    );
    // A trilha do operador tem as três chamadas (ensaio, gerar, gerar) com só o slug.
    let regs = registros_operador(&amb.srv).await;
    let wh: Vec<&Value> = regs
        .iter()
        .filter(|r| r["grupo"] == "rotina" && r["acao"] == "webhook")
        .collect();
    assert!(wh.len() >= 3, "{wh:?}");
    for r in wh {
        assert_eq!(r["dados"].as_object().unwrap().len(), 1, "{r}");
    }
}

/// Ensaio do `app publicar` dos manifestos reais da T5 contra o banco de teste:
/// `NUCLEO_T5_MANIFESTOS=<pasta com *.nucleo-app.json> cargo test -p servico --test
/// operador_local ensaio_dos_manifestos_t5 -- --nocapture`. Sem a variável, não faz nada.
/// Cada um tem de passar no ensaio (manifesto inteiro, C6, timers selados); imprime o resumo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensaio_dos_manifestos_t5() {
    let Ok(pasta) = std::env::var("NUCLEO_T5_MANIFESTOS") else {
        eprintln!("NUCLEO_T5_MANIFESTOS ausente: ensaio dos manifestos T5 pulado");
        return;
    };
    let amb = ambiente().await;
    let raiz_area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    let mut arquivos: Vec<std::path::PathBuf> = std::fs::read_dir(&pasta)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".nucleo-app.json"))
        })
        .collect();
    arquivos.sort();
    assert!(!arquivos.is_empty(), "nenhum *.nucleo-app.json em {pasta}");
    let mut falhas = Vec::new();
    for arq in &arquivos {
        let slug = arq
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .trim_end_matches(".nucleo-app.json")
            .to_owned();
        std::fs::create_dir_all(raiz_area.join("apps").join(&slug)).unwrap();
        let r = operar(
            &amb,
            &opcoes(
                &amb,
                &["app", "publicar"],
                "adm",
                &[
                    "--app",
                    &slug,
                    "--manifesto",
                    arq.to_str().unwrap(),
                    "--ensaiar",
                ],
            ),
        )
        .await;
        let e = &r["resultado"];
        let ids = |k: &str| -> Vec<String> {
            e["timers"][k]
                .as_array()
                .map(|v| {
                    v.iter()
                        .map(|t| {
                            format!(
                                "{} ({})",
                                t["id"].as_str().unwrap_or(""),
                                t["quando"].as_str().unwrap_or("")
                            )
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        println!(
            "T5 {slug}: ok={} versao_nova={} entram={:?} saem={:?} chaves_faltantes={} erro={}",
            r["ok"],
            e["versao_nova"],
            ids("entram"),
            ids("saem"),
            e["chaves_faltantes"],
            r["erro"]
        );
        if r["ok"] != true {
            falhas.push(slug);
        }
    }
    assert!(falhas.is_empty(), "ensaio recusou: {falhas:?}");
}

// =========================================================================
// : hospedagem configurar e publicado criar
// =========================================================================

const HOSPEDAGEM: &[&str] = &[
    "--portal",
    "corppane.exemplo.com",
    "--apps",
    "corppane.app",
    "--publicados",
    "corppane.dev",
];

async fn hospedagem_gravada(amb: &Ambiente) -> Option<(String, String, String, i64)> {
    sqlx::query_as(
        "SELECT dominio_portal, dominio_apps, dominio_publicados, bilhete_ttl_s \
           FROM hospedagem_config WHERE id = 1",
    )
    .fetch_optional(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

///  : os três hosts de produção, irmãos em `exemplo.com`.
const HOSPEDAGEM_IRMA: &[&str] = &[
    "--portal",
    "corppane.exemplo.com",
    "--apps",
    "painel.exemplo.com",
    "--publicados",
    "apps.exemplo.com",
];

async fn mesmo_site_gravado(amb: &Ambiente) -> Option<i64> {
    sqlx::query_scalar("SELECT mesmo_site_aceito FROM hospedagem_config WHERE id = 1")
        .fetch_optional(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn configurar(amb: &Ambiente, campos: &[&str]) -> Value {
    operar(
        amb,
        &opcoes(
            amb,
            &["hospedagem", "configurar"],
            "adm@exemplo.com",
            campos,
        ),
    )
    .await
}

/// `hospedagem configurar --mesmo-site-aceito`: sem a opção, os três irmãos no mesmo
/// eTLD+1 são recusados; com ela, passam (ensaio e gravação, auditada com quem ligou), e pai ou
/// filho (`pub.apps.exemplo.com`) seguem recusados. Publicar reavalia com o valor gravado;
/// reconfigurar sem a opção grava desligado.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hospedagem_mesmo_site_aceito_so_com_a_opcao_e_so_irmaos() {
    let amb = ambiente().await;

    // Sem a opção: recusada no ensaio e de verdade, sem gravar.
    for ensaiar in [true, false] {
        let mut c = HOSPEDAGEM_IRMA.to_vec();
        if ensaiar {
            c.push("--ensaiar");
        }
        let r = configurar(&amb, &c).await;
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(
            r["erro"]["codigo"], "hospedagem.dominios_nao_distintos",
            "{r}"
        );
    }
    assert!(hospedagem_gravada(&amb).await.is_none());

    // Com a opção, ensaio: passa e mostra a opção no diff, sem gravar.
    let mut c = HOSPEDAGEM_IRMA.to_vec();
    c.extend(["--mesmo-site-aceito", "--ensaiar"]);
    let r = configurar(&amb, &c).await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["ficaria"]["mesmo_site_aceito"], true, "{r}");
    assert_eq!(e["diff"]["mesmo_site_aceito"]["depois"], true, "{r}");
    assert_eq!(
        e["diff"]["dominio_publicados"]["depois"], "apps.exemplo.com",
        "{r}"
    );
    assert!(hospedagem_gravada(&amb).await.is_none(), "ensaio não grava");

    // De verdade: grava ligada, auditada em nome de quem ligou.
    let mut c = HOSPEDAGEM_IRMA.to_vec();
    c.push("--mesmo-site-aceito");
    let r = configurar(&amb, &c).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["gravado"]["mesmo_site_aceito"], true, "{r}");
    assert_eq!(
        hospedagem_gravada(&amb).await,
        Some((
            "corppane.exemplo.com".to_owned(),
            "painel.exemplo.com".to_owned(),
            "apps.exemplo.com".to_owned(),
            45
        ))
    );
    assert_eq!(mesmo_site_gravado(&amb).await, Some(1));
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE acao = 'hospedagem.config.salvar' \
          AND email = 'adm@exemplo.com' AND detalhe LIKE '%mesmo_site_aceito=1%'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 1, "auditoria de quem ligou");
    // De novo igual: sem diff.
    c.push("--ensaiar");
    let r = configurar(&amb, &c).await;
    assert_eq!(r["resultado"]["muda"], false, "{r}");

    // Com a opção, pai, filho, igual ou pais diferentes seguem recusados.
    for (portal, apps, publicados) in [
        // `pub.apps` é filho de `apps.exemplo.com` e não é irmão dos outros dois.
        (
            "corppane.exemplo.com",
            "painel.exemplo.com",
            "pub.apps.exemplo.com",
        ),
        (
            "corppane.exemplo.com",
            "apps.exemplo.com",
            "pub.apps.exemplo.com",
        ),
        (
            "corppane.exemplo.com",
            "painel.corppane.exemplo.com",
            "apps.exemplo.com",
        ),
        ("exemplo.com", "painel.exemplo.com", "apps.exemplo.com"),
        (
            "corppane.exemplo.com",
            "painel.exemplo.com",
            "corppane.exemplo.com",
        ),
    ] {
        for ensaiar in [true, false] {
            let mut c = vec![
                "--portal",
                portal,
                "--apps",
                apps,
                "--publicados",
                publicados,
                "--mesmo-site-aceito",
            ];
            if ensaiar {
                c.push("--ensaiar");
            }
            let r = configurar(&amb, &c).await;
            assert_eq!(r["ok"], false, "{portal} {apps} {publicados}: {r}");
            assert_eq!(
                r["erro"]["codigo"], "hospedagem.dominios_nao_distintos",
                "{portal} {apps} {publicados}: {r}"
            );
        }
    }
    assert_eq!(
        hospedagem_gravada(&amb).await.unwrap().2,
        "apps.exemplo.com",
        "recusa não toca no gravado"
    );

    // Publicar reavalia os domínios com o valor gravado: a hospedagem irmã não trava.
    let area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    escrever(&area.join("playground/irma/index.html"), "<h1>i</h1>");
    escrever(
        &area.join("playground/irma/nucleo-play.json"),
        &play("irma", "pagina", ",\"entrada\":\"index.html\""),
    );
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["publicado", "criar"],
            "adm@exemplo.com",
            &[
                "--area",
                "trabalho",
                "--de-manifesto",
                "playground/irma/nucleo-play.json",
                "--visibilidade",
                "time",
            ],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(publicado(&amb, "irma").await.is_some());

    // Os mesmos irmãos sem a opção: recusa, e o gravado segue ligado.
    let r = configurar(&amb, HOSPEDAGEM_IRMA).await;
    assert_eq!(
        r["erro"]["codigo"], "hospedagem.dominios_nao_distintos",
        "{r}"
    );
    assert_eq!(mesmo_site_gravado(&amb).await, Some(1));

    // Desligar: domínios distintos sem a opção gravam 0.
    let r = configurar(&amb, HOSPEDAGEM).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        r["resultado"]["diff"]["mesmo_site_aceito"]["antes"], true,
        "{r}"
    );
    assert_eq!(
        r["resultado"]["diff"]["mesmo_site_aceito"]["depois"], false,
        "{r}"
    );
    assert_eq!(mesmo_site_gravado(&amb).await, Some(0));
}

/// `hospedagem configurar`: ensaio valida e mostra o diff sem gravar; gravar passa por
/// `salvar_hospedagem_config` (auditoria `hospedagem.config.salvar`); de novo, sem diff;
/// domínios que se cruzam ou inválidos são recusados sem tocar no gravado.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hospedagem_configurar_ensaio_gravacao_e_recusas() {
    let amb = ambiente().await;
    assert!(hospedagem_gravada(&amb).await.is_none());

    let r = operar(&amb, &{
        let mut c = HOSPEDAGEM.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["hospedagem", "configurar"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert!(e["gravado"].is_null(), "{r}");
    assert_eq!(e["muda"], true, "{r}");
    assert_eq!(
        e["diff"]["dominio_portal"]["depois"], "corppane.exemplo.com",
        "{r}"
    );
    assert_eq!(e["diff"]["dominio_apps"]["depois"], "corppane.app", "{r}");
    assert_eq!(
        e["diff"]["dominio_publicados"]["depois"], "corppane.dev",
        "{r}"
    );
    assert!(hospedagem_gravada(&amb).await.is_none(), "ensaio não grava");

    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["hospedagem", "configurar"],
            "adm@exemplo.com",
            HOSPEDAGEM,
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        hospedagem_gravada(&amb).await,
        Some((
            "corppane.exemplo.com".to_owned(),
            "corppane.app".to_owned(),
            "corppane.dev".to_owned(),
            45
        ))
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE acao = 'hospedagem.config.salvar' \
          AND email = 'adm@exemplo.com'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 1, "auditoria do C4 em nome da pessoa");

    let r = operar(&amb, &{
        let mut c = HOSPEDAGEM.to_vec();
        c.push("--ensaiar");
        opcoes(&amb, &["hospedagem", "configurar"], "adm@exemplo.com", &c)
    })
    .await;
    assert_eq!(r["resultado"]["muda"], false, "{r}");
    assert_eq!(r["resultado"]["diff"], json!({}), "{r}");

    // Recusas: mesmo domínio registrável, subdomínio, FQDN inválido e sufixo público nu.
    for (portal, apps, publicados, codigo) in [
        (
            "corppane.exemplo.com",
            "apps.exemplo.com",
            "corppane.dev",
            "hospedagem.dominios_nao_distintos",
        ),
        (
            "corppane.exemplo.com",
            "corppane.app",
            "pub.corppane.app",
            "hospedagem.dominios_nao_distintos",
        ),
        (
            "corppane.exemplo.com",
            "corppane.app",
            "corppane.exemplo.com",
            "hospedagem.dominios_nao_distintos",
        ),
        (
            "nao é domínio",
            "corppane.app",
            "corppane.dev",
            "hospedagem.dominio_invalido",
        ),
        (
            "corppane.exemplo.com",
            "com.br",
            "corppane.dev",
            "hospedagem.dominio_invalido",
        ),
    ] {
        let r = operar(
            &amb,
            &opcoes(
                &amb,
                &["hospedagem", "configurar"],
                "adm@exemplo.com",
                &[
                    "--portal",
                    portal,
                    "--apps",
                    apps,
                    "--publicados",
                    publicados,
                ],
            ),
        )
        .await;
        assert_eq!(r["ok"], false, "{portal} {apps} {publicados}: {r}");
        assert_eq!(
            r["erro"]["codigo"], codigo,
            "{portal} {apps} {publicados}: {r}"
        );
    }
    assert_eq!(
        hospedagem_gravada(&amb).await.unwrap().1,
        "corppane.app",
        "recusa não toca no gravado"
    );

    // Pessoa que não é administradora: recusada antes.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["hospedagem", "configurar"],
            "ana@exemplo.com",
            HOSPEDAGEM,
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
}

fn escrever(caminho: &std::path::Path, conteudo: &str) {
    std::fs::create_dir_all(caminho.parent().unwrap()).unwrap();
    std::fs::write(caminho, conteudo).unwrap();
}

fn play(nome: &str, tipo: &str, extra: &str) -> String {
    format!(
        "{{\"nome\":\"{nome}\",\"tipo\":\"{tipo}\",\"titulo\":\"Página {nome}\",\"descricao\":\"d\",\
          \"dono\":\"leo@exemplo.com\",\"acesso\":\"time\"{extra}}}"
    )
}

async fn permitidos(amb: &Ambiente, slug: &str) -> Value {
    let j: String =
        sqlx::query_scalar("SELECT arquivos_permitidos_json FROM publicados WHERE slug = ?1")
            .bind(slug)
            .fetch_one(amb.srv.banco.pool_nucleo())
            .await
            .unwrap();
    serde_json::from_str(&j).unwrap()
}

async fn publicado(amb: &Ambiente, slug: &str) -> Option<(String, String, String)> {
    sqlx::query_as("SELECT modo, visibilidade, origem_rel FROM publicados WHERE slug = ?1")
        .bind(slug)
        .fetch_optional(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// `publicado criar`: `--de-manifesto` (esquema estrito, confinado à área, sem link) e pelas
/// opções; ensaio não grava nem copia; a foto (`modo: "foto"`) leva o principal e a pasta dele;
/// página sem `modo` vira `aovivo` da pasta inteira (`["*"]`) e `modo: "aovivo"` leva o `junto`;
/// `--modo aovivo` pelas opções (pasta inteira ou `--junto`); só `time`; `programa` vira porta e
/// responde `501` como a rota.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_criar_de_manifesto_e_pelas_opcoes() {
    let amb = ambiente().await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["hospedagem", "configurar"],
            "adm@exemplo.com",
            HOSPEDAGEM,
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    // Página do playground com a pasta dela.
    escrever(&area.join("playground/pag-a/index.html"), "<h1>a</h1>");
    escrever(&area.join("playground/pag-a/img/logo.svg"), "<svg/>");
    escrever(&area.join("playground/pag-a/.oculto"), "x");
    escrever(
        &area.join("playground/pag-a/nucleo-play.json"),
        &play(
            "pag-a",
            "pagina",
            ",\"modo\":\"foto\",\"entrada\":\"index.html\",\"publicado_em\":\"2026-12-05T15:10:00Z\"",
        ),
    );
    // Página com pasta em outro lugar da área.
    escrever(&area.join("conteudo/pag-b-pagina/index.html"), "<h1>b</h1>");
    escrever(&area.join("conteudo/pag-b-pagina/estilo.css"), "h1{}");
    escrever(
        &area.join("playground/pag-b/nucleo-play.json"),
        &play(
            "pag-b",
            "pagina",
            ",\"pasta\":\"conteudo/pag-b-pagina\",\"junto\":[]",
        ),
    );
    // Ao vivo com `junto` (cada nome vale pelo primeiro segmento) e com entrada que não é o
    // `index.html` (recusada: o ao vivo abre o `index.html` da pasta).
    escrever(&area.join("conteudo/pag-e/index.html"), "<h1>e</h1>");
    escrever(&area.join("conteudo/pag-e/midia/v.mp4"), "mp4");
    escrever(
        &area.join("playground/pag-e/nucleo-play.json"),
        &play(
            "pag-e",
            "pagina",
            ",\"modo\":\"aovivo\",\"pasta\":\"conteudo/pag-e\",\"junto\":[\"midia\",\"nunito.ttf\"]",
        ),
    );
    escrever(
        &area.join("playground/pag-f/nucleo-play.json"),
        &play(
            "pag-f",
            "pagina",
            ",\"pasta\":\"conteudo/pag-e\",\"entrada\":\"outra.html\"",
        ),
    );
    escrever(
        &area.join("playground/pag-g/nucleo-play.json"),
        &play(
            "pag-g",
            "pagina",
            ",\"modo\":\"aovivo\",\"pasta\":\"conteudo/pag-e\",\"junto\":[\".env\"]",
        ),
    );
    // Programa, campo desconhecido, acesso público e link simbólico.
    escrever(
        &area.join("playground/prog/nucleo-play.json"),
        &play("prog", "programa", ",\"dominio\":\"prog.exemplo.com\""),
    );
    escrever(
        &area.join("playground/ruim/nucleo-play.json"),
        &play("ruim", "pagina", ",\"comando\":\"rm -rf /\""),
    );
    escrever(
        &area.join("playground/aberta/nucleo-play.json"),
        &play("aberta", "pagina", "").replace("\"time\"", "\"publico\""),
    );
    std::os::unix::fs::symlink(area.join("playground/pag-a"), area.join("playground/link"))
        .unwrap();
    let fora = amb._dir.path().join("fora/nucleo-play.json");
    escrever(&fora, &play("fora", "pagina", ""));

    let criar = |campos: Vec<String>| {
        let mut c = vec!["--area".to_owned(), "trabalho".to_owned()];
        c.extend(campos);
        c
    };
    let rodar = |campos: Vec<String>| {
        let c = criar(campos);
        let refs: Vec<&str> = c.iter().map(String::as_str).collect();
        opcoes(&amb, &["publicado", "criar"], "adm@exemplo.com", &refs)
    };
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();

    // Ensaio: mapeia e mede, sem gravar nem copiar.
    let r = operar(
        &amb,
        &rodar(s(&[
            "--de-manifesto",
            "playground/pag-a/nucleo-play.json",
            "--visibilidade",
            "time",
            "--ensaiar",
        ])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["slug"], "pag-a", "{r}");
    assert_eq!(e["modo"], "foto", "{r}");
    assert_eq!(e["origem_rel"], "playground/pag-a/index.html", "{r}");
    assert_eq!(e["arquivos_permitidos"], json!(["img"]), "{r}");
    assert_eq!(e["itens"], 2, "{r}");
    assert_eq!(e["criaria"], true, "{r}");
    assert!(publicado(&amb, "pag-a").await.is_none(), "ensaio não grava");

    // De verdade, com caminho absoluto dentro da área.
    let abs = area.join("playground/pag-a/nucleo-play.json");
    let r = operar(
        &amb,
        &rodar(vec![
            "--de-manifesto".to_owned(),
            abs.to_str().unwrap().to_owned(),
            "--visibilidade".to_owned(),
            "time".to_owned(),
        ]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["foto"]["itens"], 2, "{r}");
    assert_eq!(
        publicado(&amb, "pag-a").await,
        Some((
            "foto".to_owned(),
            "time".to_owned(),
            "playground/pag-a/index.html".to_owned()
        ))
    );
    // Repetir o slug: o C4 recusa.
    let r = operar(
        &amb,
        &rodar(s(&["--de-manifesto", "playground/pag-a/nucleo-play.json"])),
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");

    // Pasta fora do playground (campo pasta), sem `modo`: ao vivo da pasta inteira. O ensaio
    // diz o modo e o alcance; a linha aponta para a pasta.
    let r = operar(
        &amb,
        &rodar(s(&[
            "--de-manifesto",
            "playground/pag-b/nucleo-play.json",
            "--ensaiar",
        ])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["modo"], "aovivo", "{r}");
    assert_eq!(e["origem_rel"], "conteudo/pag-b-pagina", "{r}");
    assert_eq!(e["arquivos_permitidos"], json!(["*"]), "{r}");
    assert_eq!(e["itens"], 2, "{r}");
    assert_eq!(e["criaria"], true, "{r}");
    let r = operar(
        &amb,
        &rodar(s(&["--de-manifesto", "playground/pag-b/nucleo-play.json"])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        publicado(&amb, "pag-b").await,
        Some((
            "aovivo".to_owned(),
            "time".to_owned(),
            "conteudo/pag-b-pagina".to_owned()
        ))
    );
    assert_eq!(permitidos(&amb, "pag-b").await, json!(["*"]));

    // `modo: "aovivo"` com `junto`: a entrada mais os nomes dados.
    let r = operar(
        &amb,
        &rodar(s(&["--de-manifesto", "playground/pag-e/nucleo-play.json"])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(publicado(&amb, "pag-e").await.unwrap().0, "aovivo");
    assert_eq!(
        permitidos(&amb, "pag-e").await,
        json!(["midia", "nunito.ttf"])
    );

    // Pelas opções, ao vivo: sem `--junto` a pasta inteira, com ele os nomes.
    let r = operar(
        &amb,
        &rodar(s(&[
            "--slug",
            "viva-toda",
            "--titulo",
            "Viva",
            "--modo",
            "aovivo",
            "--origem-rel",
            "conteudo/pag-e",
            "--visibilidade",
            "time",
        ])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        publicado(&amb, "viva-toda").await.unwrap().2,
        "conteudo/pag-e"
    );
    assert_eq!(permitidos(&amb, "viva-toda").await, json!(["*"]));
    let r = operar(
        &amb,
        &rodar(s(&[
            "--slug",
            "viva-junto",
            "--titulo",
            "Viva",
            "--modo",
            "aovivo",
            "--origem-rel",
            "conteudo/pag-e",
            "--junto",
            "midia, a.css",
        ])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    // O alcance é gravado em ordem (hash único por configuração, PUB-15).
    assert_eq!(
        permitidos(&amb, "viva-junto").await,
        json!(["a.css", "midia"])
    );

    // Pelas opções.
    escrever(&area.join("conteudo/pag-c/index.html"), "<h1>c</h1>");
    let r = operar(
        &amb,
        &rodar(s(&[
            "--slug",
            "pag-c",
            "--titulo",
            "Página C",
            "--modo",
            "foto",
            "--origem-rel",
            "conteudo/pag-c",
            "--visibilidade",
            "time",
        ])),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(publicado(&amb, "pag-c").await.is_some());

    // Recusas.
    let casos: Vec<(Vec<String>, &str)> = vec![
        (
            s(&["--de-manifesto", "playground/prog/nucleo-play.json"]),
            "501",
        ),
        (
            s(&["--de-manifesto", "playground/ruim/nucleo-play.json"]),
            "publicado.manifesto_invalido",
        ),
        (
            s(&["--de-manifesto", "playground/aberta/nucleo-play.json"]),
            "publicado.visibilidade_so_time",
        ),
        (
            s(&["--de-manifesto", "playground/link/nucleo-play.json"]),
            "publicado.manifesto_symlink_proibido",
        ),
        (
            vec![
                "--de-manifesto".to_owned(),
                fora.to_str().unwrap().to_owned(),
            ],
            "publicado.manifesto_fora_da_area",
        ),
        (
            s(&["--de-manifesto", "playground/../fora/nucleo-play.json"]),
            "publicado.manifesto_fora_da_area",
        ),
        (
            s(&["--de-manifesto", "playground/pag-a/index.html"]),
            "publicado.manifesto_invalido",
        ),
        (
            s(&[
                "--de-manifesto",
                "playground/pag-a/nucleo-play.json",
                "--visibilidade",
                "publico",
            ]),
            "publicado.visibilidade_so_time",
        ),
        (
            s(&[
                "--de-manifesto",
                "playground/pag-a/nucleo-play.json",
                "--slug",
                "outro",
            ]),
            "pedido.invalido",
        ),
        (
            s(&[
                "--slug",
                "pag-d",
                "--titulo",
                "D",
                "--modo",
                "foto",
                "--origem-rel",
                "conteudo/nao-existe",
            ]),
            "publicado.origem_invalida",
        ),
        (
            s(&["--de-manifesto", "playground/pag-f/nucleo-play.json"]),
            "publicado.origem_invalida",
        ),
        (
            s(&["--de-manifesto", "playground/pag-g/nucleo-play.json"]),
            "publicado.origem_invalida",
        ),
        (
            s(&[
                "--de-manifesto",
                "playground/pag-e/nucleo-play.json",
                "--junto",
                "x",
            ]),
            "pedido.invalido",
        ),
        (
            s(&[
                "--slug",
                "pag-h",
                "--titulo",
                "H",
                "--modo",
                "foto",
                "--origem-rel",
                "conteudo/pag-e",
                "--junto",
                "midia",
            ]),
            "pedido.invalido",
        ),
        (
            s(&[
                "--slug",
                "pag-i",
                "--titulo",
                "I",
                "--modo",
                "aovivo",
                "--origem-rel",
                "conteudo/pag-e",
                "--junto",
                "*,midia",
            ]),
            "publicado.origem_invalida",
        ),
    ];
    for (campos, esperado) in casos {
        let r = operar(&amb, &rodar(campos.clone())).await;
        assert_eq!(r["ok"], false, "{campos:?}: {r}");
        if esperado == "501" {
            assert_eq!(r["status"], 501, "{campos:?}: {r}");
        } else {
            assert_eq!(r["erro"]["codigo"], esperado, "{campos:?}: {r}");
        }
    }
    assert!(publicado(&amb, "prog").await.is_none());
    assert!(publicado(&amb, "ruim").await.is_none());
}

/// Ensaio do `publicado criar --de-manifesto` dos `playground/*/nucleo-play.json` reais
/// contra o banco de teste, com a área `trabalho` apontando para a área real (só leitura):
/// `NUCLEO_PLAY_AREA=/srv/exemplo/areas/trabalho cargo test -p servico --test
/// operador_local ensaio_dos_play_de_manifesto -- --nocapture`. Sem a variável, não faz nada.
/// Imprime uma linha por arquivo; não falha por página recusada (o resultado é o relatório).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensaio_dos_play_de_manifesto() {
    let Ok(area) = std::env::var("NUCLEO_PLAY_AREA") else {
        eprintln!("NUCLEO_PLAY_AREA ausente: ensaio dos nucleo-play.json pulado");
        return;
    };
    let amb = ambiente_cfg(false, Some(std::path::PathBuf::from(&area))).await;
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["hospedagem", "configurar"],
            "adm@exemplo.com",
            HOSPEDAGEM,
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let mut nomes: Vec<String> = std::fs::read_dir(std::path::Path::new(&area).join("playground"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().join("nucleo-play.json").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    nomes.sort();
    let (mut criaria, mut nao) = (0, 0);
    for n in &nomes {
        let rel = format!("playground/{n}/nucleo-play.json");
        let r = operar(
            &amb,
            &opcoes(
                &amb,
                &["publicado", "criar"],
                "adm@exemplo.com",
                &["--area", "trabalho", "--de-manifesto", &rel, "--ensaiar"],
            ),
        )
        .await;
        let e = &r["resultado"];
        if r["ok"] == true && e["criaria"] == true {
            criaria += 1;
        } else {
            nao += 1;
        }
        println!(
            "PLAY {n}: ok={} criaria={} origem={} vizinhos={} itens={} bytes={} motivos={} erro={}",
            r["ok"],
            e["criaria"],
            e["origem_rel"],
            e["arquivos_permitidos"].as_array().map_or(0, Vec::len),
            e["itens"],
            e["tamanho_bytes"],
            e["motivos"],
            r["erro"]
        );
    }
    println!("PLAY total={} criaria={criaria} nao={nao}", nomes.len());
    assert!(!nomes.is_empty());
}

// =========================================================================
// : hospedagem por caminho
// =========================================================================

/// Os hosts de produção (dúvidas -): portal, host por caminho e host de webhook.
const PORTAL_PROD: &str = "corppane.exemplo.com";
const CAMINHO_PROD: &str = "app.exemplo.com";
const HOOKS_PROD: &str = "nucleo-hooks.exemplo.com";

async fn caminho_gravado(amb: &Ambiente) -> Option<(String, String, String, Option<String>, i64)> {
    sqlx::query_as(
        "SELECT dominio_portal, dominio_apps, dominio_publicados, host_hospedagem, mesmo_site_aceito \
           FROM hospedagem_config WHERE id = 1",
    )
    .fetch_optional(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// `hospedagem configurar --modo caminho` com os hosts de produção: irmão do portal só com
/// `--mesmo-site-aceito`; nunca igual, pai ou filho do portal ou do host de webhook; não mistura
/// com `--apps`/`--publicados`; ensaio não grava; gravado, sai `modo: caminho` com apps e
/// publicados vazios, auditado; voltar a `subdominio` zera o host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hospedagem_por_caminho_ensaio_e_gravacao() {
    let amb = ambiente_hooks(&[HOOKS_PROD]).await;
    let caminho = |host: &'static str, extra: &[&'static str]| {
        let mut c = vec!["--modo", "caminho", "--portal", PORTAL_PROD, "--host", host];
        c.extend_from_slice(extra);
        c
    };

    // Sem `--mesmo-site-aceito`, o irmão no mesmo eTLD+1 é recusado.
    let r = configurar(&amb, &caminho(CAMINHO_PROD, &["--ensaiar"])).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(
        r["erro"]["codigo"], "hospedagem.dominios_nao_distintos",
        "{r}"
    );

    // Igual, pai ou filho do portal, ou do host de webhook: recusado mesmo com a opção.
    for ruim in [
        PORTAL_PROD,
        "exemplo.com",
        "x.corppane.exemplo.com",
        HOOKS_PROD,
        "a.nucleo-hooks.exemplo.com",
    ] {
        let r = configurar(&amb, &caminho(ruim, &["--mesmo-site-aceito", "--ensaiar"])).await;
        assert_eq!(r["ok"], false, "{ruim}: {r}");
        assert_eq!(
            r["erro"]["codigo"], "hospedagem.dominios_nao_distintos",
            "{ruim}: {r}"
        );
    }
    // Não mistura os modos.
    let mut c = caminho(CAMINHO_PROD, &["--mesmo-site-aceito", "--ensaiar"]);
    c.extend(["--apps", "corppane.app"]);
    let r = configurar(&amb, &c).await;
    assert_eq!(r["ok"], false, "{r}");
    let r = configurar(
        &amb,
        &[
            "--portal",
            PORTAL_PROD,
            "--apps",
            "corppane.app",
            "--publicados",
            "corppane.dev",
            "--host",
            CAMINHO_PROD,
            "--ensaiar",
        ],
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    let r = configurar(
        &amb,
        &[
            "--modo",
            "outro",
            "--portal",
            PORTAL_PROD,
            "--host",
            CAMINHO_PROD,
            "--ensaiar",
        ],
    )
    .await;
    assert_eq!(r["ok"], false, "{r}");
    assert!(caminho_gravado(&amb).await.is_none());

    // Ensaio com a opção: passa, mostra o diff, não grava.
    let r = configurar(
        &amb,
        &caminho(CAMINHO_PROD, &["--mesmo-site-aceito", "--ensaiar"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["ficaria"]["modo"], "caminho", "{r}");
    assert_eq!(e["ficaria"]["host_hospedagem"], CAMINHO_PROD, "{r}");
    assert_eq!(e["ficaria"]["dominio_apps"], "", "{r}");
    assert_eq!(e["ficaria"]["dominio_publicados"], "", "{r}");
    assert_eq!(e["diff"]["host_hospedagem"]["depois"], CAMINHO_PROD, "{r}");
    assert!(caminho_gravado(&amb).await.is_none(), "ensaio não grava");

    // De verdade.
    let r = configurar(&amb, &caminho(CAMINHO_PROD, &["--mesmo-site-aceito"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["gravado"]["modo"], "caminho", "{r}");
    assert_eq!(
        caminho_gravado(&amb).await,
        Some((
            PORTAL_PROD.to_owned(),
            String::new(),
            String::new(),
            Some(CAMINHO_PROD.to_owned()),
            1
        ))
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE acao = 'hospedagem.config.salvar' \
          AND email = 'adm@exemplo.com' AND detalhe LIKE '%host_hospedagem=app.exemplo.com%'",
    )
    .fetch_one(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    assert_eq!(n, 1, "auditoria");
    // De novo igual: sem diff.
    let r = configurar(
        &amb,
        &caminho(CAMINHO_PROD, &["--mesmo-site-aceito", "--ensaiar"]),
    )
    .await;
    assert_eq!(r["resultado"]["muda"], false, "{r}");

    // Voltar ao modo subdomínio zera o host.
    let r = configurar(&amb, HOSPEDAGEM).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["diff"]["modo"]["antes"], "caminho", "{r}");
    assert_eq!(
        caminho_gravado(&amb).await,
        Some((
            PORTAL_PROD.to_owned(),
            "corppane.app".to_owned(),
            "corppane.dev".to_owned(),
            None,
            0
        ))
    );
}

/// `publicado criar --de-manifesto` no modo caminho: o ensaio não acusa falta de domínio de
/// publicados, e o criado (ao vivo: o manifesto não traz `modo`) sai com `endereco` em
/// `https://app.exemplo.com/<slug>/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_criar_de_manifesto_no_modo_caminho() {
    let amb = ambiente_hooks(&[HOOKS_PROD]).await;
    let r = configurar(
        &amb,
        &[
            "--modo",
            "caminho",
            "--portal",
            PORTAL_PROD,
            "--host",
            CAMINHO_PROD,
            "--mesmo-site-aceito",
        ],
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    escrever(&area.join("playground/pag-c/index.html"), "<h1>c</h1>");
    escrever(
        &area.join("playground/pag-c/nucleo-play.json"),
        &play("pag-c", "pagina", ",\"entrada\":\"index.html\""),
    );
    let campos = [
        "--area",
        "trabalho",
        "--de-manifesto",
        "playground/pag-c/nucleo-play.json",
    ];
    let mut ensaio = campos.to_vec();
    ensaio.push("--ensaiar");
    let r = operar(
        &amb,
        &opcoes(&amb, &["publicado", "criar"], "adm@exemplo.com", &ensaio),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["criaria"], true, "{r}");
    assert_eq!(
        r["resultado"]["endereco"], "https://app.exemplo.com/pag-c/",
        "{r}"
    );
    assert!(publicado(&amb, "pag-c").await.is_none(), "ensaio não grava");

    let r = operar(
        &amb,
        &opcoes(&amb, &["publicado", "criar"], "adm@exemplo.com", &campos),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        r["resultado"]["endereco"], "https://app.exemplo.com/pag-c/",
        "{r}"
    );
    // Página sem `modo`: ao vivo da pasta.
    let (modo, vis, origem) = publicado(&amb, "pag-c").await.expect("criado");
    assert_eq!(
        (modo.as_str(), vis.as_str(), origem.as_str()),
        ("aovivo", "time", "playground/pag-c")
    );
}

// =========================================================================
// : apps T5 na fase dupla (segredo e chaves pelo operador, timers desligados)
// =========================================================================

/// Manifesto de app com as duas chaves obrigatórias que o `achados` pede.
fn manifesto_com_chaves(nome: &str, porta: u16) -> Value {
    let mut m = manifesto_app(nome, porta, true);
    m["chaves"] = json!([
        { "nome": "HP_DATABASE_URL", "obrigatoria": true, "descricao": "Banco" },
        { "nome": "BOT_API_KEY", "obrigatoria": true, "descricao": "Bot" },
    ]);
    m
}

async fn publicar_app_t(amb: &Ambiente, app: &str, manifesto: &str, extra: &[&str]) -> Value {
    let mut campos = vec!["--app", app, "--manifesto", manifesto];
    campos.extend_from_slice(extra);
    operar(amb, &opcoes(amb, &["app", "publicar"], "adm", &campos)).await
}

/// `(enc da chave de identidade, enc em apps_hospedados)`.
async fn encs_identidade(amb: &Ambiente, app: &str) -> (Option<String>, Option<String>) {
    let pool = amb.srv.banco.pool_nucleo();
    let chave: Option<String> = sqlx::query_scalar(
        "SELECT valor_enc FROM chaves_cofre \
          WHERE escopo = 'app' AND dono_ou_app_id = ?1 AND nome = 'NUCLEO_IDENTIDADE_APP'",
    )
    .bind(app)
    .fetch_optional(pool)
    .await
    .unwrap();
    let app_enc: Option<String> =
        sqlx::query_scalar("SELECT segredo_hmac_enc FROM apps_hospedados WHERE slug = ?1")
            .bind(app)
            .fetch_optional(pool)
            .await
            .unwrap();
    (chave, app_enc)
}

/// O segredo com que o proxy e a ponte assinam a identidade para o app (o mesmo caminho do
/// `c4_proxy_caminho`: `segredo_hmac_enc` aberto no escopo `app:<slug>`).
async fn segredo_de_assinatura(amb: &Ambiente, app: &str) -> String {
    use nucleo_fundacao::cofre::EscopoCofre;
    let (_, enc) = encs_identidade(amb, app).await;
    let nucleo = amb.srv.nucleo().unwrap().clone();
    nucleo
        .cofre
        .abrir_no_escopo(
            &EscopoCofre::Personalizado {
                escopo: "app".to_owned(),
                id: app.to_owned(),
            },
            &enc.unwrap(),
        )
        .unwrap()
}

/// `cofre gravar --escopo app:<app>`: o app tem de existir (registrado ou com
/// `--manifesto` dele); só chave declarada ou o segredo de identidade reservado; mesmas recusas
/// do escopo pessoal/time; depois de gravar o segredo e as chaves que faltavam, o ensaio do
/// `app publicar` dá `publicaria: true`, a publicação adota o segredo importado (o proxy assina
/// com ele) e a troca com `--substituir` já vale para o app registrado. O valor não vaza.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cofre_gravar_app_segredo_e_chaves_ate_publicaria() {
    let amb = ambiente().await;
    let raiz_area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    std::fs::create_dir_all(raiz_area.join("apps/achados-t")).unwrap();
    let man = arquivo_manifesto(
        &amb,
        "achados.json",
        &manifesto_com_chaves("achados-t", 18901),
    );
    let outro = arquivo_manifesto(&amb, "outro.json", &manifesto_com_chaves("outro-t", 18902));
    let seg1 = "segredo-identidade-6250-primeiro-0123456789abcdef";
    let seg2 = "segredo-identidade-6250-segundo-fedcba9876543210";
    let banco = "postgres://u:senha-6250-banco@h/db";
    let bot = "bot-6250-chave-Kq8";
    let app = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut v = vec!["--escopo", "app:achados-t"];
        v.extend_from_slice(extra);
        v
    };

    // Ensaio antes: as duas chaves faltam e o segredo seria novo.
    let r = publicar_app_t(&amb, "achados-t", &man, &["--ensaiar"]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["publicaria"], false, "{r}");
    assert_eq!(
        r["resultado"]["chaves_faltantes"],
        json!(["HP_DATABASE_URL", "BOT_API_KEY"]),
        "{r}"
    );
    assert_eq!(r["resultado"]["segredo_identidade"], "novo", "{r}");

    // App não registrado e sem manifesto: 404.
    let (saida, ok) = cofre_cli(&amb, &app(&["--nome", "BOT_API_KEY"]), bot).unwrap();
    assert!(!ok, "{saida}");
    assert!(saida.contains("app.nao_encontrado"), "{saida}");
    assert!(!saida.contains(bot));

    // Sem cofre local do time: 409 próprio.
    let (saida, ok) = cofre_cli(
        &amb,
        &[
            "--escopo",
            "app:achados-t",
            "--nome",
            "BOT_API_KEY",
            "--manifesto",
            &man,
        ],
        bot,
    )
    .unwrap();
    assert!(!ok, "{saida}");
    assert!(saida.contains("cofre.sem_cofre_local"), "{saida}");
    let cofre_time = cofre_local(&amb, ADM, true).await;

    // Manifesto de outro app, chave não declarada, nome reservado e segredo curto: recusa.
    for (campos, entrada, codigo) in [
        (
            vec!["--nome", "BOT_API_KEY", "--manifesto", outro.as_str()],
            bot,
            "app.manifesto_invalido",
        ),
        (
            vec!["--nome", "NAO_DECLARADA", "--manifesto", man.as_str()],
            bot,
            "app.chave_nao_declarada",
        ),
        (
            vec!["--nome", "NUCLEO_OUTRA", "--manifesto", man.as_str()],
            bot,
            "\"status\": 400",
        ),
        (
            vec![
                "--nome",
                "NUCLEO_IDENTIDADE_APP",
                "--manifesto",
                man.as_str(),
            ],
            "curto-demais",
            "\"status\": 400",
        ),
    ] {
        let mut c = vec!["--escopo", "app:achados-t"];
        c.extend(campos);
        let (saida, ok) = cofre_cli(&amb, &c, entrada).unwrap();
        assert!(!ok, "{saida}");
        assert!(saida.contains(codigo), "{codigo}: {saida}");
        assert!(!saida.contains(entrada));
    }

    // Ensaio do segredo: diz que criaria e que o app ainda não está registrado; nada gravado.
    let ident = |extra: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = [
            "--escopo",
            "app:achados-t",
            "--nome",
            "NUCLEO_IDENTIDADE_APP",
            "--manifesto",
            man.as_str(),
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };
    let c = ident(&["--ensaiar"]);
    let c: Vec<&str> = c.iter().map(String::as_str).collect();
    let (saida, ok) = cofre_cli(&amb, &c, seg1).unwrap();
    assert!(ok, "{saida}");
    let r: Value = serde_json::from_str(&saida).unwrap();
    assert_eq!(r["resultado"]["acao"], "criaria", "{r}");
    assert_eq!(r["resultado"]["adotaria_no_app"], false, "{r}");
    assert_eq!(encs_identidade(&amb, "achados-t").await, (None, None));
    assert_eq!(provas_do_operador(&amb).await, 0);

    // Grava o segredo e as duas chaves.
    let c = ident(&[]);
    let c: Vec<&str> = c.iter().map(String::as_str).collect();
    let (saida, ok) = cofre_cli(&amb, &c, &format!("{seg1}\n")).unwrap();
    assert!(ok, "{saida}");
    assert!(!saida.contains(seg1));
    let r: Value = serde_json::from_str(&saida).unwrap();
    assert_eq!(r["resultado"]["acao"], "criada", "{r}");
    assert_eq!(r["resultado"]["escopo"], "app:achados-t", "{r}");
    assert_eq!(r["resultado"]["adotado_no_app"], false, "{r}");
    for (nome, valor) in [("HP_DATABASE_URL", banco), ("BOT_API_KEY", bot)] {
        let (saida, ok) = cofre_cli(
            &amb,
            &[
                "--escopo",
                "app:achados-t",
                "--nome",
                nome,
                "--manifesto",
                &man,
            ],
            valor,
        )
        .unwrap();
        assert!(ok, "{saida}");
        assert!(!saida.contains(valor));
    }
    let (cofre_gravado, n): (String, i64) = sqlx::query_as(
        "SELECT MIN(cofre_id), COUNT(*) FROM chaves_cofre \
          WHERE escopo = 'app' AND dono_ou_app_id = 'achados-t'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!((cofre_gravado.as_str(), n), (cofre_time.as_str(), 3));

    // De novo sem --substituir: 409.
    let (saida, ok) = cofre_cli(&amb, &c, seg2).unwrap();
    assert!(!ok, "{saida}");
    assert!(saida.contains("chave.ja_existe"), "{saida}");

    // Ensaio do publicar: agora publicaria, com o segredo importado e as tarefas desligadas.
    let r = publicar_app_t(
        &amb,
        "achados-t",
        &man,
        &["--tarefas", "desligadas", "--ensaiar"],
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["publicaria"], true, "{r}");
    assert_eq!(e["chaves_faltantes"], json!([]), "{r}");
    assert_eq!(e["segredo_identidade"], "importado", "{r}");
    assert_eq!(e["tarefas"], "desligadas", "{r}");

    // Publica: o app assina com o segredo importado.
    let r = publicar_app_t(&amb, "achados-t", &man, &["--tarefas", "desligadas"]).await;
    assert_eq!(r["ok"], true, "{r}");
    let (chave, app_enc) = encs_identidade(&amb, "achados-t").await;
    assert_eq!(chave, app_enc);
    assert_eq!(segredo_de_assinatura(&amb, "achados-t").await, seg1);

    // Troca com --substituir e app registrado: vale na hora, sem republicar.
    let c = ident(&["--substituir"]);
    let c: Vec<&str> = c.iter().map(String::as_str).collect();
    let (saida, ok) = cofre_cli(&amb, &c, seg2).unwrap();
    assert!(ok, "{saida}");
    let r: Value = serde_json::from_str(&saida).unwrap();
    assert_eq!(r["resultado"]["acao"], "substituida", "{r}");
    assert_eq!(r["resultado"]["adotado_no_app"], true, "{r}");
    assert_eq!(segredo_de_assinatura(&amb, "achados-t").await, seg2);

    // Registrado, a chave declarada grava sem --manifesto.
    let (saida, ok) = cofre_cli(
        &amb,
        &[
            "--escopo",
            "app:achados-t",
            "--nome",
            "BOT_API_KEY",
            "--substituir",
        ],
        "bot-6250-chave-nova-Zp3",
    )
    .unwrap();
    assert!(ok, "{saida}");

    // Republicar preserva o segredo importado.
    let r = publicar_app_t(&amb, "achados-t", &man, &["--tarefas", "desligadas"]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(segredo_de_assinatura(&amb, "achados-t").await, seg2);

    // Nenhum valor em auditoria, log, outras tabelas ou arquivos.
    let regs = serde_json::to_string(&registros_operador(&amb.srv).await).unwrap();
    assert!(regs.contains("app:achados-t"), "{regs}");
    for v in [seg1, seg2, banco, bot] {
        assert!(!regs.contains(v), "{v} na auditoria");
        assert_eq!(
            achar_em_todas_as_tabelas(amb.srv.banco.pool_nucleo(), v).await,
            Vec::<String>::new()
        );
        assert_eq!(
            achar_em_arquivos(amb._dir.path(), v.as_bytes()),
            Vec::<String>::new()
        );
        let log = serde_json::to_string(&*amb.log.lock().unwrap()).unwrap();
        assert!(!log.contains(v));
    }
}

async fn timers_estado(amb: &Ambiente, app: &str) -> Vec<(String, i64, String)> {
    sqlx::query_as(
        "SELECT id, ligada, suspensa_por FROM agenda_itens \
          WHERE tipo = 'app_timer' AND app_slug = ?1 ORDER BY id",
    )
    .bind(app)
    .fetch_all(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// Ids de `app_timer` do app que o motor novo dispararia até `ate_s`.
async fn disparariam(amb: &Ambiente, app: &str, ate_s: i64) -> Vec<String> {
    let nucleo = amb.srv.nucleo().unwrap().clone();
    let mut ids: Vec<String> = nucleo
        .c6
        .listar_itens_elegiveis(ate_s, 500)
        .await
        .unwrap()
        .into_iter()
        .filter(|i| i.app_slug.as_deref() == Some(app))
        .map(|i| i.id)
        .collect();
    ids.sort();
    ids
}

/// `app publicar --tarefas desligadas` cria os `app_timer` selados mas desligados (nenhum é
/// elegível ao disparo); `app tarefas ligar` recusa enquanto o núcleo não roda o processo do app
/// , e ligados pelo C6 eles disparam; `desligar` para, `--tarefa` mexe em um só, e o
/// ensaio diz o que mudaria sem mudar. Sem a opção, publicar liga como sempre.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_tarefas_desligadas_nao_disparam_e_ligar_dispara() {
    let amb = ambiente().await;
    let raiz_area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    std::fs::create_dir_all(raiz_area.join("apps/fila-t")).unwrap();
    let man = arquivo_manifesto(&amb, "fila.json", &manifesto_app("fila-t", 18911, true));
    let daqui_2_dias = util::agora_unix() + 2 * 86_400;
    let todos = vec![
        "app_timer:fila-t:backup".to_owned(),
        "app_timer:fila-t:sincronizar".to_owned(),
    ];

    // Parser: terceira palavra obrigatória.
    let s = amb.soquete.to_str().unwrap().to_owned();
    let e = cli::parsear_args(&args(&[
        "app",
        "tarefas",
        "--soquete",
        &s,
        "--pessoa",
        "adm",
        "--app",
        "fila-t",
    ]))
    .unwrap_err();
    assert!(e.contains("ligar ou desligar"), "{e}");
    let op = cli::parsear_args(&args(&[
        "app",
        "tarefas",
        "ligar",
        "--soquete",
        &s,
        "--pessoa",
        "adm",
        "--app",
        "fila-t",
    ]))
    .unwrap();
    assert_eq!(op.dados["operacao"], "ligar");

    // `--tarefas` com valor desconhecido: 400.
    let r = publicar_app_t(&amb, "fila-t", &man, &["--tarefas", "talvez", "--ensaiar"]).await;
    assert_eq!(r["status"], 400, "{r}");

    // Sem tarefas publicadas: 404.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "tarefas", "ligar"],
            "adm",
            &["--app", "fila-t"],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "app.sem_tarefas", "{r}");

    let r = publicar_app_t(&amb, "fila-t", &man, &["--tarefas", "desligadas"]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        timers_estado(&amb, "fila-t").await,
        vec![
            (todos[0].clone(), 0, "manual".to_owned()),
            (todos[1].clone(), 0, "manual".to_owned()),
        ]
    );
    assert!(disparariam(&amb, "fila-t", daqui_2_dias).await.is_empty());
    let selados = contar(
        &amb.srv,
        "SELECT COUNT(*) FROM agenda_scripts WHERE item_id LIKE 'app_timer:fila-t:%' \
          AND estado_aprovacao = 'aprovado'",
    )
    .await;
    assert_eq!(selados, 2, "selados e aprovados, só desligados");

    // Ligar (e o ensaio dele) recusa enquanto o núcleo não roda o processo do app.
    for extra in [
        &["--app", "fila-t", "--ensaiar"][..],
        &["--app", "fila-t"][..],
    ] {
        let r = operar(
            &amb,
            &opcoes(&amb, &["app", "tarefas", "ligar"], "adm", extra),
        )
        .await;
        assert_eq!(r["status"], 409, "{r}");
        assert_eq!(r["erro"]["codigo"], "app.sem_processo_no_nucleo", "{r}");
    }
    assert!(disparariam(&amb, "fila-t", daqui_2_dias).await.is_empty());

    // O que o runtime de apps fará ao ligar (o pausar/ligar do C6): os selos valem e disparam.
    let nucleo = amb.srv.nucleo().unwrap().clone();
    for id in &todos {
        let item = nucleo.c6.obter_item(id).await.unwrap().unwrap();
        nucleo
            .c6
            .pausar_ou_ligar_item(
                &item.id,
                &item.etag,
                true,
                "adm",
                "teste",
                "teste",
                util::agora_unix(),
            )
            .await
            .unwrap();
    }
    assert_eq!(disparariam(&amb, "fila-t", daqui_2_dias).await, todos);

    // Ensaio do desligar: diz que os dois mudariam, sem mudar.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "tarefas", "desligar"],
            "adm",
            &["--app", "fila-t", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["mudariam"], 2, "{r}");
    assert_eq!(disparariam(&amb, "fila-t", daqui_2_dias).await, todos);

    // Desligar só o backup; tarefa inexistente dá 404.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "tarefas", "desligar"],
            "adm",
            &["--app", "fila-t", "--tarefa", "backup"],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        disparariam(&amb, "fila-t", daqui_2_dias).await,
        vec![todos[1].clone()]
    );
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "tarefas", "desligar"],
            "adm",
            &["--app", "fila-t", "--tarefa", "nao-ha"],
        ),
    )
    .await;
    assert_eq!(r["erro"]["codigo"], "app.tarefa_nao_encontrada", "{r}");

    // Republicar com --tarefas desligadas desliga de novo; sem a opção, liga como sempre.
    let r = publicar_app_t(&amb, "fila-t", &man, &["--tarefas", "desligadas"]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(disparariam(&amb, "fila-t", daqui_2_dias).await.is_empty());
    let r = publicar_app_t(&amb, "fila-t", &man, &[]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(timers_ligados(&amb, "fila-t").await, todos);

    // A auditoria do operador registra o tarefas.
    let regs = serde_json::to_string(&registros_operador(&amb.srv).await).unwrap();
    assert!(regs.contains("\"acao\":\"tarefas\""), "{regs}");
}

fn nome_do_no(amb: &Ambiente) -> Value {
    amb.srv
        .banco
        .ler::<Value>(NOS, "no-adm")
        .unwrap()
        .unwrap()
        .get("nome")
        .cloned()
        .unwrap_or(Value::Null)
}

///  (Leo): o nome de exibição do nó sem sessão de tela, pelo miolo do
/// `PATCH /api/v1/nos/{no}`: ensaio não grava, grava com `origem` na auditoria, `--limpar` volta
/// ao hostname e o nome passa pela mesma conferência da rota.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_renomear_pelo_operador_5941() {
    let amb = ambiente().await;
    let renomear = |campos: &[&str]| opcoes(&amb, &["no", "renomear"], "adm@exemplo.com", campos);

    let r = operar(
        &amb,
        &renomear(&["--no", "no-adm", "--nome", "kvm-1", "--ensaiar"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(r["resultado"]["nome"], "kvm-1", "{r}");
    assert!(r["resultado"]["antes"].is_null(), "{r}");
    assert_eq!(r["resultado"]["maquina"], "maq-no-adm", "{r}");
    assert!(nome_do_no(&amb).is_null(), "ensaio gravou");

    let r = operar(&amb, &renomear(&["--no", "no-adm", "--nome", "  kvm-1 "])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(r["resultado"]["ensaio"].is_null(), "{r}");
    assert_eq!(r["resultado"]["nome"], "kvm-1", "{r}");
    assert_eq!(nome_do_no(&amb), "kvm-1");
    let s2 = amb.srv.clone();
    let aud: Vec<Value> = tokio::task::spawn_blocking(move || s2.banco.auditoria().unwrap())
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r["tipo"] == "no.renomeado")
        .collect();
    assert_eq!(aud.len(), 1, "{aud:?}");
    assert_eq!(aud[0]["origem"], "operador_local");
    assert_eq!(aud[0]["por"], "adm@exemplo.com");
    assert_eq!(aud[0]["nome"], "kvm-1");
    assert!(
        registros_operador(&amb.srv)
            .await
            .iter()
            .any(|r| r.to_string().contains("renomear")),
        "o pedido do operador não foi auditado"
    );

    // Recusas: nenhuma muda o nome. Nome fora da regra da rota sai com o código da rota
    // (`pedido.invalido`); combinação de opções errada, com o do operador.
    let longo = "x".repeat(41);
    for (campos, codigo) in [
        (
            vec!["--no", "no-adm", "--nome", "kvm\u{7}2"],
            "pedido.invalido",
        ),
        (
            vec!["--no", "no-adm", "--nome", longo.as_str()],
            "pedido.invalido",
        ),
        (vec!["--no", "no-adm", "--nome", " "], "requisicao.invalida"),
        (
            vec!["--no", "no-adm", "--nome", "kvm-2", "--limpar"],
            "requisicao.invalida",
        ),
        (vec!["--no", "no-adm"], "requisicao.invalida"),
    ] {
        let r = operar(&amb, &renomear(&campos)).await;
        assert_eq!(r["ok"], false, "{campos:?}: {r}");
        assert_eq!(r["status"], 400, "{campos:?}: {r}");
        assert_eq!(r["erro"]["codigo"], codigo, "{campos:?}: {r}");
    }
    let r = operar(&amb, &renomear(&["--no", "no-sumido", "--nome", "kvm-2"])).await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["no", "renomear"],
            "ana@exemplo.com",
            &["--no", "no-adm", "--nome", "kvm-2"],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
    assert_eq!(nome_do_no(&amb), "kvm-1");

    // `--limpar` volta ao hostname.
    let r = operar(&amb, &renomear(&["--no", "no-adm", "--limpar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(r["resultado"]["nome"].is_null(), "{r}");
    assert!(nome_do_no(&amb).is_null());
}

// ------------------------------------------------------------: o que só a tela fazia

/// Desafios Nível 3 `admin_nivel3` da pessoa `adm` para uma ação.
async fn provas_n3(amb: &Ambiente, acao: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_desafios WHERE pessoa = 'adm' AND tipo = 'admin_nivel3' \
          AND acao_codigo = ?1",
    )
    .bind(acao)
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// Detalhes de `registro` (auditoria do C4, em `eventos.db`) de uma ação num alvo.
async fn registro_c4(amb: &Ambiente, acao: &str, alvo: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT detalhe FROM registro WHERE acao = ?1 AND alvo = ?2 ORDER BY id")
        .bind(acao)
        .bind(alvo)
        .fetch_all(amb.srv.banco.pool_eventos())
        .await
        .unwrap()
}

async fn estado_app(amb: &Ambiente, app: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM apps_hospedados WHERE slug = ?1")
        .bind(app)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// App `app` publicado pelo operador (manifesto com os dois timers), pasta criada na área.
async fn app_no_ar(amb: &Ambiente, app: &str, porta: u16) -> String {
    let raiz_area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    std::fs::create_dir_all(raiz_area.join(format!("apps/{app}"))).unwrap();
    let m = arquivo_manifesto(
        amb,
        &format!("{app}.json"),
        &manifesto_app(app, porta, true),
    );
    let r = publicar_app_t(amb, app, &m, &[]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_app(amb, app).await, "no_ar");
    m
}

///  `app parar`: ensaio diz o estado e o que cairia sem prova nem gravação; parar grava
/// `parado`, desliga os `app_timer` e gasta uma prova `apps.parar` gerada pelo operador, pelo
/// miolo da rota (auditoria `app.parar` do C4); religar é `app publicar`; recusas de app
/// inexistente e de quem não administra.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_parar_pelo_operador_5941() {
    let amb = ambiente().await;
    let m = app_no_ar(&amb, "parar-t", 18901).await;
    let parar = |campos: &[&str]| opcoes(&amb, &["app", "parar"], "adm", campos);

    let r = operar(&amb, &parar(&["--app", "parar-t", "--ensaiar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["estado_atual"], "no_ar", "{r}");
    assert_eq!(e["timers_ligados"], 2, "{r}");
    assert_eq!(e["pararia"], true, "{r}");
    assert_eq!(estado_app(&amb, "parar-t").await, "no_ar", "ensaio gravou");
    assert_eq!(timers_ligados(&amb, "parar-t").await.len(), 2);
    assert_eq!(
        provas_n3(&amb, "apps.parar").await,
        0,
        "ensaio gastou prova"
    );

    let r = operar(&amb, &parar(&["--app", "parar-t"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["estado"], "parado", "{r}");
    assert_eq!(r["resultado"]["timers_suspensos"], 2, "{r}");
    assert_eq!(r["resultado"]["unidade"], "sem_ajudante", "{r}");
    assert_eq!(estado_app(&amb, "parar-t").await, "parado");
    assert!(timers_ligados(&amb, "parar-t").await.is_empty());
    assert_eq!(provas_n3(&amb, "apps.parar").await, 1);
    assert_eq!(registro_c4(&amb, "app.parar", "parar-t").await.len(), 1);
    assert!(
        registros_operador(&amb.srv)
            .await
            .iter()
            .any(|r| r["grupo"] == "app" && r["acao"] == "parar" && r["resultado"] == "ok"),
        "o pedido do operador não foi auditado"
    );

    // Recusas: nenhuma gasta prova.
    let r = operar(&amb, &parar(&["--app", "nao-existe"])).await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(&amb, &parar(&["--app", "Inválido!"])).await;
    assert_eq!(r["status"], 400, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "parar"],
            "ana@exemplo.com",
            &["--app", "parar-t"],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
    assert_eq!(provas_n3(&amb, "apps.parar").await, 1);

    // Religar é publicar de novo.
    let r = publicar_app_t(&amb, "parar-t", &m, &[]).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_app(&amb, "parar-t").await, "no_ar");
}

async fn acesso_gravado(amb: &Ambiente, app: &str, pessoa: &str) -> Option<(String, String)> {
    sqlx::query_as(
        "SELECT papel_app, concedido_por FROM pessoas_apps_acesso \
          WHERE app_slug = ?1 AND pessoa = ?2",
    )
    .bind(app)
    .bind(pessoa)
    .fetch_optional(amb.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

///  `app acessos`: `--pessoas` vira o corpo da rota; ensaio mostra o novo acesso e o que o
/// C4 recusaria sem gravar; gravar passa pela prova `apps.acessos` do operador e pelo miolo da
/// rota (auditoria `app.acesso.definir`); `--palco-liberado` dá `501` como a rota.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_acessos_pelo_operador_5941() {
    let amb = ambiente().await;
    app_no_ar(&amb, "acesso-t", 18902).await;
    let acessos = |campos: &[&str]| opcoes(&amb, &["app", "acessos"], "adm", campos);

    let r = operar(
        &amb,
        &acessos(&[
            "--app",
            "acesso-t",
            "--pessoas",
            "ana@exemplo.com=leitura",
            "--ensaiar",
        ]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["gravaria"], true, "{r}");
    assert_eq!(e["pessoas"][0]["pessoa"], "ana@exemplo.com", "{r}");
    assert_eq!(e["pessoas"][0]["novo"]["papel_app"], "leitura", "{r}");
    assert!(
        acesso_gravado(&amb, "acesso-t", "ana@exemplo.com")
            .await
            .is_none_or(|(p, _)| p != "leitura"),
        "ensaio gravou"
    );
    assert_eq!(provas_n3(&amb, "apps.acessos").await, 0);

    let r = operar(
        &amb,
        &acessos(&["--app", "acesso-t", "--pessoas", "ana@exemplo.com=leitura"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["pessoas"][0]["papel_app"], "leitura", "{r}");
    assert_eq!(
        acesso_gravado(&amb, "acesso-t", "ana@exemplo.com").await,
        Some(("leitura".to_owned(), "adm".to_owned()))
    );
    assert_eq!(provas_n3(&amb, "apps.acessos").await, 1);
    assert_eq!(
        registro_c4(&amb, "app.acesso.definir", "acesso-t")
            .await
            .len(),
        1
    );

    // Papel customizado fora do manifesto: o ensaio já diz que o C4 recusa.
    let r = operar(
        &amb,
        &acessos(&[
            "--app",
            "acesso-t",
            "--pessoas",
            "ana@exemplo.com=leitura:revisor",
            "--ensaiar",
        ]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["gravaria"], false, "{r}");
    assert!(r["resultado"]["pessoas"][0]["recusa"].is_string(), "{r}");

    // Recusas antes de qualquer prova.
    for campos in [
        vec!["--app", "acesso-t", "--pessoas", "ana@exemplo.com=dono"],
        vec!["--app", "acesso-t", "--pessoas", "ana@exemplo.com"],
        vec![
            "--app",
            "acesso-t",
            "--pessoas",
            "ana@exemplo.com=leitura,ana@exemplo.com=operador",
        ],
        vec!["--app", "acesso-t"],
    ] {
        let r = operar(&amb, &acessos(&campos)).await;
        assert_eq!(r["status"], 400, "{campos:?}: {r}");
    }
    let r = operar(
        &amb,
        &acessos(&[
            "--app",
            "acesso-t",
            "--pessoas",
            "ana@exemplo.com=leitura",
            "--palco-liberado",
        ]),
    )
    .await;
    assert_eq!(r["status"], 501, "{r}");
    assert_eq!(r["erro"]["codigo"], "servidor.nao_ligado", "{r}");
    let r = operar(
        &amb,
        &acessos(&[
            "--app",
            "nao-existe",
            "--pessoas",
            "ana@exemplo.com=leitura",
        ]),
    )
    .await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["app", "acessos"],
            "ana@exemplo.com",
            &[
                "--app",
                "acesso-t",
                "--pessoas",
                "ana@exemplo.com=administrador",
            ],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
    assert_eq!(provas_n3(&amb, "apps.acessos").await, 1);
    assert_eq!(
        acesso_gravado(&amb, "acesso-t", "ana@exemplo.com")
            .await
            .map(|(p, _)| p),
        Some("leitura".to_owned())
    );
}

/// Hospedagem configurada e um publicado `foto` de visibilidade `time` criado pelo operador a
/// partir de `conteudo/<slug>/index.html`.
async fn publicado_time(amb: &Ambiente, slug: &str, html: &str) -> std::path::PathBuf {
    let r = operar(
        amb,
        &opcoes(
            amb,
            &["hospedagem", "configurar"],
            "adm@exemplo.com",
            HOSPEDAGEM,
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let area = std::fs::canonicalize(amb._dir.path().join("areas/trabalho")).unwrap();
    let principal = area.join(format!("conteudo/{slug}/index.html"));
    escrever(&principal, html);
    let pasta = format!("conteudo/{slug}");
    let r = operar(
        amb,
        &opcoes(
            amb,
            &["publicado", "criar"],
            "adm@exemplo.com",
            &[
                "--area",
                "trabalho",
                "--slug",
                slug,
                "--titulo",
                "Página do operador",
                "--modo",
                "foto",
                "--origem-rel",
                &pasta,
                "--visibilidade",
                "time",
            ],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    principal
}

async fn estado_publicado(amb: &Ambiente, slug: &str) -> (String, String, String) {
    sqlx::query_as("SELECT estado, etag, origem_sha256 FROM publicados WHERE slug = ?1")
        .bind(slug)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

async fn sql_com_id(amb: &Ambiente, sql: &str, id: &str) {
    sqlx::query(sql)
        .bind(id)
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
}

///  `publicado ligar|desligar`: o `etag` é lido na hora; ensaio não grava; desligar e
/// religar gravam pelo miolo da rota com `origem=operador_local` na auditoria; religar o que
/// volta a ficar exposto (público ou domínio próprio) é `409 operador.exposicao_pela_tela`, e
/// desligar segue valendo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_ligar_desligar_pelo_operador_5941() {
    let amb = ambiente().await;
    publicado_time(&amb, "pag-liga", "<h1>liga</h1>").await;
    let alternar = |acao: &'static str, campos: &[&str]| {
        opcoes(&amb, &["publicado", acao], "adm@exemplo.com", campos)
    };
    let (estado0, etag0, _) = estado_publicado(&amb, "pag-liga").await;
    assert_eq!(estado0, "ativo");

    let r = operar(
        &amb,
        &alternar("desligar", &["--slug", "pag-liga", "--ensaiar"]),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], true, "{r}");
    assert_eq!(r["resultado"]["ficaria"], "desligado", "{r}");
    let (estado, etag, _) = estado_publicado(&amb, "pag-liga").await;
    assert_eq!((estado, etag), (estado0, etag0.clone()), "ensaio gravou");

    let r = operar(&amb, &alternar("desligar", &["--slug", "pag-liga"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["mudou"], true, "{r}");
    let (estado, etag1, _) = estado_publicado(&amb, "pag-liga").await;
    assert_eq!(estado, "desligado");
    assert_ne!(etag1, etag0, "o CAS troca o etag");
    let aud = registro_c4(&amb, "publicado.desligar", "pag-liga").await;
    assert_eq!(aud.len(), 1, "{aud:?}");
    assert!(aud[0].contains("origem=operador_local"), "{aud:?}");

    let r = operar(&amb, &alternar("ligar", &["--slug", "pag-liga"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(estado_publicado(&amb, "pag-liga").await.0, "ativo");
    let aud = registro_c4(&amb, "publicado.ligar", "pag-liga").await;
    assert!(
        aud.iter().all(|d| d.contains("origem=operador_local")),
        "{aud:?}"
    );
    assert_eq!(aud.len(), 1, "{aud:?}");
    // Pedir o estado em que já está: `mudou: false`, sem auditoria nova.
    let r = operar(&amb, &alternar("ligar", &["--slug", "pag-liga"])).await;
    assert_eq!(r["resultado"]["mudou"], false, "{r}");
    assert_eq!(
        registro_c4(&amb, "publicado.ligar", "pag-liga").await.len(),
        1
    );

    // Exposto na internet: desligar vale; religar fica para a tela.
    let r = operar(&amb, &alternar("desligar", &["--slug", "pag-liga"])).await;
    assert_eq!(r["ok"], true, "{r}");
    for (sql, desfaz) in [
        (
            "UPDATE publicados SET visibilidade = 'publico' WHERE slug = ?1",
            "UPDATE publicados SET visibilidade = 'time' WHERE slug = ?1",
        ),
        (
            "UPDATE publicados SET dominio_proprio = 'pag-liga.exemplo.com' WHERE slug = ?1",
            "UPDATE publicados SET dominio_proprio = NULL WHERE slug = ?1",
        ),
    ] {
        sql_com_id(&amb, sql, "pag-liga").await;
        for ensaiar in [true, false] {
            let mut campos = vec!["--slug", "pag-liga"];
            if ensaiar {
                campos.push("--ensaiar");
            }
            let r = operar(&amb, &alternar("ligar", &campos)).await;
            assert_eq!(r["status"], 409, "{sql}: {r}");
            assert_eq!(r["erro"]["codigo"], "operador.exposicao_pela_tela", "{r}");
        }
        assert_eq!(estado_publicado(&amb, "pag-liga").await.0, "desligado");
        let r = operar(&amb, &alternar("desligar", &["--slug", "pag-liga"])).await;
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["resultado"]["mudou"], false, "{r}");
        sql_com_id(&amb, desfaz, "pag-liga").await;
    }

    let r = operar(&amb, &alternar("ligar", &["--slug", "nao-existe"])).await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["publicado", "ligar"],
            "ana@exemplo.com",
            &["--slug", "pag-liga"],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
    assert_eq!(estado_publicado(&amb, "pag-liga").await.0, "desligado");
}

///  `publicado republicar`: ensaio mede a cópia sem trocar; republicar troca a cópia
/// pelo miolo da rota (`origem_sha256` novo, auditoria `publicado.republicado` com
/// `origem=operador_local`); sem o principal, o ensaio diz e a gravação recusa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publicado_republicar_pelo_operador_5941() {
    let amb = ambiente().await;
    let principal = publicado_time(&amb, "pag-rep", "<h1>um</h1>").await;
    let republicar = |campos: &[&str]| {
        opcoes(
            &amb,
            &["publicado", "republicar"],
            "adm@exemplo.com",
            campos,
        )
    };
    let (_, etag0, sha0) = estado_publicado(&amb, "pag-rep").await;
    let novo = "<h1>dois, maior que o primeiro</h1>";
    escrever(&principal, novo);

    let r = operar(&amb, &republicar(&["--slug", "pag-rep", "--ensaiar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["republicaria"], true, "{r}");
    assert_eq!(e["itens"], 1, "{r}");
    assert_eq!(e["tamanho_bytes"], novo.len(), "{r}");
    let (_, etag, sha) = estado_publicado(&amb, "pag-rep").await;
    assert_eq!((etag, sha), (etag0.clone(), sha0.clone()), "ensaio gravou");

    let r = operar(&amb, &republicar(&["--slug", "pag-rep"])).await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["foto"]["itens"], 1, "{r}");
    let (_, etag, sha) = estado_publicado(&amb, "pag-rep").await;
    assert_ne!(etag, etag0);
    assert_ne!(sha, sha0, "a cópia nova tem outro sha");
    let aud = registro_c4(&amb, "publicado.republicado", "pag-rep").await;
    assert_eq!(aud.len(), 1, "{aud:?}");
    assert!(aud[0].contains("origem=operador_local"), "{aud:?}");

    // Sem o principal: o ensaio aponta, a gravação recusa e nada muda.
    std::fs::remove_file(&principal).unwrap();
    let r = operar(&amb, &republicar(&["--slug", "pag-rep", "--ensaiar"])).await;
    assert_eq!(r["resultado"]["republicaria"], false, "{r}");
    let r = operar(&amb, &republicar(&["--slug", "pag-rep"])).await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(estado_publicado(&amb, "pag-rep").await.2, sha);

    let r = operar(&amb, &republicar(&["--slug", "nao-existe"])).await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["publicado", "republicar"],
            "ana@exemplo.com",
            &["--slug", "pag-rep"],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
}

async fn execucoes(amb: &Ambiente, item: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT estado FROM agenda_execucoes_hist WHERE item_id = ?1 ORDER BY id")
        .bind(item)
        .fetch_all(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

///  `rotina rodar`: pelo slug da pessoa ou pelo id do item; ensaio diz se o executor
/// aceitaria, sem disparar; o disparo é o da rota (rotina do motor antigo recusada pelo C6 com
/// `agenda.dono_motor_nao_novo`); executor desligado é `501` como na rota.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_rodar_pelo_operador_5941() {
    let amb = ambiente_com(true).await;
    semear_rotina_c6(&amb, "rot-rodar").await;
    let item: String = sqlx::query_scalar(
        "SELECT id FROM agenda_itens WHERE slug = 'rot-rodar' AND pessoa = 'adm'",
    )
    .fetch_one(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let rodar = |campos: &[&str]| opcoes(&amb, &["rotina", "rodar"], "adm", campos);

    for campos in [
        vec!["--slug", "rot-rodar", "--ensaiar"],
        vec!["--item", item.as_str(), "--ensaiar"],
    ] {
        let r = operar(&amb, &rodar(&campos)).await;
        assert_eq!(r["ok"], true, "{campos:?}: {r}");
        let e = &r["resultado"];
        assert_eq!(e["ensaio"], true, "{r}");
        assert_eq!(e["item"]["id"], item.as_str(), "{r}");
        assert_eq!(e["item"]["dono_motor"], "antigo", "{r}");
        assert_eq!(e["rodaria"], false, "{r}");
    }
    assert!(execucoes(&amb, &item).await.is_empty(), "ensaio disparou");

    let r = operar(&amb, &rodar(&["--slug", "rot-rodar"])).await;
    assert_eq!(r["status"], 409, "{r}");
    assert_eq!(r["erro"]["codigo"], "agenda.dono_motor_nao_novo", "{r}");
    assert!(execucoes(&amb, &item).await.is_empty());

    let r = operar(&amb, &rodar(&["--slug", "nao-existe"])).await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(&amb, &rodar(&["--slug", "rot-rodar", "--item", &item])).await;
    assert_eq!(r["status"], 400, "{r}");
    let r = operar(&amb, &rodar(&[])).await;
    assert_eq!(r["status"], 400, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "rodar"],
            "ana@exemplo.com",
            &["--item", &item],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );

    let desligado = ambiente().await;
    let r = operar(
        &desligado,
        &opcoes(
            &desligado,
            &["rotina", "rodar"],
            "adm",
            &["--slug", "rot-rodar", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r["status"], 501, "{r}");
    assert_eq!(r["erro"]["codigo"], "servidor.nao_ligado", "{r}");
}

///  `scripts rodar`: ensaio aponta motor e aprovação sem disparar; o disparo é o da rota:
/// motor antigo recusado pelo C6 e, no motor novo, script sem aprovação bloqueado com
/// `409 script.sem_aprovacao` (execução `126` gravada e item desligado, como pela tela).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripts_rodar_pelo_operador_5941() {
    let amb = ambiente_com(true).await;
    semear_importado(
        &amb,
        "scr-rodar",
        "script",
        1,
        true,
        Some(util::agora_unix()),
    )
    .await;
    let rodar = |campos: &[&str]| opcoes(&amb, &["scripts", "rodar"], "adm@exemplo.com", campos);

    let r = operar(&amb, &rodar(&["--item", "scr-rodar", "--ensaiar"])).await;
    assert_eq!(r["ok"], true, "{r}");
    let e = &r["resultado"];
    assert_eq!(e["ensaio"], true, "{r}");
    assert_eq!(e["item"]["tipo"], "script", "{r}");
    assert_eq!(e["aprovacao"], "pendente_n3", "{r}");
    assert_eq!(e["rodaria"], false, "{r}");
    assert_eq!(e["motivos"].as_array().unwrap().len(), 2, "{r}");
    assert!(
        execucoes(&amb, "scr-rodar").await.is_empty(),
        "ensaio disparou"
    );

    let r = operar(&amb, &rodar(&["--item", "scr-rodar"])).await;
    assert_eq!(r["status"], 409, "{r}");
    assert_eq!(r["erro"]["codigo"], "agenda.dono_motor_nao_novo", "{r}");
    assert!(execucoes(&amb, "scr-rodar").await.is_empty());

    sql_com_id(
        &amb,
        "UPDATE agenda_itens SET dono_motor = 'novo' WHERE id = ?1",
        "scr-rodar",
    )
    .await;
    let r = operar(&amb, &rodar(&["--item", "scr-rodar", "--ensaiar"])).await;
    assert_eq!(
        r["resultado"]["motivos"].as_array().unwrap().len(),
        1,
        "{r}"
    );
    let r = operar(&amb, &rodar(&["--item", "scr-rodar"])).await;
    assert_eq!(r["status"], 409, "{r}");
    assert_eq!(r["erro"]["codigo"], "script.sem_aprovacao", "{r}");
    assert_eq!(
        execucoes(&amb, "scr-rodar").await,
        vec!["sem_aprovacao".to_owned()]
    );
    let ligada: i64 = sqlx::query_scalar("SELECT ligada FROM agenda_itens WHERE id = 'scr-rodar'")
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(ligada, 0, "o bloqueio 126 desliga o item, como pela tela");

    let r = operar(&amb, &rodar(&["--item", "nao-existe"])).await;
    assert_eq!(r["status"], 404, "{r}");
    let r = operar(&amb, &rodar(&["--slug", "scr-rodar"])).await;
    assert_eq!(r["status"], 400, "{r}");
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["scripts", "rodar"],
            "ana@exemplo.com",
            &["--item", "scr-rodar"],
        ),
    )
    .await;
    assert_eq!(
        r["erro"]["codigo"], "operador.pessoa_nao_administradora",
        "{r}"
    );
}

#[test]
fn parsear_args_rotina_editar_restrito_a_modelo_e_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let arq = dir.path().join("prompt.md");
    std::fs::write(&arq, "Revisar indicadores do dia.\n").unwrap();
    let arq_s = arq.to_string_lossy().into_owned();

    // Sem --modelo nem --prompt-arquivo/--prompt-stdin: recusa.
    let err = cli::parsear_args(&args(&[
        "rotina",
        "editar",
        "--soquete",
        "/tmp/op.sock",
        "--pessoa",
        "adm@exemplo.com",
        "--slug",
        "minha-rotina",
    ]))
    .unwrap_err();
    assert!(err.contains("--modelo"), "{err}");

    // --prompt-arquivo e --prompt-stdin juntos: recusa.
    let err = cli::parsear_args(&args(&[
        "rotina",
        "editar",
        "--soquete",
        "/tmp/op.sock",
        "--pessoa",
        "adm@exemplo.com",
        "--slug",
        "minha-rotina",
        "--prompt-arquivo",
        &arq_s,
        "--prompt-stdin",
    ]))
    .unwrap_err();
    assert!(err.contains("não os dois"), "{err}");

    // Campos proibidos (--comando, --gate-cmd, --cron, --cwd, --prompt): recusa.
    for (flag, val) in [
        ("--comando", "echo x"),
        ("--gate-cmd", "true"),
        ("--cron", "* * * * *"),
        ("--cwd", "/tmp"),
        ("--prompt", "direto"),
    ] {
        let err = cli::parsear_args(&args(&[
            "rotina",
            "editar",
            "--soquete",
            "/tmp/op.sock",
            "--pessoa",
            "adm@exemplo.com",
            "--slug",
            "minha-rotina",
            "--modelo",
            "haiku",
            flag,
            val,
        ]))
        .unwrap_err();
        assert!(err.contains("rotina editar"), "{flag}: {err}");
    }

    // Válido com --modelo + --prompt-arquivo.
    let op = cli::parsear_args(&args(&[
        "rotina",
        "editar",
        "--soquete",
        "/tmp/op.sock",
        "--pessoa",
        "adm@exemplo.com",
        "--slug",
        "minha-rotina",
        "--modelo",
        "haiku",
        "--prompt-arquivo",
        &arq_s,
        "--ensaiar",
    ]))
    .unwrap();
    assert_eq!(op.grupo, "rotina");
    assert_eq!(op.acao, "editar");
    assert!(op.ensaiar);
    assert_eq!(op.dados["modelo"], json!("haiku"));
    assert_eq!(op.dados["prompt"], json!("Revisar indicadores do dia.\n"));

    // Válido com --prompt-stdin.
    let op_stdin = cli::parsear_args(&args(&[
        "rotina",
        "editar",
        "--soquete",
        "/tmp/op.sock",
        "--pessoa",
        "adm@exemplo.com",
        "--slug",
        "minha-rotina",
        "--prompt-stdin",
    ]))
    .unwrap();
    assert_eq!(op_stdin.dados["prompt_stdin"], json!(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotina_editar_modelo_e_prompt_com_ensaiar_stdin_e_travas() {
    let amb = ambiente().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora_ms = util::agora_unix() * 1000;

    // Rotina de agente do admin, rotina de script do admin, e rotina de outra pessoa.
    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, descricao, modo, cron, ligada, cwd, comando, gate_cmd, prompt, modelo, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'rot-agente', 'Rotina Agente', 'desc', 'agente', '0 9 * * *', 1, 'sub', '', 'true', 'Prompt original', 'sonnet', 'trabalho', ?2, ?2)",
    )
    .bind("adm@exemplo.com")
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, descricao, modo, cron, ligada, cwd, comando, gate_cmd, prompt, modelo, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'rot-script', 'Rotina Script', 'desc', 'script', '0 9 * * *', 1, '', 'echo ok', '', '', '', 'trabalho', ?2, ?2)",
    )
    .bind("adm@exemplo.com")
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, descricao, modo, cron, ligada, prompt, modelo, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'rot-ana', 'Rotina Ana', 'desc', 'agente', '0 9 * * *', 1, 'Prompt Ana', 'sonnet', 'trabalho', ?2, ?2)",
    )
    .bind("ana@exemplo.com")
    .bind(agora_ms)
    .execute(pool)
    .await
    .unwrap();

    let dir_tmp = tempfile::tempdir().unwrap();
    let arq_prompt = dir_tmp.path().join("novo-prompt.md");
    std::fs::write(&arq_prompt, "Novo prompt vindo do arquivo.").unwrap();
    let arq_s = arq_prompt.to_string_lossy().into_owned();

    // 1. --ensaiar: confere sem alterar o banco.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "editar"],
            "adm@exemplo.com",
            &[
                "--slug",
                "rot-agente",
                "--modelo",
                "haiku",
                "--prompt-arquivo",
                &arq_s,
                "--ensaiar",
            ],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["ensaio"], true, "{r}");
    assert_eq!(r["resultado"]["muda"], true, "{r}");
    assert_eq!(r["resultado"]["modelo_antes"], "sonnet", "{r}");
    assert_eq!(r["resultado"]["modelo_depois"], "haiku", "{r}");
    assert_eq!(r["resultado"]["prompt_mudou"], true, "{r}");
    let (mod_db, prompt_db): (String, String) = sqlx::query_as(
        "SELECT modelo, prompt FROM rotinas_so WHERE email = 'adm@exemplo.com' AND slug = 'rot-agente'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(mod_db, "sonnet");
    assert_eq!(prompt_db, "Prompt original");

    // 2. Edição real via --modelo + --prompt-arquivo: grava via ServicoRotinasSo, sela aprovação,
    // preserva cron/cwd/gate_cmd/comando e grava trilha de auditoria `operador_local`.
    let r = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "editar"],
            "adm@exemplo.com",
            &[
                "--slug",
                "rot-agente",
                "--modelo",
                "haiku",
                "--prompt-arquivo",
                &arq_s,
            ],
        ),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["resultado"]["modelo"], "haiku", "{r}");
    assert_eq!(r["resultado"]["muda"], true, "{r}");

    let (mod_db, prompt_db, cron_db, cwd_db, gate_db, selo_db): (
        String,
        String,
        String,
        String,
        String,
        String,
    ) = sqlx::query_as(
        "SELECT modelo, prompt, cron, cwd, gate_cmd, aprov_selo \
         FROM rotinas_so WHERE email = 'adm@exemplo.com' AND slug = 'rot-agente'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(mod_db, "haiku");
    assert_eq!(prompt_db, "Novo prompt vindo do arquivo.");
    assert_eq!(cron_db, "0 9 * * *");
    assert_eq!(cwd_db, "sub");
    assert_eq!(gate_db, "true");
    assert!(!selo_db.is_empty(), "aprovação do prompt deve ficar selada");

    let vias: Vec<(String, String)> =
        sqlx::query_as("SELECT acao, via FROM registro WHERE detalhe = 'rot-agente' ORDER BY id")
            .fetch_all(amb.srv.banco.pool_eventos())
            .await
            .unwrap();
    assert_eq!(
        vias,
        vec![("rotina-editar".to_owned(), "operador_local".to_owned())]
    );

    // 3. Edição via --prompt-stdin usando cli_operar_com_entrada.
    let soq_s = amb.soquete.to_string_lossy().into_owned();
    let (texto_stdin, ok_stdin) = tokio::task::spawn_blocking(move || {
        let a = args(&[
            "rotina",
            "editar",
            "--soquete",
            &soq_s,
            "--pessoa",
            "adm@exemplo.com",
            "--slug",
            "rot-agente",
            "--prompt-stdin",
            "--json",
        ]);
        let mut cursor = std::io::Cursor::new(b"Prompt atualizado pelo stdin.".to_vec());
        cli::cli_operar_com_entrada(&a, &mut cursor)
    })
    .await
    .unwrap()
    .unwrap();
    assert!(ok_stdin, "{texto_stdin}");
    let prompt_depois_stdin: String = sqlx::query_scalar(
        "SELECT prompt FROM rotinas_so WHERE email = 'adm@exemplo.com' AND slug = 'rot-agente'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(prompt_depois_stdin, "Prompt atualizado pelo stdin.");

    // 4. Trava do servidor contra campo proibido no JSON bruto do soquete.
    let resp_proibido = cli::pedir(
        &amb.soquete,
        &json!({
            "v": 1,
            "grupo": "rotina",
            "acao": "editar",
            "pessoa": "adm@exemplo.com",
            "ensaiar": false,
            "dados": {
                "slug": "rot-agente",
                "modelo": "sonnet",
                "comando": "rm -rf /",
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp_proibido["ok"], false, "{resp_proibido}");
    assert_eq!(resp_proibido["status"], 400, "{resp_proibido}");

    // 5. Rotina de modo script é recusada com 409.
    let r_script = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "editar"],
            "adm@exemplo.com",
            &["--slug", "rot-script", "--modelo", "haiku"],
        ),
    )
    .await;
    assert_eq!(r_script["ok"], false, "{r_script}");
    assert_eq!(r_script["status"], 409, "{r_script}");
    assert_eq!(
        r_script["erro"]["codigo"], "rotina.modo_incompativel",
        "{r_script}"
    );

    // 6. Rotina de outra pessoa retorna 404 e não muda.
    let r_outra = operar(
        &amb,
        &opcoes(
            &amb,
            &["rotina", "editar"],
            "adm@exemplo.com",
            &["--slug", "rot-ana", "--modelo", "haiku"],
        ),
    )
    .await;
    assert_eq!(r_outra["ok"], false, "{r_outra}");
    assert_eq!(r_outra["status"], 404, "{r_outra}");
    let mod_ana: String = sqlx::query_scalar(
        "SELECT modelo FROM rotinas_so WHERE email = 'ana@exemplo.com' AND slug = 'rot-ana'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(mod_ana, "sonnet");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operador_fila_soltar_e_duvida_descartar() {
    let amb = ambiente().await;
    let pool = amb.srv.banco.pool_nucleo();
    let agora_s = util::agora_unix();
    let agora_ms = agora_s * 1000;

    // 1. Semeia conversa ativa ligada a uma sessão com fila parada (`parada_por = "pessoa"`).
    let sess_id = "ses-op-fila-1";
    let conv_id = semear_conversa(&amb, "ativa", Some(sess_id)).await;
    amb.srv
        .banco
        .gravar(
            servico::banco::SESSOES,
            sess_id,
            &json!({
                "sessao": sess_id,
                "no": "no-adm",
                "dono_sessao": "adm@exemplo.com",
                "area": "trabalho",
                "estado": "dormindo",
                "agente": "claude",
                "perfil": "local-a",
                "fila": {
                    "parada": true,
                    "parada_por": "pessoa",
                    "itens": [{ "origem": "pessoa", "texto": "pergunta presa" }]
                }
            }),
        )
        .unwrap();

    // Ensaio de `fila soltar --conversa`: lê estado sem mandar comando ao nó.
    let cid_txt = conv_id.to_string();
    let r_ens = operar(
        &amb,
        &opcoes(
            &amb,
            &["fila", "soltar"],
            "adm@exemplo.com",
            &["--conversa", &cid_txt, "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r_ens["ok"], true, "{r_ens}");
    assert_eq!(r_ens["resultado"]["ensaio"], true);
    assert_eq!(r_ens["resultado"]["sessao"], sess_id);
    assert_eq!(r_ens["resultado"]["parada"], true);
    assert_eq!(r_ens["resultado"]["parada_por"], "pessoa");
    assert_eq!(r_ens["resultado"]["itens_qtd"], 1);
    assert!(
        !amb.log.lock().unwrap().iter().any(|v| v["nome"] == "fila.soltar"),
        "ensaio não pode enviar fila.soltar ao nó"
    );

    // Execução real de `fila soltar --conversa`: encaminha `fila.soltar` ao nó.
    let r_sol = operar(
        &amb,
        &opcoes(
            &amb,
            &["fila", "soltar"],
            "adm@exemplo.com",
            &["--conversa", &cid_txt],
        ),
    )
    .await;
    assert_eq!(r_sol["ok"], true, "{r_sol}");
    assert_eq!(r_sol["resultado"]["sessao"], sess_id);
    assert!(
        amb.log
            .lock()
            .unwrap()
            .iter()
            .any(|v| v["nome"] == "fila.soltar" && v["dados"]["sessao"] == sess_id),
        "esperava fila.soltar no nó: {:?}",
        amb.log.lock().unwrap()
    );

    // Erro de uso: ambos --sessao e --conversa.
    let r_ambos = operar(
        &amb,
        &opcoes(
            &amb,
            &["fila", "soltar"],
            "adm@exemplo.com",
            &["--sessao", sess_id, "--conversa", &cid_txt],
        ),
    )
    .await;
    assert_eq!(r_ambos["ok"], false, "{r_ambos}");
    assert_eq!(r_ambos["status"], 400, "{r_ambos}");

    // 2. Semeia dúvida `fiscal-acao` aberta + aviso `fiscal-acao-<id>` não lido no sino.
    let duv_id: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, origem, modo, area_trabalho, criado_em) \
         VALUES ('adm@exemplo.com', ?1, 'Obsoleta?', 'aberta', 'so-fiscal-subidas', 'fiscal-acao', 'trabalho', ?2) \
         RETURNING id",
    )
    .bind(conv_id)
    .bind(agora_ms)
    .fetch_one(pool)
    .await
    .unwrap();
    let aviso_id = format!("aviso_op_{duv_id}");
    let ref_push = format!("ref_push_operador_fiscal_duvida_{duv_id:08}");
    let orig_fiscal = format!("fiscal-acao-{duv_id}");
    sqlx::query(
        "INSERT INTO avisos_central \
         (id, ref_push, destinatario, area_id, origem_tipo, origem_id, categoria_push, gravidade, \
          chave_dedupe, titulo, detalhe, rota_destino, sinais_texto_json, ocorrencias, lido_em, \
          ultimo_push_em, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'adm@exemplo.com', 'trabalho', 'sistema', ?3, 'duvida', 'atencao', \
                 ?3, 'Fiscal obsoleto', 'detalhe', '/por-ti', '[]', 1, NULL, NULL, ?4, ?4)",
    )
    .bind(&aviso_id)
    .bind(&ref_push)
    .bind(&orig_fiscal)
    .bind(agora_s)
    .execute(pool)
    .await
    .unwrap();

    // Ensaio de `duvida descartar --id`: não muda estado nem marca aviso como lido.
    let did_txt = duv_id.to_string();
    let r_dens = operar(
        &amb,
        &opcoes(
            &amb,
            &["duvida", "descartar"],
            "adm@exemplo.com",
            &["--id", &did_txt, "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r_dens["ok"], true, "{r_dens}");
    assert_eq!(r_dens["resultado"]["ensaio"], true);
    assert_eq!(r_dens["resultado"]["duvida"]["estado"], "aberta");

    // Execução real de `duvida descartar --id`: muda para `descartada` e limpa `fiscal-acao-<id>`.
    let r_desc = operar(
        &amb,
        &opcoes(
            &amb,
            &["duvida", "descartar"],
            "adm@exemplo.com",
            &["--id", &did_txt],
        ),
    )
    .await;
    assert_eq!(r_desc["ok"], true, "{r_desc}");
    assert_eq!(r_desc["resultado"]["duvida"]["descartada"], true);

    let est_duv: String = sqlx::query_scalar("SELECT estado FROM duvidas WHERE id = ?1")
        .bind(duv_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est_duv, "descartada");

    let lido_em: Option<i64> =
        sqlx::query_scalar("SELECT lido_em FROM avisos_central WHERE id = ?1")
            .bind(&aviso_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(
        lido_em.is_some(),
        "aviso fiscal-acao-{duv_id} deve ser marcado como lido ao descartar"
    );
}

#[tokio::test]
async fn operar_roteador_token_criar_imagens_listar_e_revogar() {
    let amb = ambiente().await;
    let op_bool = opcoes(
        &amb,
        &["roteador-token", "criar"],
        "adm@exemplo.com",
        &["--nome", "diretorios", "--imagens", "--concorrencia", "4", "--limite-hora", "240"],
    );
    assert_eq!(op_bool.dados.get("imagens"), Some(&Value::Bool(true)));
    assert_eq!(op_bool.dados.get("concorrencia"), Some(&Value::String("4".to_owned())));
    assert_eq!(op_bool.dados.get("limite_hora"), Some(&Value::String("240".to_owned())));

    let op_false = opcoes(
        &amb,
        &["roteador-token", "criar"],
        "adm@exemplo.com",
        &["--nome", "so-texto", "--imagens", "false"],
    );
    assert_eq!(op_false.dados.get("imagens"), Some(&Value::Bool(false)));

    let r_ens = operar(
        &amb,
        &opcoes(
            &amb,
            &["roteador-token", "criar"],
            "adm@exemplo.com",
            &["--nome", "diretorios", "--imagens", "--concorrencia", "4", "--limite-hora", "240", "--ensaiar"],
        ),
    )
    .await;
    assert_eq!(r_ens["ok"], true, "{r_ens}");
    assert_eq!(r_ens["resultado"]["ensaio"], true);
    assert_eq!(r_ens["resultado"]["permite_imagens"], true);
    assert_eq!(r_ens["resultado"]["max_concorrencia"], 4);
    assert_eq!(r_ens["resultado"]["max_chamadas_hora"], 240);
    assert_eq!(contar(&amb.srv, "SELECT COUNT(*) FROM roteador_tokens_externos").await, 0);

    let r_criar = operar(&amb, &op_bool).await;
    assert_eq!(r_criar["ok"], true, "{r_criar}");
    assert!(r_criar["resultado"]["token"].as_str().unwrap_or_default().starts_with("cp_rot_"), "{r_criar}");
    assert_eq!(r_criar["resultado"]["registro"]["permite_imagens"], true);
    assert_eq!(r_criar["resultado"]["registro"]["max_concorrencia"], 4);
    assert_eq!(r_criar["resultado"]["registro"]["max_chamadas_hora"], 240);
    let tid = r_criar["resultado"]["registro"]["id"].as_str().unwrap().to_owned();

    let r_listar = operar(&amb, &opcoes(&amb, &["roteador-token", "listar"], "adm@exemplo.com", &[])).await;
    assert_eq!(r_listar["ok"], true, "{r_listar}");
    let lista = r_listar["resultado"]["tokens"].as_array().unwrap();
    assert_eq!(lista.len(), 1);
    assert_eq!(lista[0]["id"], tid);
    assert_eq!(lista[0]["permite_imagens"], true);

    let r_rev = operar(&amb, &opcoes(&amb, &["roteador-token", "revogar"], "adm@exemplo.com", &["--id", &tid])).await;
    assert_eq!(r_rev["ok"], true, "{r_rev}");
    assert_eq!(r_rev["resultado"]["id"], tid);
    assert_eq!(r_rev["resultado"]["ja_revogado"], false);
    assert!(r_rev["resultado"]["revogado_em"].as_i64().unwrap_or(0) > 0, "{r_rev}");
}
