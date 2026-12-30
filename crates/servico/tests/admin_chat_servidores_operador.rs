//! Testes de integração da Fase 2: `orq_servidor_gerenciar` (via `admin_chat` S-24 e opt-in
//! `admin_chat_direto`) + `servico operar servidor ...` e `servico operar proxy ...` via
//! `operador.sock`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;

use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{EscopoCofreC5, PedidoCriarCofre, ProvedorCofre};
use nucleo_mcp::mcp::{ContextoChamadaMcp, ContextoExternoMcp, EscopoMcpExterno};
use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::operador_local as cli;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use sqlx::Row as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const ANA: &str = "ana";
const ANA_EMAIL: &str = "ana@exemplo.com";
const BIA: &str = "bia";
const BIA_EMAIL: &str = "bia@exemplo.com";
const TOK_ANA: &str = "tok-ana-fase2-0123456789abcdef";
const TOK_BIA: &str = "tok-bia-fase2-0123456789abcdef";
const SENHA_PROXY: &str = "S3nha-Proxy-Op3r4d0r-F4s32!";

struct Amb {
    nucleo: Arc<NucleoDominio>,
    porta: u16,
    soquete: std::path::PathBuf,
    area_dir: std::path::PathBuf,
    _parar: watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

fn token_cfg(valor: &str, pessoa: &str, nome: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", util::sha256_hex(valor.as_bytes())),
        pessoa: pessoa.to_owned(),
        nome: nome.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

async fn subir() -> Amb {
    let dir = tempfile::tempdir().unwrap();
    let pasta = dir.path().join("srv");
    std::fs::create_dir_all(&pasta).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    let area_dir = raiz.join("trabalho");
    std::fs::create_dir_all(&area_dir).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let area_dir = std::fs::canonicalize(&area_dir).unwrap();

    let cfg = Config {
        pasta_dados: pasta.clone(),
        endereco_nos: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        nome_publico: "localhost".to_owned(),
        endereco_publico: None,
        certificado: pasta.join("dummy.crt"),
        chave_tls: pasta.join("dummy.key"),
        endereco_api: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        validade_conexao_s: 600,
        validade_codigo_s: 600,
        prazo_comando_s: 15,
        prazo_abrir_s: 30,
        token: vec![
            token_cfg(TOK_ANA, ANA, "Ana", Papel::Administrador),
            token_cfg(TOK_BIA, BIA, "Bia", Papel::Usuario),
        ],
        origens_permitidas: Vec::new(),
        limites: Limites::default(),
        proxy_confiavel: None,
        tls_consumo: None,
        servidor_ferramentas: Vec::new(),
        introspeccao_resumo: None,
        validade_credencial_s: 600,
        retencao: Retencao::default(),
        pasta_ativos: None,
        raiz_areas: Some(raiz),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: area_dir.clone(),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec![ANA.to_owned(), BIA.to_owned()],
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
    let cfg_n2 = ConfigNucleoDominio::da_config(&srv.cfg);
    let nucleo = NucleoDominio::abrir_com_bancos(
        cfg_n2,
        srv.banco.conjunto().clone(),
        &srv.cfg.area,
        &[ANA.to_owned(), BIA.to_owned()],
    )
    .await
    .unwrap();

    let agora = util::agora_unix();
    for (p, email, nome, papel) in [
        (ANA, ANA_EMAIL, "Ana", "administrador"),
        (BIA, BIA_EMAIL, "Bia", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
             VALUES (?1, ?2, ?3, ?4, 'completo', 'ativa', 'local', \
                     '$argon2id$v=19$m=19456,t=2,p=1$dGVzdGU$dGVzdGU', 1, 1, ?5, ?5, NULL) \
             ON CONFLICT(pessoa) DO UPDATE SET \
             email = excluded.email, nome = excluded.nome, papel = excluded.papel, \
             escopo_acesso = excluded.escopo_acesso, estado = excluded.estado, \
             origem_auth = excluded.origem_auth, senha_hash = excluded.senha_hash, \
             atualizado_em = excluded.atualizado_em",
        )
        .bind(p)
        .bind(email)
        .bind(nome)
        .bind(papel)
        .bind(agora)
        .execute(nucleo.pool_nucleo())
        .await
        .unwrap();
        nucleo
            .areas_srv
            .registrar_identidade(p, email, Some(p), agora)
            .await
            .unwrap();
    }

    sqlx::query(
        "INSERT INTO conversas \
         (id, email, area_trabalho, agente, sessao, titulo, estado, criado_em, atualizado_em) \
         VALUES \
         (42, ?1, 'trabalho', 'claude', 'sess-f2-42', 'Admin 42', 'ativa', ?3, ?3), \
         (43, ?1, 'trabalho', 'claude', 'sess-f2-43', 'Admin 43', 'ativa', ?3, ?3), \
         (44, ?1, 'trabalho', 'claude', 'sess-f2-44', 'Rotina 44', 'ativa', ?3, ?3), \
         (99, ?2, 'trabalho', 'claude', 'sess-f2-99', 'User 99', 'ativa', ?3, ?3)",
    )
    .bind(ANA_EMAIL)
    .bind(BIA_EMAIL)
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO rotinas_so \
         (email, slug, nome, cron, conversa_id, area_trabalho, criado_em, atualizado_em) \
         VALUES (?1, 'rotina-f2', 'Rotina F2', '0 * * * *', 44, 'trabalho', ?2, ?2)",
    )
    .bind(ANA_EMAIL)
    .bind(agora)
    .execute(nucleo.pool_nucleo())
    .await
    .unwrap();

    // Cofre local do time (obrigatório para origem_chave = gerada_cofre).
    let n3 = ContextoAutorizacaoC5::admin_valido(true);
    nucleo
        .c5
        .criar_cofre(
            &n3,
            ANA,
            false,
            &nucleo.cofre,
            &PedidoCriarCofre {
                nome: "time-ssh".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Time,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora,
        )
        .await
        .expect("criar cofre local do time");

    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    let soquete = cli::caminho_soquete(&pasta);
    let sock_ouv = cli::abrir_soquete(&soquete).unwrap();
    let (parar_tx, parar_rx) = watch::channel(false);
    tokio::spawn(cli::servir(srv.clone(), sock_ouv, parar_rx));

    Amb {
        nucleo,
        porta,
        soquete,
        area_dir,
        _parar: parar_tx,
        _dir: dir,
    }
}

struct Resp {
    status: u16,
    bruto: String,
    json: Value,
}

async fn http_req(
    porta: u16,
    metodo: &str,
    caminho: &str,
    headers_extra: &[(&str, &str)],
    corpo: Option<&Value>,
) -> Resp {
    let dados = corpo
        .map(|v| v.to_string().into_bytes())
        .unwrap_or_default();
    let mut req =
        format!("{metodo} {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n");
    for (k, v) in headers_extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if corpo.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", dados.len()));

    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    if !dados.is_empty() {
        c.write_all(&dados).await.unwrap();
    }
    let mut buf = Vec::new();
    c.read_to_end(&mut buf).await.unwrap();
    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..sep]).to_string();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let corpo_bytes = &buf[sep.saturating_add(4)..];
    let bruto = String::from_utf8_lossy(corpo_bytes).to_string();
    let json = serde_json::from_slice(corpo_bytes).unwrap_or(Value::Null);
    Resp {
        status,
        bruto,
        json,
    }
}

fn ctx_ana(conversa_id: i64) -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn ctx_bia() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: BIA_EMAIL.to_owned(),
        nome: "Bia".to_owned(),
        usuario: BIA.to_owned(),
        conversa_id: 99,
        funcionario_id: 0,
        externo: None,
        ferramentas_permitidas: None,
    }
}

fn ctx_ext_exec() -> ContextoChamadaMcp {
    ContextoChamadaMcp {
        email: ANA_EMAIL.to_owned(),
        nome: "Ext".to_owned(),
        usuario: ANA.to_owned(),
        conversa_id: 43,
        funcionario_id: 0,
        externo: Some(ContextoExternoMcp {
            token_id: "mcptok_f2".to_owned(),
            nome_token: "Externo".to_owned(),
            area_id: "trabalho".to_owned(),
            escopos: vec![EscopoMcpExterno::Leitura, EscopoMcpExterno::Execucao],
        }),
        ferramentas_permitidas: None,
    }
}

async fn operar(
    amb: &Amb,
    grupo: &str,
    acao: &str,
    pessoa: &str,
    ensaiar: bool,
    campos: &[&str],
) -> Value {
    let mut a = vec![
        grupo.to_owned(),
        acao.to_owned(),
        "--soquete".to_owned(),
        amb.soquete.to_string_lossy().to_string(),
        "--pessoa".to_owned(),
        pessoa.to_owned(),
        "--json".to_owned(),
    ];
    if ensaiar {
        a.push("--ensaiar".to_owned());
    }
    for c in campos {
        a.push((*c).to_owned());
    }
    let op = cli::parsear_args(&a).unwrap();
    let pedido = cli::montar_pedido(&op);
    cli::pedir(&amb.soquete, &pedido).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_servidor_gerenciar_s24_direto_e_travas() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");

    // 1. Padrão S-24 (admin_chat_direto = false): criar com gerada_cofre gera ac_ pendente.
    let res_s24 = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "criar",
                "nome": "Bot PG SP",
                "slug": "bot-pg-sp",
                "ambiente": "banco",
                "transporte": "direto",
                "host": "216.128.171.204",
                "porta": 22,
                "usuario_remoto": "root",
                "origem_chave": "gerada_cofre"
            }),
        )
        .await
        .expect("criar servidor via S-24");
    let v_s24: Value = serde_json::from_str(&res_s24).unwrap();
    assert_eq!(v_s24["ok"], true);
    assert_eq!(v_s24["pendente"], true);
    assert_eq!(v_s24["modo"], "por_ti_s24");
    let pedido_id = v_s24["pedido_id"].as_str().unwrap().to_owned();

    let n_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n_antes, 0);

    // Confirma em Por ti › Envios.
    let r_env = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let resumo = r_env.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_id))
        .unwrap()["resumo"]
        .as_str()
        .unwrap()
        .to_owned();

    let r_ok = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_id}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-srv-s24-1"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", r_ok.bruto);
    assert!(!r_ok.bruto.contains("OPENSSH PRIVATE KEY"));
    let pub_key = r_ok.json["envio"]["resultado"]["chave_publica_openssh"]
        .as_str()
        .unwrap();
    assert!(pub_key.starts_with("ssh-ed25519 "), "pub={pub_key}");

    let n_depois: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh WHERE slug = 'bot-pg-sp'")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(n_depois, 1);

    // 1b. Criar via S-24 informando impressao_digital_sha256 + host_key_algoritmo não falha com
    //     `servidor.pin_inline_proibido`: mostra o pin na prévia, cadastra em 2 passos e mantém
    //     o servidor criado em `aguardando_chave` se a sonda da host key não alcançar o host.
    let fp_teste = "SHA256:pFyPPf4oCPFW1SilUFemC0jjJqjlCpz0UPfhad1OHZo";
    let res_hk = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "criar",
                "nome": "GCP Build1",
                "slug": "gcp-build1-teste",
                "ambiente": "producao",
                "transporte": "direto",
                "host": "127.0.0.1",
                "porta": 1,
                "permitir_destino_privado": true,
                "permitir_loopback": true,
                "usuario_remoto": "leo",
                "origem_chave": "gerada_cofre",
                "impressao_digital_sha256": fp_teste,
                "host_key_algoritmo": "ssh-ed25519"
            }),
        )
        .await
        .expect("criar servidor com host key via S-24");
    let v_hk: Value = serde_json::from_str(&res_hk).unwrap();
    assert_eq!(v_hk["ok"], true, "{v_hk}");
    let pedido_hk = v_hk["pedido_id"].as_str().unwrap().to_owned();
    let r_env_hk = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let envio_hk = r_env_hk.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_hk))
        .expect("envio_hk listado");
    assert!(
        envio_hk["previa"]
            .as_str()
            .unwrap_or_default()
            .contains(fp_teste),
        "prévia deve exibir a host key aprovada: {envio_hk}"
    );
    let resumo_hk = envio_hk["resumo"].as_str().unwrap().to_owned();
    let r_ok_hk = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_hk}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-srv-s24-hk"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo_hk,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_ok_hk.status, 200, "{}", r_ok_hk.bruto);
    assert_eq!(r_ok_hk.json["envio"]["resultado"]["ok"], true);
    assert_eq!(r_ok_hk.json["envio"]["resultado"]["host_key_confirmada"], false);
    assert!(r_ok_hk.json["envio"]["resultado"]["aviso_host_key"].is_string());
    let n_hk: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM servidores_ssh WHERE slug = 'gcp-build1-teste'",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(n_hk, 1);

    // 2. Ativa opt-in admin_chat_direto = true.
    let r_get = http_req(
        amb.porta,
        "GET",
        "/api/v1/config/roteador",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let etag = r_get.json["etag"].as_str().unwrap().to_owned();
    let r_put = http_req(
        amb.porta,
        "PUT",
        "/api/v1/config/roteador",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "roteador": {
                "modelo": r_get.json["roteador"]["modelo"],
                "incluir_fora_caixa": r_get.json["roteador"]["incluir_fora_caixa"],
                "segundo_plano": r_get.json["roteador"]["segundo_plano"],
                "carregar_config_do_projeto": r_get.json["roteador"]["carregar_config_do_projeto"],
                "admin_chat_direto": true
            },
            "classe_modo": r_get.json["classe_modo"],
            "recuperacao": r_get.json["recuperacao"],
            "limites_maquina": r_get.json["limites_maquina"],
            "etag_base": etag
        })),
    )
    .await;
    assert_eq!(r_put.status, 200, "{}", r_put.bruto);

    // 3. Travas mesmo com admin_chat_direto = true: MCP externo, não-admin e rotina.
    let args_mut = json!({
        "acao": "criar",
        "nome": "Negado",
        "slug": "negado-f2",
        "ambiente": "outro",
        "transporte": "direto",
        "host": "1.2.3.4",
        "usuario_remoto": "root"
    });
    assert!(
        amb.nucleo
            .mcp
            .chamar_ferramenta(&ctx_ext_exec(), "servidor_gerenciar", args_mut.clone())
            .await
            .is_err()
    );
    assert!(
        amb.nucleo
            .mcp
            .chamar_ferramenta(&ctx_bia(), "servidor_gerenciar", args_mut.clone())
            .await
            .is_err()
    );
    assert!(
        amb.nucleo
            .mcp
            .chamar_ferramenta(&ctx_ana(44), "servidor_gerenciar", args_mut)
            .await
            .is_err()
    );

    // 4. Criar cloudflared_access, atualizar e remover direto.
    let r_dir = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "criar",
                "nome": "KVM4 Coolify",
                "slug": "kvm4",
                "ambiente": "producao",
                "transporte": "cloudflared_access",
                "host": "kvm4-ssh.nerdofertas.com",
                "hostname_access": "kvm4-ssh.nerdofertas.com",
                "usuario_remoto": "root"
            }),
        )
        .await
        .expect("criar kvm4 direto");
    let v_dir: Value = serde_json::from_str(&r_dir).unwrap();
    assert_eq!(v_dir["executado"], true);
    assert_eq!(v_dir["modo"], "direto");
    assert!(
        v_dir["resultado"]["chave_publica_openssh"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );

    let r_upd = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "atualizar",
                "servidor": "kvm4",
                "descricao": "Hostinger Coolify"
            }),
        )
        .await
        .expect("atualizar kvm4 direto");
    assert_eq!(
        serde_json::from_str::<Value>(&r_upd).unwrap()["executado"],
        true
    );

    let r_rem = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "remover",
                "servidor": "kvm4",
                "revogar_chave_cofre": true
            }),
        )
        .await
        .expect("remover kvm4 direto");
    assert_eq!(
        serde_json::from_str::<Value>(&r_rem).unwrap()["executado"],
        true
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operador_local_servidor_e_proxy_e_recusa_segredo_argv() {
    let amb = subir().await;

    // CLI recusa segredos em argv.
    for bad in ["--senha", "--chave-privada", "--passphrase"] {
        let a = vec![
            "proxy".to_owned(),
            "criar".to_owned(),
            "--soquete".to_owned(),
            amb.soquete.to_string_lossy().to_string(),
            "--pessoa".to_owned(),
            ANA.to_owned(),
            bad.to_owned(),
            "segredo".to_owned(),
        ];
        assert!(cli::parsear_args(&a).is_err(), "{bad} deve ser recusado");
    }

    // Servidor: ensaio não grava; criar gera Ed25519; listar/atualizar/remover funcionam.
    let srv_ens = operar(
        &amb,
        "servidor",
        "criar",
        ANA,
        true,
        &[
            "--nome",
            "Farm A1",
            "--slug",
            "farm-a1",
            "--ambiente",
            "producao",
            "--transporte",
            "direto",
            "--host",
            "147.15.69.225",
            "--usuario-remoto",
            "ubuntu",
            "--tags",
            "oracle,br",
        ],
    )
    .await;
    assert_eq!(srv_ens["ok"], true, "{srv_ens}");
    assert_eq!(srv_ens["resultado"]["ensaio"], true);
    let n0: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n0, 0);

    let srv_ok = operar(
        &amb,
        "servidor",
        "criar",
        ANA,
        false,
        &[
            "--nome",
            "Farm A1",
            "--slug",
            "farm-a1",
            "--ambiente",
            "producao",
            "--transporte",
            "direto",
            "--host",
            "147.15.69.225",
            "--usuario-remoto",
            "ubuntu",
            "--tags",
            "oracle,br",
        ],
    )
    .await;
    assert_eq!(srv_ok["ok"], true, "{srv_ok}");
    assert!(
        srv_ok["resultado"]["chave_publica_openssh"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );

    let srv_list = operar(&amb, "servidor", "listar", ANA, false, &[]).await;
    assert_eq!(
        srv_list["resultado"]["servidores"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let srv_upd = operar(
        &amb,
        "servidor",
        "atualizar",
        ANA,
        false,
        &["--servidor", "farm-a1", "--descricao", "Oracle SP"],
    )
    .await;
    assert_eq!(srv_upd["ok"], true, "{srv_upd}");

    let srv_rem = operar(
        &amb,
        "servidor",
        "remover",
        ANA,
        false,
        &["--servidor", "farm-a1", "--revogar-chave-cofre"],
    )
    .await;
    assert_eq!(srv_rem["ok"], true, "{srv_rem}");

    // Proxy: ensaio, criar sem vazar senha, atualizar com env_arquivo, listar, remover.
    let env_path = amb.area_dir.join("farm-proxies.env");
    std::fs::write(&env_path, format!("FARM_NODE_PASS={SENHA_PROXY}\n")).unwrap();
    let env_s = env_path.to_string_lossy().to_string();

    let px_ens = operar(
        &amb,
        "proxy",
        "criar",
        ANA,
        true,
        &[
            "--nome",
            "Fly US",
            "--slug",
            "farm-node-us",
            "--protocolo",
            "https",
            "--host",
            "farm-node.fly.dev",
            "--porta",
            "443",
            "--usuario",
            "corppane_iad",
            "--senha-env-arquivo",
            &env_s,
            "--senha-env-chave",
            "FARM_NODE_PASS",
        ],
    )
    .await;
    assert_eq!(px_ens["ok"], true, "{px_ens}");
    assert_eq!(px_ens["resultado"]["ensaio"], true);
    assert!(!px_ens.to_string().contains(SENHA_PROXY));

    let px_ok = operar(
        &amb,
        "proxy",
        "criar",
        ANA,
        false,
        &[
            "--nome",
            "Fly US",
            "--slug",
            "farm-node-us",
            "--protocolo",
            "https",
            "--host",
            "farm-node.fly.dev",
            "--porta",
            "443",
            "--usuario",
            "corppane_iad",
            "--senha-env-arquivo",
            &env_s,
            "--senha-env-chave",
            "FARM_NODE_PASS",
        ],
    )
    .await;
    assert_eq!(px_ok["ok"], true, "{px_ok}");
    assert!(!px_ok.to_string().contains(SENHA_PROXY));

    let px_row = sqlx::query("SELECT host, porta, protocolo, senha_cifrada FROM proxies_conectados WHERE slug = 'farm-node-us'")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(
        px_row.try_get::<String, _>("host").unwrap(),
        "farm-node.fly.dev"
    );
    assert_eq!(px_row.try_get::<i64, _>("porta").unwrap(), 443);
    let cif: String = px_row.try_get("senha_cifrada").unwrap();
    assert!(!cif.contains(SENHA_PROXY));
    let aberta = amb.nucleo.cofre.abrir_no_escopo(
        &nucleo_fundacao::cofre::EscopoCofre::Personalizado {
            escopo: "proxies".to_owned(),
            id: "global".to_owned(),
        },
        &cif,
    );
    assert_eq!(aberta.as_deref(), Some(SENHA_PROXY));

    let px_list = operar(&amb, "proxy", "listar", ANA, false, &[]).await;
    assert_eq!(px_list["resultado"]["proxies"].as_array().unwrap().len(), 1);

    // Bia (não-admin) recusada em operador_local.
    let px_bia = operar(&amb, "proxy", "listar", BIA, false, &[]).await;
    assert_eq!(px_bia["ok"], false);

    let px_rem = operar(
        &amb,
        "proxy",
        "remover",
        ANA,
        false,
        &["--proxy", "farm-node-us"],
    )
    .await;
    assert_eq!(px_rem["ok"], true, "{px_rem}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acesso_livre_tag_reservada_previa_campos_listar_e_prevalidacao() {
    let amb = subir().await;
    let pool = amb.nucleo.pool_nucleo();
    let auth_ana = format!("Bearer {TOK_ANA}");
    let agora = util::agora_unix();

    let contar_envios = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM admin_chat_pedidos")
            .fetch_one(pool)
            .await
            .unwrap()
    };
    let contar_chaves = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM chaves_cofre")
            .fetch_one(pool)
            .await
            .unwrap()
    };

    // 1. Tag reservada `acesso-livre-agentes` nunca pode ser enviada por agente no `criar`
    //    (inclusive com caixa alta/espaços). Não vira cartão nem cria chave/servidor.
    for tag_tentativa in ["acesso-livre-agentes", " ACESSO-LIVRE-AGENTES "] {
        let err = amb
            .nucleo
            .mcp
            .chamar_ferramenta(
                &ctx_ana(42),
                "servidor_gerenciar",
                json!({
                    "acao": "criar",
                    "nome": "Tentativa Livre",
                    "slug": "tentativa-livre",
                    "ambiente": "producao",
                    "transporte": "direto",
                    "host": "203.0.113.20",
                    "usuario_remoto": "leo",
                    "origem_chave": "gerada_cofre",
                    "tags": ["gcp", tag_tentativa]
                }),
            )
            .await
            .expect_err("criar com tag reservada deve ser recusado");
        assert!(
            err.to_string().contains("servidor.tag_reservada"),
            "erro inesperado para {tag_tentativa}: {err}"
        );
    }
    assert_eq!(contar_envios().await, 0);
    assert_eq!(contar_chaves().await, 0);

    // 2. Cadastro válido exibe `tags=[...]` na prévia de Por ti › Envios.
    let res_ok = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "criar",
                "nome": "VPS Previa",
                "slug": "vps-previa",
                "ambiente": "producao",
                "transporte": "direto",
                "host": "203.0.113.21",
                "porta": 22,
                "usuario_remoto": "leo",
                "origem_chave": "gerada_cofre",
                "tags": ["gcp", "prod"]
            }),
        )
        .await
        .expect("criar valido");
    let pedido_criar = serde_json::from_str::<Value>(&res_ok).unwrap()["pedido_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r_env = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let env_criar = r_env.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_criar))
        .expect("envio criar listado");
    let previa_criar = env_criar["previa"].as_str().unwrap_or_default();
    assert!(
        previa_criar.contains("tags=[gcp, prod]"),
        "prévia do cadastro deve mostrar tags: {previa_criar}"
    );
    let resumo_criar = env_criar["resumo"].as_str().unwrap().to_owned();
    let r_conf = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_criar}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-previa-criar"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo_criar,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_conf.status, 200, "{}", r_conf.bruto);
    let chaves_pos_criar = contar_chaves().await;
    let envios_pos_criar = contar_envios().await;

    // 3. Sobras da #106107 (preservando a33c8ca9): slug repetido, campo inválido,
    //    `cofre_existente` sem `chave_id`, `importada_cofre` sem chave e host_key inválida
    //    são recusados na hora, sem virar cartão nem gerar chave no Cofre.
    for (rotulo, args, trecho_esperado) in [
        (
            "slug repetido",
            json!({
                "acao": "criar",
                "nome": "VPS Previa 2",
                "slug": "vps-previa",
                "ambiente": "producao",
                "transporte": "direto",
                "host": "203.0.113.22",
                "usuario_remoto": "leo",
                "origem_chave": "gerada_cofre"
            }),
            "servidor.slug_duplicado",
        ),
        (
            "loopback sem privado",
            json!({
                "acao": "criar",
                "nome": "Loopback Ruim",
                "slug": "loopback-ruim",
                "ambiente": "desenvolvimento",
                "transporte": "direto",
                "host": "127.0.0.1",
                "permitir_loopback": true,
                "usuario_remoto": "leo",
                "origem_chave": "gerada_cofre"
            }),
            "permitir_destino_privado",
        ),
        (
            "cofre_existente sem chave_id",
            json!({
                "acao": "criar",
                "nome": "Sem Chave ID",
                "slug": "sem-chave-id",
                "ambiente": "producao",
                "transporte": "direto",
                "host": "203.0.113.23",
                "usuario_remoto": "leo",
                "origem_chave": "cofre_existente"
            }),
            "chave_id",
        ),
        (
            "importada_cofre sem chave",
            json!({
                "acao": "criar",
                "nome": "Sem Privada",
                "slug": "sem-privada",
                "ambiente": "producao",
                "transporte": "direto",
                "host": "203.0.113.24",
                "usuario_remoto": "leo",
                "origem_chave": "importada_cofre"
            }),
            "importada_cofre",
        ),
        (
            "host_key invalida",
            json!({
                "acao": "criar",
                "nome": "FP Invalida",
                "slug": "fp-invalida",
                "ambiente": "producao",
                "transporte": "direto",
                "host": "203.0.113.25",
                "usuario_remoto": "leo",
                "origem_chave": "gerada_cofre",
                "impressao_digital_sha256": "MD5:invalido"
            }),
            "SHA256",
        ),
    ] {
        let err = amb
            .nucleo
            .mcp
            .chamar_ferramenta(&ctx_ana(42), "servidor_gerenciar", args)
            .await
            .expect_err(&format!("{rotulo} deve ser recusado na abertura"));
        let msg = err.to_string();
        assert!(
            msg.to_ascii_lowercase()
                .contains(&trecho_esperado.to_ascii_lowercase()),
            "{rotulo}: erro={msg}, esperava '{trecho_esperado}'"
        );
    }
    assert_eq!(contar_envios().await, envios_pos_criar);
    assert_eq!(contar_chaves().await, chaves_pos_criar);

    // Operador local também recusa slug repetido sem gerar nova chave no Cofre.
    let dup_op = operar(
        &amb,
        "servidor",
        "criar",
        ANA,
        false,
        &[
            "--nome",
            "VPS Previa Dup",
            "--slug",
            "vps-previa",
            "--ambiente",
            "producao",
            "--transporte",
            "direto",
            "--host",
            "203.0.113.26",
            "--usuario-remoto",
            "leo",
        ],
    )
    .await;
    assert_eq!(dup_op["ok"], false, "{dup_op}");
    assert_eq!(contar_chaves().await, chaves_pos_criar);

    // 4. `atualizar` por agente recusa `acesso-livre-agentes` em `tags` e, quando válido,
    //    mostra cada campo com o valor novo na prévia de Por ti › Envios.
    let err_upd_tag = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "atualizar",
                "servidor": "vps-previa",
                "tags": ["gcp", "acesso-livre-agentes"]
            }),
        )
        .await
        .expect_err("atualizar com tag reservada deve ser recusado");
    assert!(
        err_upd_tag.to_string().contains("servidor.tag_reservada"),
        "{err_upd_tag}"
    );
    assert_eq!(contar_envios().await, envios_pos_criar);

    let res_upd = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "atualizar",
                "servidor": "vps-previa",
                "descricao": "Atualizada pelo teste",
                "porta": 2222,
                "tags": ["gcp", "sp"]
            }),
        )
        .await
        .expect("atualizar valido");
    let pedido_upd = serde_json::from_str::<Value>(&res_upd).unwrap()["pedido_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r_env2 = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let env_upd = r_env2.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_upd))
        .expect("envio atualizar listado");
    let previa_upd = env_upd["previa"].as_str().unwrap_or_default();
    assert!(
        previa_upd.contains("descricao=\"Atualizada pelo teste\"")
            && previa_upd.contains("porta=2222")
            && previa_upd.contains("tags=[\"gcp\", \"sp\"]"),
        "prévia da atualização deve mostrar cada campo e valor novo: {previa_upd}"
    );
    let resumo_upd = env_upd["resumo"].as_str().unwrap().to_owned();
    let r_conf_upd = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_upd}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-previa-upd"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo_upd,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_conf_upd.status, 200, "{}", r_conf_upd.bruto);

    // 5. Servidor marcado com `acesso-livre-agentes` pela pessoa preserva a marca quando um
    //    agente atualiza `tags` comuns, e aparece no `servidores_listar` para funcionários do
    //    admin sem regra explícita (mas respeita restrição explícita `nenhum` e bloqueia não-admin).
    sqlx::query(
        "UPDATE servidores_ssh SET tags_json = '[\"gcp\",\"sp\",\"acesso-livre-agentes\"]' \
          WHERE slug = 'vps-previa'",
    )
    .execute(pool)
    .await
    .unwrap();

    // Cria segundo servidor (NÃO livre) para contrastar na listagem.
    let srv_restrito = operar(
        &amb,
        "servidor",
        "criar",
        ANA,
        false,
        &[
            "--nome",
            "VPS Restrito",
            "--slug",
            "vps-restrito",
            "--ambiente",
            "producao",
            "--transporte",
            "direto",
            "--host",
            "203.0.113.27",
            "--usuario-remoto",
            "leo",
            "--tags",
            "prod",
        ],
    )
    .await;
    assert_eq!(srv_restrito["ok"], true, "{srv_restrito}");

    // Atualiza tags comuns na `vps-previa` via agente: mantém `acesso-livre-agentes`.
    let res_upd2 = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "servidor_gerenciar",
            json!({
                "acao": "atualizar",
                "servidor": "vps-previa",
                "tags": ["gcp", "us-east1"]
            }),
        )
        .await
        .expect("atualizar tags em servidor livre");
    let pedido_upd2 = serde_json::from_str::<Value>(&res_upd2).unwrap()["pedido_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r_env3 = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let resumo_upd2 = r_env3.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_upd2))
        .unwrap()["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    let r_conf_upd2 = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_upd2}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-previa-upd2"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo_upd2,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_conf_upd2.status, 200, "{}", r_conf_upd2.bruto);
    let tags_pos: String =
        sqlx::query_scalar("SELECT tags_json FROM servidores_ssh WHERE slug = 'vps-previa'")
            .fetch_one(pool)
            .await
            .unwrap();
    let tags_vec: Vec<String> = serde_json::from_str(&tags_pos).unwrap();
    assert!(
        tags_vec.iter().any(|t| t == "acesso-livre-agentes")
            && tags_vec.iter().any(|t| t == "us-east1"),
        "editar tags por agente deve preservar acesso-livre-agentes: {tags_vec:?}"
    );

    // Funcionário sem linha em `servidores_ssh_permissoes`: vê `vps-previa` (livre), não vê `vps-restrito`.
    let fid: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios (slug, nome, ativo, criado_em, atualizado_em) \
         VALUES ('dev-infra', 'Dev Infra', 1, ?1, ?1) RETURNING id",
    )
    .bind(agora * 1000)
    .fetch_one(pool)
    .await
    .unwrap();
    let mut ctx_func = ctx_ana(42);
    ctx_func.funcionario_id = fid;

    let res_list = amb
        .nucleo
        .mcp
        .chamar_ferramenta(&ctx_func, "servidores_listar", json!({}))
        .await
        .expect("servidores_listar funcionario");
    let v_list: Value = serde_json::from_str(&res_list).unwrap();
    let itens = v_list["servidores"].as_array().unwrap();
    assert_eq!(
        itens.len(),
        1,
        "só o servidor livre deve aparecer: {v_list}"
    );
    assert_eq!(itens[0]["slug"], "vps-previa");
    assert_eq!(itens[0]["nivel_efetivo"], "operar");
    assert_eq!(itens[0]["acesso_livre_agentes"], true);

    // Restrição explícita `nenhum` para o funcionário remove `vps-previa` da listagem.
    let srv_livre_id: String =
        sqlx::query_scalar("SELECT id FROM servidores_ssh WHERE slug = 'vps-previa'")
            .fetch_one(pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO servidores_ssh_permissoes \
            (servidor_id, funcionario_id, nivel_permissao, pastas_permitidas_json, \
             comandos_negados_extra_json, atualizado_por, atualizado_em) \
         VALUES (?1, ?2, 'nenhum', '[]', '[]', 'ana', ?3)",
    )
    .bind(&srv_livre_id)
    .bind(fid)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let res_list_neg = amb
        .nucleo
        .mcp
        .chamar_ferramenta(&ctx_func, "servidores_listar", json!({}))
        .await
        .expect("servidores_listar com restricao");
    let v_list_neg: Value = serde_json::from_str(&res_list_neg).unwrap();
    assert!(
        v_list_neg["servidores"].as_array().unwrap().is_empty(),
        "restrição explícita nenhum deve esconder o servidor livre: {v_list_neg}"
    );

    // Usuário não-admin (Bia) não enxerga servidor livre sem permissão explícita.
    let res_bia_list = amb
        .nucleo
        .mcp
        .chamar_ferramenta(&ctx_bia(), "servidores_listar", json!({}))
        .await
        .expect("servidores_listar bia");
    let v_bia_list: Value = serde_json::from_str(&res_bia_list).unwrap();
    assert!(
        v_bia_list["servidores"].as_array().unwrap().is_empty(),
        "não-admin não deve ver servidor livre sem permissão: {v_bia_list}"
    );

    // 6. HTTP POST e PATCH sem Nível 3 nunca ativam `acesso-livre-agentes` via campo `tags`.
    let cofre_id: String = sqlx::query_scalar(
        "SELECT id FROM cofres_externos WHERE provedor = 'local_hkdf' AND escopo = 'time' LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let r_post = http_req(
        amb.porta,
        "POST",
        "/api/v1/servidores",
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-http-dev-tag"),
        ],
        Some(&json!({
            "nome": "Dev Tag",
            "slug": "dev-tag",
            "ambiente": "desenvolvimento",
            "transporte": "direto",
            "host": "203.0.113.28",
            "porta": 22,
            "usuario_remoto": "leo",
            "origem_chave": "gerada_cofre",
            "cofre_destino_id": cofre_id,
            "acesso_livre_agentes": false,
            "tags": ["dev", "acesso-livre-agentes"]
        })),
    )
    .await;
    assert_eq!(r_post.status, 201, "{}", r_post.bruto);
    assert_eq!(r_post.json["servidor"]["acesso_livre_agentes"], false);
    assert_eq!(r_post.json["servidor"]["tags"], json!(["dev"]));
    let dev_id = r_post.json["servidor"]["id"].as_str().unwrap().to_owned();
    let dev_etag = r_post.json["servidor"]["etag"].as_str().unwrap().to_owned();

    let r_patch = http_req(
        amb.porta,
        "PATCH",
        &format!("/api/v1/servidores/{dev_id}"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-http-dev-patch"),
        ],
        Some(&json!({
            "etag": dev_etag,
            "tags": ["dev", "ACESSO-LIVRE-AGENTES"]
        })),
    )
    .await;
    assert_eq!(r_patch.status, 200, "{}", r_patch.bruto);
    assert_eq!(r_patch.json["servidor"]["acesso_livre_agentes"], false);
    assert_eq!(r_patch.json["servidor"]["tags"], json!(["dev"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codemode_orq_servidor_gerenciar_s24_direto_e_travas() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");

    // 1. Padrão S-24 (admin_chat_direto = false): orq.servidor.gerenciar via `codigo` gera `ac_`.
    let res_s24 = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "codigo",
            json!({
                "codigo": r#"return await orq.servidor.gerenciar({
                    acao: "criar",
                    nome: "GCP US2 CodeMode",
                    slug: "gcp-us2-cm",
                    ambiente: "producao",
                    transporte: "direto",
                    host: "35.211.221.85",
                    porta: 22,
                    usuario_remoto: "leo",
                    origem_chave: "gerada_cofre"
                });"#
            }),
        )
        .await
        .expect("criar servidor via orq.servidor.gerenciar (S-24)");
    let v_s24: Value = serde_json::from_str(&res_s24).expect("json s24");
    assert_eq!(v_s24["ok"], true, "{v_s24}");
    assert_eq!(v_s24["pendente"], true, "{v_s24}");
    assert_eq!(v_s24["modo"], "por_ti_s24", "{v_s24}");
    let pedido_id = v_s24["pedido_id"].as_str().unwrap().to_owned();

    let n_antes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(n_antes, 0);

    // Confirma em Por ti › Envios e verifica criação sem vazar chave privada.
    let r_env = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let resumo = r_env.json["envios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"].as_str() == Some(&pedido_id))
        .unwrap()["resumo"]
        .as_str()
        .unwrap()
        .to_owned();
    let r_ok = http_req(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/envios/{pedido_id}/responder"),
        &[
            ("Authorization", &auth_ana),
            ("X-Nucleo-Acao", "1"),
            ("Idempotency-Key", "idem-cm-srv-s24-1"),
        ],
        Some(&json!({
            "decisao": "confirmar",
            "resumo": resumo,
            "origem_entrada": "app"
        })),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", r_ok.bruto);
    assert!(!r_ok.bruto.contains("OPENSSH PRIVATE KEY"));

    // 2. Ativa opt-in admin_chat_direto = true.
    let r_get = http_req(
        amb.porta,
        "GET",
        "/api/v1/config/roteador",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    let etag = r_get.json["etag"].as_str().unwrap().to_owned();
    let r_put = http_req(
        amb.porta,
        "PUT",
        "/api/v1/config/roteador",
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "roteador": {
                "modelo": r_get.json["roteador"]["modelo"],
                "incluir_fora_caixa": r_get.json["roteador"]["incluir_fora_caixa"],
                "segundo_plano": r_get.json["roteador"]["segundo_plano"],
                "carregar_config_do_projeto": r_get.json["roteador"]["carregar_config_do_projeto"],
                "admin_chat_direto": true
            },
            "classe_modo": r_get.json["classe_modo"],
            "recuperacao": r_get.json["recuperacao"],
            "limites_maquina": r_get.json["limites_maquina"],
            "etag_base": etag
        })),
    )
    .await;
    assert_eq!(r_put.status, 200, "{}", r_put.bruto);

    // 3. Travas mesmo com admin_chat_direto = true: MCP externo, não-admin, rotina e allowlist.
    let script_criar = r#"return await orq.servidor.gerenciar({
        acao: "criar",
        nome: "Negado CM",
        slug: "negado-cm",
        ambiente: "outro",
        transporte: "direto",
        host: "1.2.3.4",
        usuario_remoto: "root"
    });"#;
    for (rotulo, ctx) in [
        ("mcp_externo", ctx_ext_exec()),
        ("nao_admin", ctx_bia()),
        ("rotina", ctx_ana(44)),
        (
            "allowlist_sem_gerenciar",
            ContextoChamadaMcp {
                ferramentas_permitidas: Some(vec![
                    "codigo".to_owned(),
                    "servidores_listar".to_owned(),
                ]),
                ..ctx_ana(42)
            },
        ),
    ] {
        let err = amb
            .nucleo
            .mcp
            .chamar_ferramenta(&ctx, "codigo", json!({ "codigo": script_criar }))
            .await
            .expect_err(&format!("{rotulo} deveria ser recusado"));
        assert_eq!(err.status, 403, "{rotulo}: {}", err.mensagem);
    }

    // 4. Criar, atualizar e remover direto via orq.servidor.gerenciar.
    let r_dir = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "codigo",
            json!({
                "codigo": r#"return await orq.servidor.gerenciar({
                    acao: "criar",
                    nome: "KVM4 CM",
                    slug: "kvm4-cm",
                    ambiente: "producao",
                    transporte: "cloudflared_access",
                    host: "kvm4-cm-ssh.exemplo.com",
                    hostname_access: "kvm4-cm-ssh.exemplo.com",
                    usuario_remoto: "root"
                });"#
            }),
        )
        .await
        .expect("criar direto via codemode");
    let v_dir: Value = serde_json::from_str(&r_dir).unwrap();
    assert_eq!(v_dir["executado"], true, "{v_dir}");
    assert_eq!(v_dir["modo"], "direto", "{v_dir}");
    assert!(
        v_dir["resultado"]["chave_publica_openssh"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );
    assert!(!r_dir.contains("OPENSSH PRIVATE KEY"));

    let r_upd = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "codigo",
            json!({
                "codigo": r#"return await orq.servidor.gerenciar({
                    acao: "atualizar",
                    servidor: "kvm4-cm",
                    descricao: "Atualizado via Code Mode"
                });"#
            }),
        )
        .await
        .expect("atualizar direto via codemode");
    assert_eq!(
        serde_json::from_str::<Value>(&r_upd).unwrap()["executado"],
        true
    );

    let r_rem = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "codigo",
            json!({
                "codigo": r#"return await orq.servidor.gerenciar({
                    acao: "remover",
                    servidor: "kvm4-cm",
                    revogar_chave_cofre: true
                });"#
            }),
        )
        .await
        .expect("remover direto via codemode");
    assert_eq!(
        serde_json::from_str::<Value>(&r_rem).unwrap()["executado"],
        true
    );

    let n_kvm4: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM servidores_ssh WHERE slug = 'kvm4-cm'")
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(n_kvm4, 0);

    // 5. sondar_host_key em servidor inexistente devolve erro limpo (404) e nunca 500.
    let err_hk = amb
        .nucleo
        .mcp
        .chamar_ferramenta(
            &ctx_ana(42),
            "codigo",
            json!({
                "codigo": r#"return await orq.servidor.gerenciar({
                    acao: "sondar_host_key",
                    servidor: "nao-existe-cm"
                });"#
            }),
        )
        .await
        .expect_err("sondar_host_key inexistente");
    assert_eq!(err_hk.status, 404, "{}", err_hk.mensagem);
}
