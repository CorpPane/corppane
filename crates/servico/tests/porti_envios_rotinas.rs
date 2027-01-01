//! Testes de integração de `Por ti › Envios` para propostas pendentes de rotinas (`rotinas_so`):
//! - `GET /api/v1/por-ti/envios` inclui `rotinas`, `rotinas_teto` (`null`, sem teto) e `rotinas_total_pendentes`;
//! - `GET /api/orq/por-ti/resumo` soma `rotinas_pendentes` em `total` e `por_area`;
//! - Isolamento entre pessoas (Bia não vê propostas de Ana) e `so_apps` (lista vazia);
//! - `POST /api/orq/rotinas-so/{id}/aprovar` e `/recusar` com CAS removem as propostas das duas rotas.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::rotinas_so::EntradaRotinasChat;
use serde_json::{Value, json};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ANA: &str = "ana";
const ANA_EMAIL: &str = "ana@exemplo.com";
const BIA: &str = "bia";
const BIA_EMAIL: &str = "bia@exemplo.com";
const APPS: &str = "apps";
const APPS_EMAIL: &str = "apps@exemplo.com";
const TOK_ANA: &str = "tok-ana-porti-rotinas-0123456789abcdef";
const TOK_BIA: &str = "tok-bia-porti-rotinas-0123456789abcdef";
const TOK_APPS: &str = "tok-apps-porti-rotinas-0123456789abcdef";

struct Amb {
    nucleo: Arc<NucleoDominio>,
    porta: u16,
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
    #[cfg(unix)]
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
            token_cfg(TOK_APPS, APPS, "Apps", Papel::Usuario),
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
        raiz_areas: Some(raiz.clone()),
        raizes_proibidas_extras: Vec::new(),
        area_padrao: Some("trabalho".to_owned()),
        area: vec![AreaConfig {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            descricao: String::new(),
            caminho: area_dir,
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
    for (p, email, nome, papel, escopo) in [
        (ANA, ANA_EMAIL, "Ana", "administrador", "completo"),
        (BIA, BIA_EMAIL, "Bia", "usuario", "completo"),
        (APPS, APPS_EMAIL, "Apps", "usuario", "so_apps"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
              versao_seguranca, epoca_aparelhos, criado_em, atualizado_em, desativado_em) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'ativa', 'local', \
                     '$argon2id$v=19$m=19456,t=2,p=1$dGVzdGU$dGVzdGU', 1, 1, ?6, ?6, NULL) \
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
        .bind(escopo)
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

    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    Amb {
        nucleo,
        porta,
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

#[tokio::test]
async fn por_ti_envios_e_resumo_exibem_e_decidem_propostas_de_rotinas() {
    let amb = subir().await;
    let auth_ana = format!("Bearer {TOK_ANA}");
    let auth_bia = format!("Bearer {TOK_BIA}");
    let auth_apps = format!("Bearer {TOK_APPS}");

    let pessoa_ana = PessoaAgenda {
        email: ANA_EMAIL.to_owned(),
        nome: "Ana".to_owned(),
        via: "chat".to_owned(),
        usuario: ANA.to_owned(),
        eh_ponte: false,
    };
    let agora_ms = util::agora_unix() * 1000;

    // 1) Propor rotina de agente e rotina de script pelo chat.
    let p_agente = EntradaRotinasChat {
        acao: "propor".to_owned(),
        slug: Some("so-teste-agente".to_owned()),
        nome: Some("Vigia de teste (agente)".to_owned()),
        descricao: Some("Confere filas.".to_owned()),
        grupo: Some("Testes".to_owned()),
        modo: Some("agente".to_owned()),
        cron: Some("17 */2 * * *".to_owned()),
        fuso: Some("UTC".to_owned()),
        teto_min: Some(30),
        prompt: Some("Verificar pendências e resumir.".to_owned()),
        nota: Some("Proposta de teste para Por ti › Envios.".to_owned()),
        area_trabalho: Some("trabalho".to_owned()),
        ..Default::default()
    };
    amb.nucleo
        .rotinas_so
        .chamar_pelo_chat(&pessoa_ana, &p_agente, agora_ms)
        .await
        .expect("propor rotina agente");

    let p_script = EntradaRotinasChat {
        acao: "propor".to_owned(),
        slug: Some("so-teste-script".to_owned()),
        nome: Some("Queima programada (script)".to_owned()),
        descricao: Some("Script determinístico.".to_owned()),
        grupo: Some("Testes".to_owned()),
        modo: Some("script".to_owned()),
        cron: Some("17 */2 * * *".to_owned()),
        fuso: Some("UTC".to_owned()),
        teto_min: Some(45),
        comando: Some("echo ok".to_owned()),
        nota: Some("Script com aprovação de admin.".to_owned()),
        area_trabalho: Some("trabalho".to_owned()),
        ..Default::default()
    };
    amb.nucleo
        .rotinas_so
        .chamar_pelo_chat(&pessoa_ana, &p_script, agora_ms + 10)
        .await
        .expect("propor rotina script");

    // 2) GET /api/v1/por-ti/envios retorna as duas propostas e rotinas_teto null (sem limite).
    let r_env = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_env.status, 200, "{}", r_env.bruto);
    assert!(
        r_env.json["rotinas_teto"].is_null(),
        "rotinas_teto deve ser null (sem limite): {}",
        r_env.bruto
    );
    assert_eq!(r_env.json["rotinas_total_pendentes"].as_u64(), Some(2));
    let rotinas = r_env.json["rotinas"].as_array().unwrap();
    assert_eq!(rotinas.len(), 2, "{}", r_env.bruto);

    let r_ag = rotinas
        .iter()
        .find(|x| x["slug"] == "so-teste-agente")
        .expect("so-teste-agente em por-ti/envios");
    assert_eq!(r_ag["pode_responder"], true);
    assert_eq!(r_ag["exige_admin"], false);
    assert_eq!(r_ag["proposta"]["tipo"], "criar");
    assert_eq!(r_ag["proposta"]["nota"], "Proposta de teste para Por ti › Envios.");

    let r_sc = rotinas
        .iter()
        .find(|x| x["slug"] == "so-teste-script")
        .expect("so-teste-script em por-ti/envios");
    assert_eq!(r_sc["pode_responder"], true);
    assert_eq!(r_sc["exige_admin"], true);

    // 3) GET /api/orq/por-ti/resumo conta rotinas_pendentes == 2 em total e por_area.
    let r_res = http_req(
        amb.porta,
        "GET",
        "/api/orq/por-ti/resumo?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_res.status, 200, "{}", r_res.bruto);
    assert_eq!(r_res.json["rotinas_pendentes"].as_u64(), Some(2));
    assert!(r_res.json["total"].as_u64().unwrap() >= 2);
    assert!(r_res.json["por_area"]["trabalho"].as_u64().unwrap() >= 2);

    // 4) Isolamento: Bia não vê propostas de Ana; conta so_apps recebe listas vazias.
    let r_bia = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios?area=trabalho",
        &[("Authorization", &auth_bia)],
        None,
    )
    .await;
    assert_eq!(r_bia.status, 200, "{}", r_bia.bruto);
    assert_eq!(r_bia.json["rotinas"].as_array().unwrap().len(), 0);
    assert_eq!(r_bia.json["rotinas_total_pendentes"].as_u64(), Some(0));

    let r_apps = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios",
        &[("Authorization", &auth_apps)],
        None,
    )
    .await;
    assert_eq!(r_apps.status, 200, "{}", r_apps.bruto);
    assert_eq!(r_apps.json["rotinas"].as_array().unwrap().len(), 0);
    assert_eq!(r_apps.json["rotinas_total_pendentes"].as_u64(), Some(0));

    // 5) Aprovar agente com CAS → some de por-ti/envios e cai para 1 no resumo.
    let ag_id = r_ag["id"].as_i64().unwrap();
    let r_apr = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{ag_id}/aprovar"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "ligar": true,
            "hash_revisao": r_ag["hash_revisao"],
            "esperado_atualizado_em": r_ag["atualizado_em"],
        })),
    )
    .await;
    assert_eq!(r_apr.status, 200, "{}", r_apr.bruto);

    let r_env2 = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_env2.json["rotinas"].as_array().unwrap().len(), 1);
    assert_eq!(r_env2.json["rotinas_total_pendentes"].as_u64(), Some(1));

    // 6) Recusar script com CAS → zera por-ti/envios e por-ti/resumo.
    let sc_id = r_sc["id"].as_i64().unwrap();
    let r_rec = http_req(
        amb.porta,
        "POST",
        &format!("/api/orq/rotinas-so/{sc_id}/recusar"),
        &[("Authorization", &auth_ana), ("X-Nucleo-Acao", "1")],
        Some(&json!({
            "hash_revisao": r_sc["hash_revisao"],
            "esperado_atualizado_em": r_sc["atualizado_em"],
        })),
    )
    .await;
    assert_eq!(r_rec.status, 200, "{}", r_rec.bruto);

    let r_env3 = http_req(
        amb.porta,
        "GET",
        "/api/v1/por-ti/envios?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_env3.json["rotinas"].as_array().unwrap().len(), 0);
    assert_eq!(r_env3.json["rotinas_total_pendentes"].as_u64(), Some(0));

    let r_res3 = http_req(
        amb.porta,
        "GET",
        "/api/orq/por-ti/resumo?area=trabalho",
        &[("Authorization", &auth_ana)],
        None,
    )
    .await;
    assert_eq!(r_res3.json["rotinas_pendentes"].as_u64(), Some(0));
}
