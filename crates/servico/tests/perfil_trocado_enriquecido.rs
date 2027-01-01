//! Testa enriquecimento de `sessao.perfil_trocado` no histórico (`GET /api/v1/sessoes/{s}/eventos`)
//! com apelidos amigáveis das contas (`perfil_anterior_rotulo`, `perfil_novo_rotulo`),
//! `agente` e `modelo` da sessão.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

mod z14_comum;

use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::nucleo::estado::sha256_hex;
use servico::retencao::Retencao;
use servico::seguranca::Par;
use servico::{Srv, montar_app, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use z14_comum::abrir_dominio;

const ORIGEM_OK: &str = "https://tela.exemplo";
const TOK_ANA: &str = "tok-vis-ana-0123456789abcdef";
const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

async fn req_get(porta: u16, caminho: &str) -> (u16, Value) {
    let s = format!(
        "GET {caminho} HTTP/1.1\r\nHost: 127.0.0.1:{porta}\r\nConnection: close\r\n\
         Authorization: Bearer {TOK_ANA}\r\nOrigin: {ORIGEM_OK}\r\n\r\n"
    );
    let mut c = TcpStream::connect(("127.0.0.1", porta)).await.unwrap();
    c.write_all(s.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let cabeca = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
    let status = cabeca
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let corpo = &buf[i + 4..];
    let v = serde_json::from_slice(corpo).unwrap_or(Value::Null);
    (status, v)
}

#[tokio::test]
async fn historico_enriquece_sessao_perfil_trocado_com_apelidos_e_modelo() {
    let dir = tempfile::tempdir().unwrap();
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
    let pasta_trabalho = raiz.join("trabalho").to_string_lossy().into_owned();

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
        token: vec![Token {
            resumo: format!("sha256:{}", sha256_hex(TOK_ANA)),
            pessoa: "ana@exemplo.com".to_owned(),
            nome: "Ana".to_owned(),
            papel: Papel::Administrador,
            tipo_ator: TipoAtor::Pessoa,
            escopos: Vec::new(),
        }],
        origens_permitidas: vec![ORIGEM_OK.to_owned()],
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
            caminho: raiz.join("trabalho"),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["ana@exemplo.com".to_owned()],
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

    let srv = Srv::novo(cfg).unwrap();
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana@exemplo.com', 'ana@exemplo.com', 'Ana', 'administrador', 'completo', 'local', 'ativa', ?1, ?2, ?2) \
         ON CONFLICT(pessoa) DO NOTHING",
    )
    .bind(HASH_SENHA_DEMO)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    for (cid, apelido) in [
        ("ct_d1018250660fcf595c275146", "alonso40 (Ultra 1)"),
        ("ct_8977b069be4504be2b69f046", "alonso (Ultra 3)"),
    ] {
        let hash = util::sha256_hex(cid.as_bytes());
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', 'ana@exemplo.com', 'antigravity', 'login_assinatura', ?2, 'dono', \
                     'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', \
                     'ana@exemplo.com', 'titular_reauth', ?3, 'etag-vis-1', ?4, ?4, ?4)",
        )
        .bind(cid)
        .bind(apelido)
        .bind(&hash)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }

    let sid = "s-vis-perfil";
    let no = "no-vis-1";
    srv.banco
        .gravar(
            NOS,
            no,
            &json!({
                "no": no,
                "chave_publica": "kpub-vis-1",
                "impressao_digital": util::sha256_hex(no.as_bytes()),
                "dono": "ana@exemplo.com",
                "autorizados": [],
                "estado": "ativo",
                "maquina": "maq-vis-1",
                "usuario": "ana",
                "criado_em": util::agora(),
            }),
        )
        .unwrap();
    srv.banco
        .gravar(
            SESSOES,
            sid,
            &json!({
                "sessao": sid,
                "no": no,
                "dono_sessao": "ana@exemplo.com",
                "area": "trabalho",
                "pasta": pasta_trabalho,
                "estado": "livre",
                "agente": "antigravity",
                "modelo": "gemini-4-neon",
                "perfil": "c10-ct_8977b069be4504be2b69f046",
            }),
        )
        .unwrap();

    let ev = json!({
        "evento_id": 10,
        "no": no,
        "sessao": sid,
        "nome": "sessao.perfil_trocado",
        "hora": "2027-01-01T05:58:46Z",
        "dados": {
            "perfil_anterior": "c10-ct_d1018250660fcf595c275146",
            "perfil_novo": "c10-ct_8977b069be4504be2b69f046",
            "reiniciou_processo": false,
            "sessao_acp_renovada": true
        }
    });
    let ev_str = ev.to_string();
    sqlx::query(
        "INSERT INTO eventos_consumo \
         (seq_global, evento_id, sessao_id, no_id, area_id, pessoa, nome, hora, \
          envelope_json, tamanho_bytes, criado_em) \
         VALUES (10, 10, ?1, ?2, 'trabalho', 'ana@exemplo.com', 'sessao.perfil_trocado', \
                 '2027-01-01T05:58:46Z', ?3, ?4, ?5)",
    )
    .bind(sid)
    .bind(no)
    .bind(&ev_str)
    .bind(ev_str.len() as i64)
    .bind(agora)
    .execute(srv.banco.pool_eventos())
    .await
    .unwrap();

    let nucleo = abrir_dominio(&srv, &["ana@exemplo.com"]).await;
    let app = montar_app(srv.clone(), Some(Arc::clone(&nucleo)));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    let ouvinte = servico::ouvinte::Ouvinte::claro(l).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ouvinte, app.into_make_service_with_connect_info::<Par>()).await;
    });

    let (status, j) = req_get(porta, &format!("/api/v1/sessoes/{sid}/eventos")).await;
    assert_eq!(status, 200, "GET eventos falhou: {j}");
    let evs = j["eventos"].as_array().unwrap();
    assert_eq!(evs.len(), 1);
    let d = &evs[0]["dados"];
    assert_eq!(d["perfil_anterior_rotulo"], "alonso40 (Ultra 1)");
    assert_eq!(d["perfil_novo_rotulo"], "alonso (Ultra 3)");
    assert_eq!(d["agente"], "antigravity");
    assert_eq!(d["modelo"], "gemini-4-neon");
}
