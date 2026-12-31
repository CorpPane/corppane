//! T3 da virada: o ping periódico das contas de agente feito pelo próprio servidor
//! (`servico::agentes_ping`), com nó falso (sem CLI nem rede).
//!
//! Uma rodada sobre cinco contas do Antigravity no mesmo nó:
//! - conta boa: a marca de verificação que tinha sai, o perfil volta a `pronto`;
//! - conta barrada: o perfil fica `verificacao_pendente` e o sino recebe o aviso; o link que o nó
//!   (indevidamente) mandasse não aparece em banco, auditoria, aviso nem relatório;
//! - conta sem licença: o perfil vai a `erro`/`sem_licenca`;
//! - conta em uso (turno andando aqui, ou processo de pé no nó): não é pingada / nada muda;
//!   conversa aberta e parada não segura o ping;
//! - prazo estourado: nada muda e a auditoria diz `ping.prazo`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use servico::agentes_ping::{ConfigPing, DesfechoPing, rodada};
use servico::banco::{NOS, SESSOES};
use servico::config::{AreaConfig, Config, Limites, Papel, TipoAtor, Token};
use servico::retencao::Retencao;
use servico::{Conexao, Saida, Srv, travar, util};
use tokio::sync::{mpsc, watch};

const HASH_SENHA_DEMO: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
const NO: &str = "no-ana";
const DONA: &str = "ana@exemplo.com";
/// Isca no lugar do token do link de verificação: não pode aparecer em lugar nenhum.
const ISCA: &str = "ISCA-PLT-T3-PING";

fn mk_token(t: &str, pessoa: &str, papel: Papel) -> Token {
    Token {
        resumo: format!("sha256:{}", util::sha256_hex(t.as_bytes())),
        pessoa: pessoa.to_owned(),
        nome: pessoa.to_owned(),
        papel,
        tipo_ator: TipoAtor::Pessoa,
        escopos: Vec::new(),
    }
}

async fn subir_srv(dir: &tempfile::TempDir) -> Arc<Srv> {
    let pasta_srv = dir.path().join("srv");
    std::fs::create_dir_all(&pasta_srv).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pasta_srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let raiz = dir.path().join("areas");
    std::fs::create_dir_all(raiz.join("trabalho")).unwrap();
    let raiz = std::fs::canonicalize(&raiz).unwrap();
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
            mk_token("tok-adm-t3", "adm@exemplo.com", Papel::Administrador),
            mk_token("tok-ana-t3", DONA, Papel::Usuario),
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
            caminho: raiz.join("trabalho"),
            cor: "azul".to_owned(),
            arquivada: false,
            membros: vec!["adm@exemplo.com".to_owned(), DONA.to_owned()],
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
    for (p, nome, papel) in [
        ("adm@exemplo.com", "Admin", "administrador"),
        (DONA, "Ana", "usuario"),
    ] {
        sqlx::query(
            "INSERT INTO auth_contas \
             (pessoa, email, nome, papel, escopo_acesso, origem_auth, estado, senha_hash, criado_em, atualizado_em) \
             VALUES (?1, ?1, ?2, ?3, 'completo', 'local', 'ativa', ?4, ?5, ?5) \
             ON CONFLICT(pessoa) DO NOTHING",
        )
        .bind(p)
        .bind(nome)
        .bind(papel)
        .bind(HASH_SENHA_DEMO)
        .bind(agora)
        .execute(pool)
        .await
        .unwrap();
    }
    srv
}

/// Liga um nó falso: cada comando vai para `responder`; `None` é o nó que não responde.
async fn registrar_no(
    srv: &Arc<Srv>,
    responder: impl Fn(&str, &Value) -> Option<Value> + Send + Sync + 'static,
) -> Arc<Mutex<Vec<Value>>> {
    let reg = json!({
        "no": NO,
        "chave_publica": "kpub-teste-t3",
        "impressao_digital": util::sha256_hex(NO.as_bytes()),
        "dono": DONA,
        "autorizados": [],
        "estado": "ativo",
        "maquina": "maq-t3",
        "usuario": "leo",
        "criado_em": util::agora(),
    });
    srv.banco.gravar(NOS, NO, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, NO)
        .await
        .unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (ftx, frx) = watch::channel(false);
    let con = Arc::new(Conexao {
        no: NO.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    travar(&srv.conexoes).insert(NO.to_owned(), con.clone());
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    let pedidos_c = pedidos.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            pedidos_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let Some(resultado) = responder(v["nome"].as_str().unwrap_or_default(), &v["dados"])
            else {
                continue;
            };
            let envelope = json!({
                "v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": resultado,
            });
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(envelope);
            }
        }
    });
    pedidos
}

async fn inserir_conta(srv: &Srv, conta_id: &str, perfil: &str, estado_local: &str) {
    let pool = srv.banco.pool_nucleo();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', ?2, 'antigravity', 'login_assinatura', ?1, 'dono', 'ativa', 0, 'ativa', '', \
                 'vigente', NULL, NULL, '', 'a•••@exemplo.com', ?2, 'titular_reauth', ?3, 'etag-12345678', ?4, ?4, ?4)",
    )
    .bind(conta_id)
    .bind(DONA)
    .bind(util::sha256_hex(conta_id.as_bytes()))
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    let motivo = if estado_local == "pronto" {
        ""
    } else {
        estado_local
    };
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, motivo_local, conduzido_por, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'importado_pasta', ?4, ?5, ?6, ?7, ?7)",
    )
    .bind(conta_id)
    .bind(NO)
    .bind(perfil)
    .bind(estado_local)
    .bind(motivo)
    .bind(DONA)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();
    servico::agentes_contas::garantir_linhas_cota_da_conta(pool, conta_id)
        .await
        .unwrap();
}

/// Conversa da conta no nó no `estado` dado (`rodando`: a conta está em uso).
async fn conversa_na_conta(srv: &Srv, conta_id: &str, sessao: &str, pasta: &str, estado: &str) {
    let ts = "2026-12-13T09:00:00.000Z";
    let v = json!({
        "sessao": sessao,
        "no": NO,
        "area": "trabalho",
        "dono_sessao": DONA,
        "titulo": "Conversa",
        "agente": "antigravity",
        "perfil": "pessoal",
        "pasta": pasta,
        "estado": estado,
        "interrompida": false,
        "modelo": "gemini",
        "criada_em": ts,
        "ultima_atividade": ts,
    });
    srv.banco.gravar(SESSOES, sessao, &v).unwrap();
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO agentes_contas_conversas \
         (sessao_id, pessoa, no_id, provedor, conta_id, escolha, etag, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, 'antigravity', ?4, 'padrao', ?5, ?6, ?6)",
    )
    .bind(sessao)
    .bind(DONA)
    .bind(NO)
    .bind(conta_id)
    .bind(format!("et_{}", &util::sha256_hex(sessao.as_bytes())[..12]))
    .bind(agora)
    .execute(srv.banco.pool_nucleo())
    .await
    .unwrap();
}

async fn estado_do_perfil(srv: &Srv, conta_id: &str) -> (String, String) {
    sqlx::query_as(
        "SELECT estado_local, motivo_local FROM agentes_contas_perfis WHERE conta_id = ?1 AND no_id = ?2",
    )
    .bind(conta_id)
    .bind(NO)
    .fetch_one(srv.banco.pool_nucleo())
    .await
    .unwrap()
}

/// Tudo o que este teste deixa gravado e que alguém lê: perfis, contas, sino e auditoria.
async fn tudo_gravado(srv: &Srv) -> String {
    let mut out = String::new();
    let perfis: Vec<(String, String, String)> =
        sqlx::query_as("SELECT conta_id, estado_local, motivo_local FROM agentes_contas_perfis")
            .fetch_all(srv.banco.pool_nucleo())
            .await
            .unwrap();
    out.push_str(&format!("{perfis:?}"));
    let contas: Vec<(String, String, String)> =
        sqlx::query_as("SELECT conta_id, estado_conta, motivo_estado FROM agentes_contas")
            .fetch_all(srv.banco.pool_nucleo())
            .await
            .unwrap();
    out.push_str(&format!("{contas:?}"));
    let avisos: Vec<(String, String, String)> =
        sqlx::query_as("SELECT chave_dedupe, titulo, detalhe FROM avisos_central")
            .fetch_all(srv.banco.pool_nucleo())
            .await
            .unwrap();
    out.push_str(&format!("{avisos:?}"));
    out.push_str(&auditoria(srv).await.join("\n"));
    out
}

async fn auditoria(srv: &Srv) -> Vec<String> {
    let linhas: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT conta_id, resultado, codigo_erro, detalhe FROM agentes_contas_auditoria \
          WHERE acao = 'perfil_conferido' ORDER BY id",
    )
    .fetch_all(srv.banco.pool_eventos())
    .await
    .unwrap();
    linhas
        .into_iter()
        .map(|(c, r, e, d)| format!("{c}|{r}|{e}|{d}"))
        .collect()
}

#[tokio::test]
async fn t3_rodada_de_ping_boa_barrada_sem_licenca_em_uso_e_prazo() {
    let dir = tempfile::tempdir().unwrap();
    let srv = subir_srv(&dir).await;

    let pedidos = registrar_no(&srv, |nome, dados| {
        if nome != "perfil.conferir" {
            return Some(json!({}));
        }
        let perfil = dados["perfil"].as_str().unwrap_or_default();
        match perfil {
            "p-boa" => {
                Some(json!({ "autenticado": true, "verificacao_pendente": false, "ping": true }))
            }
            // O nó de verdade nunca manda o link no ping; aqui manda, para provar que não passa.
            "p-barrada" => Some(json!({
                "autenticado": false,
                "falta_login": false,
                "verificacao_pendente": true,
                "host_verificacao": "accounts.google.com",
                "url_verificacao": format!("https://accounts.google.com/v?plt={ISCA}"),
                "motivo": "validation_required",
                "ping": true,
            })),
            "p-sem-lic" => Some(json!({
                "autenticado": null, "sem_licenca": true, "motivo": "sem_licenca", "ping": true,
            })),
            "p-uso-no" => Some(json!({
                "autenticado": null, "em_uso": true, "motivo": "em_uso", "ping": true,
            })),
            // Prazo: o nó não responde.
            "p-prazo" => None,
            _ => Some(json!({ "autenticado": null })),
        }
    })
    .await;

    inserir_conta(&srv, "ct_ping_boa", "p-boa", "verificacao_pendente").await;
    inserir_conta(&srv, "ct_ping_barrada", "p-barrada", "pronto").await;
    inserir_conta(&srv, "ct_ping_sem_lic", "p-sem-lic", "pronto").await;
    inserir_conta(&srv, "ct_ping_uso", "p-uso", "pronto").await;
    inserir_conta(&srv, "ct_ping_uso_no", "p-uso-no", "pronto").await;
    inserir_conta(&srv, "ct_ping_prazo", "p-prazo", "pronto").await;
    let pasta = dir
        .path()
        .join("areas/trabalho")
        .to_string_lossy()
        .into_owned();
    conversa_na_conta(&srv, "ct_ping_uso", "s-t3-uso", &pasta, "rodando").await;
    // Conversa aberta e parada não segura o ping (o processo dela pode ter hibernado).
    conversa_na_conta(&srv, "ct_ping_boa", "s-t3-parada", &pasta, "livre").await;

    let mut sse = srv.avisos.subscribe();
    let cfg = ConfigPing {
        prazo_s: 1,
        paralelo: 2,
        ..ConfigPing::default()
    };
    let rel = rodada(&srv, &cfg).await;

    // --- desfechos ---
    assert_eq!(rel.perfis.len(), 6, "{}", rel.resumo());
    assert_eq!(rel.desfecho("ct_ping_boa"), Some(&DesfechoPing::Ok));
    assert_eq!(
        rel.desfecho("ct_ping_barrada"),
        Some(&DesfechoPing::Verificacao { com_host: true })
    );
    assert_eq!(
        rel.desfecho("ct_ping_sem_lic"),
        Some(&DesfechoPing::SemLicenca)
    );
    assert_eq!(rel.desfecho("ct_ping_uso"), Some(&DesfechoPing::EmUso));
    assert_eq!(rel.desfecho("ct_ping_uso_no"), Some(&DesfechoPing::EmUso));
    assert_eq!(rel.desfecho("ct_ping_prazo"), Some(&DesfechoPing::Prazo));

    // --- estado das contas ---
    assert_eq!(
        estado_do_perfil(&srv, "ct_ping_boa").await,
        ("pronto".to_owned(), String::new()),
        "conta boa: a marca de verificação sai"
    );
    assert_eq!(
        estado_do_perfil(&srv, "ct_ping_barrada").await.0,
        "verificacao_pendente"
    );
    assert_eq!(
        estado_do_perfil(&srv, "ct_ping_sem_lic").await,
        ("erro".to_owned(), "sem_licenca".to_owned())
    );
    for conta in ["ct_ping_uso", "ct_ping_uso_no", "ct_ping_prazo"] {
        assert_eq!(
            estado_do_perfil(&srv, conta).await.0,
            "pronto",
            "{conta}: nada muda"
        );
    }

    // --- o pedido ao nó: ping, nunca leitura de link; conta em uso aqui nem chega ao nó ---
    let pedidos = pedidos.lock().unwrap().clone();
    let conferidos: Vec<String> = pedidos
        .iter()
        .filter(|p| p["nome"] == "perfil.conferir")
        .map(|p| {
            assert_eq!(p["dados"]["ping"], true);
            assert!(p["dados"].get("ler_url_verificacao").is_none());
            p["dados"]["perfil"].as_str().unwrap_or_default().to_owned()
        })
        .collect();
    assert!(
        !conferidos.iter().any(|p| p == "p-uso"),
        "conta com turno andando não é pingada: {conferidos:?}"
    );
    assert_eq!(conferidos.len(), 5, "{conferidos:?}");

    // --- avisos: o sino recebe verificação e sem licença ---
    let chaves: Vec<String> = sqlx::query_scalar("SELECT chave_dedupe FROM avisos_central")
        .fetch_all(srv.banco.pool_nucleo())
        .await
        .unwrap();
    assert!(
        chaves.iter().any(|c| c == "verif:ct_ping_barrada"),
        "{chaves:?}"
    );
    assert!(
        chaves.iter().any(|c| c == "sem_licenca:ct_ping_sem_lic"),
        "{chaves:?}"
    );

    // --- auditoria: um registro por perfil pedido ao nó (a conta em uso deste lado sai antes),
    // prazo como falha ---
    let aud = auditoria(&srv).await;
    assert!(
        aud.iter()
            .any(|l| l == "ct_ping_prazo|falhou|ping.prazo|ping desfecho=prazo"),
        "{aud:?}"
    );
    assert!(
        aud.iter()
            .any(|l| l == "ct_ping_barrada|ok||ping desfecho=verificacao com_host"),
        "{aud:?}"
    );
    assert_eq!(aud.len(), 5, "{aud:?}");
    assert!(
        !aud.iter().any(|l| l.starts_with("ct_ping_uso|")),
        "{aud:?}"
    );

    // --- o link nunca aparece: banco, sino, auditoria, avisos ao vivo e relatório ---
    // (as mensagens não imprimem o conteúdo, para o token não ir parar na saída do teste)
    assert!(
        !tudo_gravado(&srv).await.contains(ISCA),
        "o link de verificação vazou para o que fica gravado"
    );
    let mut ao_vivo = String::new();
    while let Ok(av) = sse.try_recv() {
        ao_vivo.push_str(&av.dados.to_string());
    }
    assert!(
        !ao_vivo.contains(ISCA),
        "o link de verificação vazou para os avisos ao vivo"
    );
    assert!(
        !format!("{rel:?}").contains(ISCA) && !rel.resumo().contains(ISCA),
        "o link de verificação vazou para o relatório da rodada"
    );
}

#[tokio::test]
async fn t3_desligado_nao_liga_o_laco() {
    let dir = tempfile::tempdir().unwrap();
    let srv = subir_srv(&dir).await;
    let (_tx, rx) = watch::channel(false);
    let cfg = ConfigPing {
        ligado: false,
        ..ConfigPing::default()
    };
    assert!(servico::agentes_ping::iniciar(srv, cfg, rx).is_none());
}

#[tokio::test]
async fn t3_verificacao_sem_host_nao_emite_parenteses_vazios_no_aviso() {
    let dir = tempfile::tempdir().unwrap();
    let srv = subir_srv(&dir).await;

    let _pedidos = registrar_no(&srv, |nome, dados| {
        if nome != "perfil.conferir" {
            return Some(json!({}));
        }
        match dados["perfil"].as_str().unwrap_or_default() {
            "p-com-host" => Some(json!({
                "autenticado": false,
                "falta_login": false,
                "verificacao_pendente": true,
                "host_verificacao": "accounts.google.com",
                "motivo": "validation_required",
                "ping": true,
            })),
            "p-sem-host" => Some(json!({
                "autenticado": false,
                "falta_login": false,
                "verificacao_pendente": true,
                "motivo": "validation_required",
                "ping": true,
            })),
            _ => Some(json!({ "autenticado": null })),
        }
    })
    .await;

    inserir_conta(&srv, "ct_verif_com_host", "p-com-host", "pronto").await;
    inserir_conta(&srv, "ct_verif_sem_host", "p-sem-host", "pronto").await;

    let cfg = ConfigPing {
        prazo_s: 1,
        paralelo: 2,
        ..ConfigPing::default()
    };
    let rel = rodada(&srv, &cfg).await;
    assert_eq!(
        rel.desfecho("ct_verif_com_host"),
        Some(&DesfechoPing::Verificacao { com_host: true })
    );
    assert_eq!(
        rel.desfecho("ct_verif_sem_host"),
        Some(&DesfechoPing::Verificacao { com_host: false })
    );

    let det_com: String = sqlx::query_scalar(
        "SELECT detalhe FROM avisos_central WHERE chave_dedupe = 'verif:ct_verif_com_host'",
    )
    .fetch_one(srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert!(
        det_com.contains("(accounts.google.com)"),
        "com host deve exibir host no aviso: {det_com}"
    );

    let det_sem: String = sqlx::query_scalar(
        "SELECT detalhe FROM avisos_central WHERE chave_dedupe = 'verif:ct_verif_sem_host'",
    )
    .fetch_one(srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert!(
        !det_sem.contains("()"),
        "sem host não pode exibir parênteses vazios: {det_sem}"
    );
    assert_eq!(
        det_sem,
        "Provedor antigravity pediu verificação. Abra Contas para conferir."
    );
}

#[tokio::test]
async fn t3_ping_preenche_identificacao_inclusive_verificacao_pendente_e_bloqueia_divergente() {
    let dir = tempfile::tempdir().unwrap();
    let srv = subir_srv(&dir).await;

    let imp_boa = "1".repeat(64);
    let imp_verif = "2".repeat(64);
    let imp_lic = "3".repeat(64);
    let imp_div = "4".repeat(64);

    let (imp_boa_c, imp_verif_c, imp_lic_c, imp_div_c) = (
        imp_boa.clone(),
        imp_verif.clone(),
        imp_lic.clone(),
        imp_div.clone(),
    );
    let _pedidos = registrar_no(&srv, move |nome, dados| {
        if nome != "perfil.conferir" {
            return Some(json!({}));
        }
        match dados["perfil"].as_str().unwrap_or_default() {
            "p-id-ok" => Some(json!({
                "autenticado": true,
                "verificacao_pendente": false,
                "rotulo": "ok.ultra@exemplo.com",
                "impressao": imp_boa_c,
                "ping": true,
            })),
            "p-id-verif" => Some(json!({
                "autenticado": false,
                "falta_login": false,
                "verificacao_pendente": true,
                "host_verificacao": "accounts.google.com",
                "url_verificacao": format!("https://accounts.google.com/v?plt={ISCA}"),
                "rotulo": "pendente.9a18y@exemplo.com",
                "impressao": imp_verif_c,
                "motivo": "validation_required",
                "ping": true,
            })),
            "p-id-lic" => Some(json!({
                "autenticado": null,
                "sem_licenca": true,
                "rotulo": "semlicenca@exemplo.com",
                "impressao": imp_lic_c,
                "motivo": "sem_licenca",
                "ping": true,
            })),
            "p-id-div" => Some(json!({
                "autenticado": true,
                "verificacao_pendente": false,
                "rotulo": "intruso@exemplo.com",
                "impressao": imp_div_c,
                "ping": true,
            })),
            _ => Some(json!({ "autenticado": null })),
        }
    })
    .await;

    for (cid, perf, est) in [
        ("ct_id_ok", "p-id-ok", "pronto"),
        ("ct_id_verif", "p-id-verif", "verificacao_pendente"),
        ("ct_id_lic", "p-id-lic", "pronto"),
    ] {
        inserir_conta(&srv, cid, perf, est).await;
        // Simula conta Antigravity antiga gravada sem `identificacao` nem `identificacao_mascarada`.
        sqlx::query(
            "UPDATE agentes_contas SET identificacao = NULL, identificacao_mascarada = '' WHERE conta_id = ?1",
        )
        .bind(cid)
        .execute(srv.banco.pool_nucleo())
        .await
        .unwrap();
    }

    let mut sse = srv.avisos.subscribe();
    let cfg = ConfigPing {
        prazo_s: 1,
        paralelo: 2,
        ..ConfigPing::default()
    };
    let rel = rodada(&srv, &cfg).await;

    assert_eq!(rel.desfecho("ct_id_ok"), Some(&DesfechoPing::Ok));
    assert_eq!(
        rel.desfecho("ct_id_verif"),
        Some(&DesfechoPing::Verificacao { com_host: true })
    );
    assert_eq!(rel.desfecho("ct_id_lic"), Some(&DesfechoPing::SemLicenca));

    let ler_ident = |cid: &'static str| {
        let pool = srv.banco.pool_nucleo().clone();
        async move {
            sqlx::query_as::<_, (Option<String>, String, Option<String>)>(
                "SELECT identificacao, identificacao_mascarada, impressao_identidade \
                   FROM agentes_contas WHERE conta_id = ?1",
            )
            .bind(cid)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let (id_ok, masc_ok, imp_s_ok) = ler_ident("ct_id_ok").await;
    assert_eq!(id_ok.as_deref(), Some("ok.ultra@exemplo.com"));
    assert_eq!(masc_ok, "o•••@e•••");
    assert!(imp_s_ok.is_some());

    let (id_v, masc_v, imp_s_v) = ler_ident("ct_id_verif").await;
    assert_eq!(id_v.as_deref(), Some("pendente.9a18y@exemplo.com"));
    assert_eq!(masc_v, "p•••@e•••");
    assert!(imp_s_v.is_some());

    let (id_l, masc_l, imp_s_l) = ler_ident("ct_id_lic").await;
    assert_eq!(id_l.as_deref(), Some("semlicenca@exemplo.com"));
    assert_eq!(masc_l, "s•••@e•••");
    assert!(imp_s_l.is_some());

    // Impressão local gravada no perfil.
    let imp_loc_v: Option<String> = sqlx::query_scalar(
        "SELECT impressao_local FROM agentes_contas_perfis WHERE conta_id = 'ct_id_verif' AND no_id = ?1",
    )
    .bind(NO)
    .fetch_one(srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(imp_loc_v.as_deref(), Some(imp_verif.as_str()));

    // Rodada 2: conta cuja identidade diverge da registrada deve ser bloqueada sem promover a `pronto`.
    inserir_conta(&srv, "ct_id_div", "p-id-div", "verificacao_pendente").await;
    let imp_original = servico::agentes_url::impressao_identidade(
        srv.agentes.chave_identidade(),
        "antigravity",
        "original@exemplo.com",
    );
    sqlx::query(
        "UPDATE agentes_contas SET identificacao = 'original@exemplo.com', \
         identificacao_mascarada = 'o•••@e•••', impressao_identidade = ?1 WHERE conta_id = 'ct_id_div'",
    )
    .bind(&imp_original)
    .execute(srv.banco.pool_nucleo())
    .await
    .unwrap();
    let rel2 = rodada(&srv, &cfg).await;
    assert_eq!(
        rel2.desfecho("ct_id_div"),
        Some(&DesfechoPing::Erro("conta.identidade_divergente".into()))
    );

    // Divergente foi bloqueada (jamais promovida a `pronto`) e manteve a identidade original.
    assert_eq!(
        estado_do_perfil(&srv, "ct_id_div").await,
        ("erro".to_owned(), "identidade_divergente".to_owned())
    );
    let (id_d, _, _) = ler_ident("ct_id_div").await;
    assert_eq!(id_d.as_deref(), Some("original@exemplo.com"));

    // E-mail cru e link de verificação não vazam para avisos, auditoria, SSE nem resumo.
    let aud = auditoria(&srv).await.join("\n");
    assert!(!aud.contains("pendente.9a18y@exemplo.com"));
    assert!(!aud.contains(ISCA));
    let avisos: Vec<(String, String, String)> =
        sqlx::query_as("SELECT chave_dedupe, titulo, detalhe FROM avisos_central")
            .fetch_all(srv.banco.pool_nucleo())
            .await
            .unwrap();
    let avisos_txt = format!("{avisos:?}");
    assert!(!avisos_txt.contains("pendente.9a18y@exemplo.com"));
    assert!(!avisos_txt.contains(ISCA));
    let mut ao_vivo = String::new();
    while let Ok(av) = sse.try_recv() {
        ao_vivo.push_str(&av.dados.to_string());
    }
    assert!(!ao_vivo.contains("pendente.9a18y@exemplo.com"));
    assert!(!ao_vivo.contains(ISCA));
    assert!(!rel.resumo().contains("pendente.9a18y@exemplo.com"));
}
