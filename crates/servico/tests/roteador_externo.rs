//! Testes de integração do roteador externo de IA (`POST /api/v1/roteador/texto`) e gestão de
//! tokens `cp_rot_<64 hex>` (`/api/v1/roteador/tokens`, `/api/v1/roteador/tokens/{id}/revogar`).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::{Arc, Mutex};

use i2_comum::{TOK_ANA, acao, bearer, origem, pedir, subir};
use serde_json::{Value, json};
use servico::c4_plugins::revisao::{
    DescricaoConta, FalhaMotorRevisor, FuturoMotorRevisor, MotorRevisor, PedidoMotorRevisor,
    RespostaMotorRevisor, registrar_motor_revisor,
};
use servico::util;

const CONTA_CLAUDE: &str = "ct_ana_roteador_ext";
const PNG_1X1_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

struct MotorFalso {
    aceita_img: bool,
    entregar_img_divergente: bool,
    sem_conta: bool,
    pedidos: Arc<Mutex<Vec<PedidoMotorRevisor>>>,
}

impl MotorRevisor for MotorFalso {
    fn descrever(&self, _agente: &str, conta: &str) -> Option<DescricaoConta> {
        (!self.sem_conta && conta == CONTA_CLAUDE).then(|| DescricaoConta {
            rotulo: "Claude Max Ana".to_owned(),
            provedor: "Anthropic".to_owned(),
            modelo: "claude-opus-5-5".to_owned(),
            local: false,
        })
    }

    fn aceita_imagem(&self, _agente: &str, _conta: &str) -> bool {
        self.aceita_img
    }

    fn motivo_indisponivel(&self, _agente: &str, _conta: &str) -> Option<&'static str> {
        Some("indisponivel")
    }

    fn revisar(&self, p: PedidoMotorRevisor) -> FuturoMotorRevisor {
        if self.sem_conta {
            return Box::pin(async { Err(FalhaMotorRevisor::Indisponivel) });
        }
        let qtd_img = if self.entregar_img_divergente {
            0
        } else {
            p.imagens.len()
        };
        let resposta = format!(r#"{{"decisao":"aprovar","motivo":"eco:{}"}}"#, p.texto.len());
        self.pedidos.lock().unwrap().push(p);
        Box::pin(async move {
            Ok(RespostaMotorRevisor {
                texto: resposta,
                tokens_entrada: 90,
                tokens_saida: 18,
                imagens_entregues: qtd_img,
            })
        })
    }
}

async fn inserir_conta_claude_ana(amb: &i2_comum::Ambiente) {
    let agora = util::agora_unix();
    let hash = util::sha256_hex(format!("teste.conta\0{CONTA_CLAUDE}").as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', 'ana', 'claude', 'login_assinatura', 'Claude Max Ana', 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', 'adm', \
                 'admin_nivel3', ?2, 'etag-rotext-1', ?3, ?3, ?3)",
    )
    .bind(CONTA_CLAUDE)
    .bind(&hash)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ciclo_completo_token_roteador_externo_texto_imagens_e_revogacao() {
    let amb = subir().await;
    inserir_conta_claude_ana(&amb).await;
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorFalso {
            aceita_img: true,
            entregar_img_divergente: false,
            sem_conta: false,
            pedidos: Arc::clone(&pedidos),
        }),
    );

    // 1. Sem login, listar/criar tokens devolve 401.
    let r_unauth = pedir(amb.porta, "GET", "/api/v1/roteador/tokens", &[], None).await;
    assert_eq!(r_unauth.status, 401);

    // 2. Criar token sem permissão de imagem (somente texto).
    let cab_ana = [bearer(TOK_ANA), origem(), acao()];
    let corpo_criar_txt = json!({
        "nome": "so-texto",
        "permite_imagens": false,
        "max_concorrencia": 2,
        "max_chamadas_hora": 30,
    })
    .to_string();
    let r_criar_txt = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/tokens",
        &cab_ana,
        Some(&corpo_criar_txt),
    )
    .await;
    assert_eq!(
        r_criar_txt.status,
        201,
        "{}",
        String::from_utf8_lossy(&r_criar_txt.corpo)
    );
    let body_txt = r_criar_txt.json();
    let tok_txt = body_txt["token"].as_str().unwrap().to_owned();
    let tok_txt_id = body_txt["registro"]["id"].as_str().unwrap().to_owned();
    assert!(tok_txt.starts_with("cp_rot_"));
    assert_eq!(tok_txt.len(), 7 + 64);

    // 3. Token sem `permite_imagens` consegue chamar texto puro.
    let cab_rot_txt = [bearer(&tok_txt)];
    let corpo_txt = json!({
        "pedido": "classifique este cadastro",
        "prazo_s": 30,
    })
    .to_string();
    let r_ok_txt = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_txt,
        Some(&corpo_txt),
    )
    .await;
    assert_eq!(
        r_ok_txt.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_ok_txt.corpo)
    );
    let ok_txt = r_ok_txt.json();
    assert_eq!(ok_txt["ok"], true);
    assert_eq!(ok_txt["cliente"], "so-texto");
    assert_eq!(ok_txt["imagens_entregues"], 0);

    // 4. Token sem `permite_imagens` enviando imagem é barrado com 403.
    let corpo_neg_img = json!({
        "pedido": "leia o print",
        "imagens": [{ "mime": "image/png", "dados_b64": PNG_1X1_B64 }],
    })
    .to_string();
    let r_neg_img = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_txt,
        Some(&corpo_neg_img),
    )
    .await;
    assert_eq!(
        r_neg_img.status,
        403,
        "{}",
        String::from_utf8_lossy(&r_neg_img.corpo)
    );
    assert_eq!(r_neg_img.codigo(), "roteador.imagens_nao_permitidas");

    // 5. Criar token com `permite_imagens: true` e chamar com imagem base64.
    let corpo_criar_img = json!({
        "nome": "diretorios-moderacao",
        "permite_imagens": true,
        "max_concorrencia": 3,
        "max_chamadas_hora": 120,
    })
    .to_string();
    let r_criar_img = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/tokens",
        &cab_ana,
        Some(&corpo_criar_img),
    )
    .await;
    assert_eq!(
        r_criar_img.status,
        201,
        "{}",
        String::from_utf8_lossy(&r_criar_img.corpo)
    );
    let body_img = r_criar_img.json();
    let tok_img = body_img["token"].as_str().unwrap().to_owned();

    let cab_rot_img = [bearer(&tok_img)];
    let corpo_ok_img = json!({
        "pedido": "analise a imagem do saas",
        "prazo_s": 30,
        "imagens": [{ "mime": "image/png", "dados_b64": PNG_1X1_B64 }],
    })
    .to_string();
    let r_ok_img = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_img,
        Some(&corpo_ok_img),
    )
    .await;
    assert_eq!(
        r_ok_img.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_ok_img.corpo)
    );
    let ok_img = r_ok_img.json();
    assert_eq!(ok_img["ok"], true);
    assert_eq!(ok_img["cliente"], "diretorios-moderacao");
    assert_eq!(ok_img["imagens_entregues"], 1);
    assert_eq!(pedidos.lock().unwrap().len(), 2);
    assert_eq!(pedidos.lock().unwrap()[1].imagens.len(), 1);

    // 6. Listar tokens mostra os dois metadados sem expor hash nem segredo.
    let r_list = pedir(
        amb.porta,
        "GET",
        "/api/v1/roteador/tokens",
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(
        r_list.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_list.corpo)
    );
    let list_str = String::from_utf8_lossy(&r_list.corpo);
    assert!(!list_str.contains(&tok_txt));
    assert!(!list_str.contains(&tok_img));
    let list_json = r_list.json();
    assert_eq!(list_json["tokens"].as_array().unwrap().len(), 2);

    // 7. Revogar token e provar que passa a responder 401 imediatamente.
    let r_rev = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/roteador/tokens/{tok_txt_id}/revogar"),
        &cab_ana,
        Some("{}"),
    )
    .await;
    assert_eq!(
        r_rev.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_rev.corpo)
    );
    let corpo_pos = json!({ "pedido": "depois de revogar" }).to_string();
    let r_pos_rev = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &cab_rot_txt,
        Some(&corpo_pos),
    )
    .await;
    assert_eq!(
        r_pos_rev.status,
        401,
        "{}",
        String::from_utf8_lossy(&r_pos_rev.corpo)
    );

    // 8. Token malformado ou ausente -> 401.
    let corpo_oi = json!({ "pedido": "oi" }).to_string();
    let r_sem_tok = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &[],
        Some(&corpo_oi),
    )
    .await;
    assert_eq!(r_sem_tok.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roteador_externo_antigravity_visao_encaminha_imagens_e_checa_entregues() {
    use servico::banco::NOS;
    use servico::{Conexao, Saida, Srv, travar};
    use tokio::sync::{mpsc, watch};

    async fn ligar_no(
        srv: &Arc<Srv>,
        no_id: &str,
        handler: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let reg = json!({
            "no": no_id,
            "chave_publica": format!("kpub-{no_id}"),
            "impressao_digital": util::sha256_hex(no_id.as_bytes()),
            "dono": "ana",
            "autorizados": [],
            "estado": "ativo",
            "maquina": format!("maq-{no_id}"),
            "usuario": "ana",
            "criado_em": util::agora(),
        });
        srv.banco.gravar(NOS, no_id, &reg).unwrap();
        servico::agentes_contas::garantir_no_em_nos_usuarios_so(srv, no_id)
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
        let pedidos = Arc::new(Mutex::new(Vec::new()));
        let pedidos_c = pedidos.clone();
        tokio::spawn(async move {
            let _manter = ftx;
            while let Some(msg) = rx.recv().await {
                let Saida::Texto(txt) = msg else { continue };
                let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                pedidos_c.lock().unwrap().push(v["dados"].clone());
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                let nome = v["nome"].as_str().unwrap_or_default();
                let mut resp = handler(nome, &v["dados"]);
                resp["id"] = json!(id);
                if let Some(p) = travar(&con.pendentes).remove(&id) {
                    let _ = p.resposta.send(resp);
                }
            }
        });
        pedidos
    }

    let amb = subir().await;
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorFalso {
            aceita_img: false,
            entregar_img_divergente: false,
            sem_conta: true,
            pedidos: Arc::new(Mutex::new(Vec::new())),
        }),
    );

    let agora = util::agora_unix();
    let opcoes_agy = json!({
        "opcoes": [{
            "id": "model",
            "categoria": "model",
            "atual": "gemini-helium",
            "valores": [
                {"valor": "gemini-helium", "nome": "Gemini Helium", "grupo_cota": "gemini"}
            ]
        }]
    })
    .to_string();

    let modo = Arc::new(Mutex::new("ok"));
    let modo_c = modo.clone();
    let recebidos = ligar_no(&amb.srv, "no-agy-rotext", move |_nome, dados| {
        let qtd = dados["imagens"].as_array().map_or(0, Vec::len);
        match *modo_c.lock().unwrap() {
            "ok" => json!({
                "tipo": "resposta", "v": 1, "ok": true,
                "resultado": {
                    "texto": r#"{"decisao":"aprovar","motivo":"print ok"}"#,
                    "tokens_entrada": 320,
                    "tokens_saida": 24,
                    "versao": "1.5.25",
                    "imagens_entregues": qtd
                }
            }),
            _ => json!({
                "tipo": "resposta", "v": 1, "ok": true,
                "resultado": {
                    "texto": r#"{"decisao":"aprovar","motivo":"sem ver imagem"}"#,
                    "tokens_entrada": 50,
                    "tokens_saida": 12,
                    "versao": "1.5.25",
                    "imagens_entregues": 0
                }
            }),
        }
    })
    .await;

    let cid = "ct_ana_agy_rotext_1";
    let hash = util::sha256_hex(format!("teste.conta\0{cid}").as_bytes());
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES (?1, 'pessoal', 'ana', 'antigravity', 'login_assinatura', 'Agy Visão', 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', 'adm', \
                 'admin_nivel3', ?2, 'etag-agy-rotext', ?3, ?3, ?3)",
    )
    .bind(cid)
    .bind(&hash)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, opcoes_json, opcoes_versao_cli, \
          conduzido_por, conferido_em, criado_em, atualizado_em) \
         VALUES (?1, 'no-agy-rotext', 'pf-agy-rotext', 'login_conduzido', 'pronto', ?2, '1.5.25', 'ana', ?3, ?3, ?3)",
    )
    .bind(cid)
    .bind(&opcoes_agy)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let cab_ana = [bearer(TOK_ANA), origem(), acao()];
    let corpo_criar = json!({
        "nome": "diretorios-agy",
        "permite_imagens": true,
    })
    .to_string();
    let r_criar = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/tokens",
        &cab_ana,
        Some(&corpo_criar),
    )
    .await;
    assert_eq!(r_criar.status, 201);
    let tok = r_criar.json()["token"].as_str().unwrap().to_owned();

    // 1. Caminho feliz: Antigravity recebe `imagens` e confirma `imagens_entregues == 1`.
    let corpo_img = json!({
        "pedido": "modere este print do diretorio",
        "agente": "antigravity",
        "modelo": "gemini-helium",
        "imagens": [{ "mime": "image/png", "dados_b64": PNG_1X1_B64 }],
    })
    .to_string();
    let r_ok = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &[bearer(&tok)],
        Some(&corpo_img),
    )
    .await;
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.corpo));
    let v = r_ok.json();
    assert_eq!(v["agente"], "antigravity");
    assert_eq!(v["modelo"], "gemini-helium");
    assert_eq!(v["imagens_entregues"], 1);
    {
        let peds = recebidos.lock().unwrap();
        assert_eq!(peds.len(), 1);
        assert_eq!(peds[0]["imagens"].as_array().unwrap().len(), 1);
        assert_eq!(peds[0]["imagens"][0]["mime"], "image/png");
    }

    // 2. Fail-closed: se o nó devolver `imagens_entregues: 0` para 1 imagem enviada, rejeita (502).
    *modo.lock().unwrap() = "divergente";
    let r_fail = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/texto",
        &[bearer(&tok)],
        Some(&corpo_img),
    )
    .await;
    assert_eq!(
        r_fail.status,
        502,
        "{}",
        String::from_utf8_lossy(&r_fail.corpo)
    );
    assert_eq!(r_fail.codigo(), "texto.falhou");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escudo_l7_poupa_roteador_externo_autenticado_e_bloqueia_anonimo() {
    let amb = i2_comum::subir_com(|c| {
        c.cadernos.ip_cliente.cabecalho = Some("x-real-ip".to_owned());
    })
    .await;
    inserir_conta_claude_ana(&amb).await;
    let pedidos = Arc::new(Mutex::new(Vec::new()));
    registrar_motor_revisor(
        &amb.nucleo.pasta_dados,
        Arc::new(MotorFalso {
            aceita_img: false,
            entregar_img_divergente: false,
            sem_conta: false,
            pedidos: Arc::clone(&pedidos),
        }),
    );

    sqlx::query(
        "UPDATE rede_config SET escudo_l7 = 'ligado', escudo_l7_por_min = 60, \
         escudo_l7_por_hora = 600 WHERE id = 1",
    )
    .execute(amb.nucleo.c11.pool_nucleo())
    .await
    .expect("ligar escudo L7");
    amb.srv.filtro_l7.acordar();
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;

    let cab_ana = [bearer(TOK_ANA), origem(), acao()];
    let corpo_criar = json!({
        "nome": "diretorios-l7",
        "max_concorrencia": 4,
        "max_chamadas_hora": 200,
    })
    .to_string();
    let r_criar = pedir(
        amb.porta,
        "POST",
        "/api/v1/roteador/tokens",
        &cab_ana,
        Some(&corpo_criar),
    )
    .await;
    assert_eq!(r_criar.status, 201, "{}", String::from_utf8_lossy(&r_criar.corpo));
    let tok = r_criar.json()["token"].as_str().unwrap().to_owned();

    let ip_valido = "203.0.113.90";
    let corpo_ok = json!({ "pedido": "ok l7" }).to_string();
    for i in 0..65 {
        let r = i2_comum::pedir_proxy(
            &amb,
            "POST",
            "/api/v1/roteador/texto",
            &[("x-real-ip", ip_valido.to_owned()), bearer(&tok)],
            Some(&corpo_ok),
        )
        .await;
        assert_eq!(
            r.status,
            200,
            "chamada autenticada #{i} bloqueada pelo EscudoL7: {}",
            String::from_utf8_lossy(&r.corpo)
        );
    }
    let blq_valido: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM rede_bloqueios WHERE cidr = '203.0.113.90/32' AND removido_em IS NULL",
    )
    .fetch_one(amb.nucleo.c11.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(blq_valido, 0);

    let ip_robo = "203.0.113.91";
    let tok_invalido = format!("cp_rot_{}", "0".repeat(64));
    let mut bloqueou = false;
    for _ in 0..80 {
        let r = i2_comum::pedir_proxy(
            &amb,
            "POST",
            "/api/v1/roteador/texto",
            &[("x-real-ip", ip_robo.to_owned()), bearer(&tok_invalido)],
            Some(&corpo_ok),
        )
        .await;
        if r.status == 403 && r.codigo() == "rede.origem_bloqueada" {
            bloqueou = true;
            break;
        }
        assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.corpo));
    }
    assert!(bloqueou, "EscudoL7 deve bloquear tokens invalidos");

    let t0 = std::time::Instant::now();
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM rede_bloqueios WHERE cidr = '203.0.113.91/32' \
             AND origem = 'auto_l7' AND removido_em IS NULL",
        )
        .fetch_one(amb.nucleo.c11.pool_nucleo())
        .await
        .unwrap();
        if n == 1 { break; }
        assert!(t0.elapsed() < std::time::Duration::from_secs(3), "auto_l7 nao gravado");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    let r_depois = i2_comum::pedir_proxy(
        &amb,
        "POST",
        "/api/v1/roteador/texto",
        &[("x-real-ip", ip_valido.to_owned()), bearer(&tok)],
        Some(&corpo_ok),
    )
    .await;
    assert_eq!(r_depois.status, 200);
}
