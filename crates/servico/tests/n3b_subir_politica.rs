//! N3B Subir W-61 (`subir_v1.rs`): política "Como sobe" (`/api/v1/subir/politica`) e
//! conferência do disparo automático em `nucleo_passo.rs` (`sem_migracao` vs `com_migracao`,
//! `sem_janela`, revisão cruzada, `agente_release`, `etag_base` 409 e permissões).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use i2_comum::*;
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_subir::release::EntradaSubidaChat;
use serde_json::{Value, json};
use servico::banco::{NOS, SESSOES};
use servico::config::AreaConfig;
use servico::nucleo::passo::executar_passo_unico;
use servico::{Aviso, Conexao, Publico, Saida, Srv, travar, util};
use tokio::sync::{mpsc, watch};

const POLITICA: &str = "/api/v1/subir/politica";

fn leitura(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem()]
}

fn mutacao(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

fn email_de(amb: &Ambiente, pessoa: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(pessoa)
        .unwrap()
        .email
}

async fn criar_conversa_com_sessao(amb: &Ambiente, email: &str, sessao: &str, t: i64) -> i64 {
    criar_conversa_em_area(amb, email, sessao, "trabalho", t).await
}

async fn criar_conversa_em_area(
    amb: &Ambiente,
    email: &str,
    sessao: &str,
    area_trab: &str,
    t: i64,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, cwd, criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Teste auto', ?3, ?3, 'ativa', 1, \
         'esperando', '/tmp', ?4, ?4) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(area_trab)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

type FnNoSubir = Box<dyn Fn(&str, &Value) -> Option<Value> + Send + Sync>;

struct NoFalsoSubir {
    handler: Arc<Mutex<FnNoSubir>>,
    pedidos: Arc<Mutex<Vec<Value>>>,
}

impl NoFalsoSubir {
    fn trocar_handler(&self, f: impl Fn(&str, &Value) -> Option<Value> + Send + Sync + 'static) {
        *self.handler.lock().unwrap() = Box::new(f);
    }

    fn pedidos(&self) -> Vec<Value> {
        self.pedidos.lock().unwrap().clone()
    }
}

async fn ligar_no_falso(
    srv: &Arc<Srv>,
    no_id: &str,
    dono: &str,
    handler: impl Fn(&str, &Value) -> Option<Value> + Send + Sync + 'static,
) -> NoFalsoSubir {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-subir-teste",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": dono,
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
    let pedidos: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let handler_arc: Arc<Mutex<FnNoSubir>> = Arc::new(Mutex::new(Box::new(handler)));
    let ped_c = pedidos.clone();
    let h_c = handler_arc.clone();
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let Saida::Texto(txt) = msg else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            ped_c.lock().unwrap().push(v.clone());
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let nome = v["nome"].as_str().unwrap_or_default();
            let resposta = (h_c.lock().unwrap())(nome, &v);
            match resposta {
                Some(mut env) => {
                    env["id"] = json!(id);
                    if let Some(p) = travar(&con.pendentes).remove(&id) {
                        let _ = p.resposta.send(env);
                    }
                }
                None => {
                    // Simula comando aceito pelo nó (`recebido = true`) sem resposta dentro do
                    // prazo -> `comandos::enviar` devolve HTTP `202 Accepted`.
                    if let Some(p) = travar(&con.pendentes).get(&id) {
                        p.recebido.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
    });
    NoFalsoSubir {
        handler: handler_arc,
        pedidos,
    }
}

fn registrar_sessao_em_no(
    srv: &Srv,
    sessao: &str,
    no_id: &str,
    dono: &str,
    area: &str,
    estado: &str,
) {
    srv.banco
        .gravar(
            SESSOES,
            sessao,
            &json!({
                "sessao": sessao,
                "no": no_id,
                "dono_sessao": dono,
                "agente": "claude",
                "area": area,
                "estado": estado,
                "criado_em": util::agora(),
            }),
        )
        .unwrap();
}

async fn estado_entrega_completo(
    amb: &Ambiente,
    id: i64,
) -> (String, String, String, Option<i64>, String, String) {
    sqlx::query_as(
        "SELECT estado, estado_de, aprovada_via, lote, resultado, auto_sha \
           FROM entregas WHERE id = ?1",
    )
    .bind(id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

fn drenar_avisos_orq(
    rx: &mut tokio::sync::broadcast::Receiver<Aviso>,
) -> Vec<(String, String, Value)> {
    let mut out = Vec::new();
    while let Ok(av) = rx.try_recv() {
        if av.nome == "orq.atualizado" {
            let area = match av.publico {
                Publico::Area { area, .. } => area,
                _ => String::new(),
            };
            let tipo = av.dados["tipo"].as_str().unwrap_or_default().to_owned();
            out.push((tipo, area, av.dados));
        }
    }
    out
}

struct EntregaTeste<'a> {
    email: &'a str,
    conversa_id: i64,
    produto: &'a str,
    branch: &'a str,
    sha: &'a str,
    migracao: &'a str,
    sobe: &'a str,
    t: i64,
}

async fn inserir_entrega(amb: &Ambiente, e: EntregaTeste<'_>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, \
         migracao, sobe, estado, estado_de, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?3, ?4, ?5, 'mudanca teste', 'prod', ?6, ?7, 'pronta', 'agente', \
         ?8, ?8) RETURNING id",
    )
    .bind(e.email)
    .bind(e.conversa_id)
    .bind(e.produto)
    .bind(e.branch)
    .bind(e.sha)
    .bind(e.migracao)
    .bind(e.sobe)
    .bind(e.t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

async fn estado_entrega(amb: &Ambiente, id: i64) -> (String, String, String, Option<i64>) {
    sqlx::query_as("SELECT estado, estado_de, aprovada_via, lote FROM entregas WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

#[test]
fn contrato_rotas_politica_em_api_v1_e_esquema() {
    let todas: BTreeSet<(&str, &str)> = servico::api_v1::ROTAS.iter().copied().collect();
    for rota in servico::subir_v1::ROTAS {
        assert!(todas.contains(rota), "{rota:?} fora de api_v1::ROTAS");
    }
    assert!(todas.contains(&("GET", POLITICA)));
    assert!(todas.contains(&("PUT", POLITICA)));

    let schema_raw = include_str!("../../../docs/api-v1.schema.json");
    let schema: Value = serde_json::from_str(schema_raw).unwrap();
    let paths = schema["paths"].as_object().unwrap();
    let item = paths
        .get(POLITICA)
        .and_then(Value::as_object)
        .expect("/api/v1/subir/politica ausente em docs/api-v1.schema.json");
    assert!(item.contains_key("get"));
    assert!(item.contains_key("put"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn politica_permissoes_e_validacoes() {
    let amb = subir().await;

    // Sem credencial -> 401
    let r = pedir(amb.porta, "GET", POLITICA, &[origem()], None).await;
    assert_eq!(r.status, 401, "{:?}", r.json());
    let r = pedir(amb.porta, "PUT", POLITICA, &[origem(), acao()], Some("{}")).await;
    assert_eq!(r.status, 401, "{:?}", r.json());

    // Serviço -> 403
    let r = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_SVC), None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(amb.porta, "PUT", POLITICA, &mutacao(TOK_SVC), Some("{}")).await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // so_apps -> 403
    let r = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_SO_APPS), None).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_SO_APPS),
        Some("{}"),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Membro comum (Ana): lê com pode_editar=false e não pode alterar (403)
    let r = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_ANA), None).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let p_ana = r.json();
    assert_eq!(p_ana["ok"], Value::Bool(true));
    assert_eq!(p_ana["modo_automatico"], "desligada");
    assert_eq!(p_ana["subida_auto_em"], Value::Null);
    assert_eq!(p_ana["sem_janela"], Value::Bool(false));
    assert_eq!(p_ana["revisao_cruzada"], "com_migracao");
    assert_eq!(p_ana["agente_release"], Value::Bool(true));
    assert_eq!(p_ana["agente_release_editavel"], Value::Bool(true));
    assert_eq!(p_ana["fiscal"], Value::Bool(true));
    assert_eq!(p_ana["fiscal_editavel"], Value::Bool(false));
    assert_eq!(p_ana["pode_editar"], Value::Bool(false));
    assert!(p_ana["etag"].as_str().is_some_and(|e| e.starts_with("sp_")));

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ANA),
        Some(r#"{"modo_automatico":"sem_migracao"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "membro não pode editar: {:?}", r.json());

    // Admin sem X-Nucleo-Acao -> 403
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &leitura(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "sem X-Nucleo-Acao: {:?}", r.json());

    // Validações de entrada (400): valores inválidos, campo desconhecido e fiscal somente leitura
    for (caso, corpo, codigo_esp) in [
        (
            "modo invalido",
            r#"{"modo_automatico":"risco_baixo"}"#,
            "contrato.campo_invalido",
        ),
        (
            "revisao invalida",
            r#"{"revisao_cruzada":"sempre"}"#,
            "contrato.campo_invalido",
        ),
        (
            "fiscal false nao silenciado",
            r#"{"fiscal":false}"#,
            "contrato.campo_somente_leitura",
        ),
    ] {
        let r = pedir(amb.porta, "PUT", POLITICA, &mutacao(TOK_ADM), Some(corpo)).await;
        assert_eq!(r.status, 400, "{caso}: {:?}", r.json());
        assert_eq!(r.codigo(), codigo_esp, "{caso}: {:?}", r.json());
    }

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"campo_estranho":true}"#),
    )
    .await;
    assert_eq!(r.status, 400, "campo desconhecido: {:?}", r.json());

    // Enviar fiscal=true (igual ao estado atual) não quebra snapshot completo
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"fiscal":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "fiscal=true idempotente: {:?}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn politica_transicoes_r09_aliases_etag_409_aviso_e_idempotencia() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let mut rx_avisos = amb.srv.avisos.subscribe();

    // GET inicial do admin
    let r0 = pedir(amb.porta, "GET", POLITICA, &leitura(TOK_ADM), None).await;
    assert_eq!(r0.status, 200, "{:?}", r0.json());
    let j0 = r0.json();
    assert_eq!(j0["pode_editar"], Value::Bool(true));
    assert_eq!(j0["modo_automatico"], "desligada");
    assert_eq!(j0["subida_auto_em"], Value::Null);
    let etag0 = j0["etag"].as_str().unwrap().to_owned();

    // 1) desligada -> sem_migracao (define subida_auto_em e emite orq.atualizado)
    let corpo1 = json!({
        "modo_automatico": "sem_migracao",
        "etag_base": etag0,
    })
    .to_string();
    let r1 = pedir(amb.porta, "PUT", POLITICA, &mutacao(TOK_ADM), Some(&corpo1)).await;
    assert_eq!(r1.status, 200, "{:?}", r1.json());
    let j1 = r1.json();
    assert_eq!(j1["modo_automatico"], "sem_migracao");
    let auto_em_1 = j1["subida_auto_em"]
        .as_i64()
        .expect("subida_auto_em preenchido ao ligar");
    let etag1 = j1["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag1, etag0, "etag deve mudar após mutação");

    // Confirma aviso SSE `orq.atualizado` com tipo `subir.politica_atualizada`
    let mut recebeu_aviso = false;
    while let Ok(av) = rx_avisos.try_recv() {
        if av.nome == "orq.atualizado"
            && av.dados.get("tipo").and_then(Value::as_str) == Some("subir.politica_atualizada")
        {
            assert_eq!(av.dados["detalhe"]["modo_automatico"], "sem_migracao");
            recebeu_aviso = true;
            break;
        }
    }
    assert!(
        recebeu_aviso,
        "PUT /subir/politica deve emitir orq.atualizado"
    );

    // 2) etag_base velho -> 409 conflito.versao com etag_atual
    let corpo_velho = json!({
        "modo_automatico": "com_migracao",
        "etag_base": etag0,
    })
    .to_string();
    let r_409 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(&corpo_velho),
    )
    .await;
    assert_eq!(r_409.status, 409, "{:?}", r_409.json());
    assert_eq!(r_409.codigo(), "conflito.versao");
    assert_eq!(r_409.json()["erro"]["detalhes"]["etag_atual"], etag1);

    // 3) sem_migracao -> com_migracao preserva subida_auto_em (regra R09)
    let corpo2 = json!({
        "modo_automatico": "com_migracao",
        "sem_janela": true,
        "revisao_cruzada": "risco_medio_alto",
        "agente_release": false,
        "etag_base": etag1,
    })
    .to_string();
    let mut cab_idem = mutacao(TOK_ADM);
    cab_idem.push(("Idempotency-Key", "politica-idem-1".to_owned()));
    let r2 = pedir(amb.porta, "PUT", POLITICA, &cab_idem, Some(&corpo2)).await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    let j2 = r2.json();
    assert_eq!(j2["modo_automatico"], "com_migracao");
    assert_eq!(
        j2["subida_auto_em"].as_i64(),
        Some(auto_em_1),
        "R09 deve preservar subida_auto_em entre sem_migracao e com_migracao"
    );
    assert_eq!(j2["sem_janela"], Value::Bool(true));
    assert_eq!(j2["revisao_cruzada"], "risco_medio_alto");
    assert_eq!(j2["agente_release"], Value::Bool(false));
    let etag2 = j2["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag2, etag1);

    // Repetição com a mesma Idempotency-Key devolve 200 em vez de 409
    let r2_rep = pedir(amb.porta, "PUT", POLITICA, &cab_idem, Some(&corpo2)).await;
    assert_eq!(
        r2_rep.status,
        200,
        "replay idempotente: {:?}",
        r2_rep.json()
    );
    assert_eq!(r2_rep.json()["etag"], etag2);

    // Confirma persistência real em `pessoas`
    let (sa, sa_em, fora, rev, rel): (String, Option<i64>, i64, String, i64) = sqlx::query_as(
        "SELECT subida_auto, subida_auto_em, subida_auto_fora, revisao_auto, subida_release \
         FROM pessoas WHERE email = ?1",
    )
    .bind(&adm_email)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(sa, "todas");
    assert_eq!(sa_em, Some(auto_em_1));
    assert_eq!(fora, 1);
    assert_eq!(rev, "risco");
    assert_eq!(rel, 0);

    // 4) Aliases de domínio aceitos no PUT (`sem-migracao`, `migracao`, `todas`, `risco`, `nunca`)
    let r_alias1 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(
            &json!({
                "modo_automatico": "sem-migracao",
                "revisao_cruzada": "migracao",
                "agente_release": true,
                "etag_base": etag2,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_alias1.status, 200, "{:?}", r_alias1.json());
    assert_eq!(r_alias1.json()["modo_automatico"], "sem_migracao");
    assert_eq!(r_alias1.json()["revisao_cruzada"], "com_migracao");
    assert_eq!(r_alias1.json()["subida_auto_em"].as_i64(), Some(auto_em_1));

    let etag3 = r_alias1.json()["etag"].as_str().unwrap().to_owned();
    let r_alias2 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(
            &json!({
                "modo_automatico": "todas",
                "revisao_cruzada": "nunca",
                "etag_base": etag3,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_alias2.status, 200, "{:?}", r_alias2.json());
    assert_eq!(r_alias2.json()["modo_automatico"], "com_migracao");
    assert_eq!(r_alias2.json()["revisao_cruzada"], "nunca");
    assert_eq!(r_alias2.json()["subida_auto_em"].as_i64(), Some(auto_em_1));

    // 5) Desligar zera subida_auto_em (R09)
    let etag4 = r_alias2.json()["etag"].as_str().unwrap().to_owned();
    let r_off = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(
            &json!({
                "modo_automatico": "desligada",
                "etag_base": etag4,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_off.status, 200, "{:?}", r_off.json());
    assert_eq!(r_off.json()["modo_automatico"], "desligada");
    assert_eq!(r_off.json()["subida_auto_em"], Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disparo_automatico_respeita_sem_migracao_com_migracao_e_sem_janela() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let _no = ligar_no_falso(&amb.srv, "no-adm-auto", "adm", |nome, _| match nome {
        "sessao.enviar" => Some(json!({ "ok": true, "resultado": { "enviado": true } })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;
    registrar_sessao_em_no(
        &amb.srv,
        "s-adm-auto-1",
        "no-adm-auto",
        "adm",
        "trabalho",
        "ativa",
    );

    // 1) Liga subida automática em `sem_migracao` com `sem_janela = false` e `agente_release = false`
    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":false,"agente_release":false}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t_entrega = auto_em + 1_000;
    let t_madura = t_entrega + 3 * 60_000; // > ESPERA_AUTO_MS (2 min)

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-auto-1", t_entrega).await;
    let e_sem_mig = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-sem-mig",
            branch: "feat/sem-mig",
            sha: &"a".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t_entrega,
        },
    )
    .await;
    let e_com_mig = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-com-mig",
            branch: "feat/com-mig",
            sha: &"b".repeat(40),
            migracao: "0099_nova_coluna.sql",
            sobe: "dona",
            t: t_entrega,
        },
    )
    .await;

    // 2) Sem janela aberta e `sem_janela = false`: nada sobe automaticamente
    let rel_sem_janela = executar_passo_unico(&amb.nucleo, t_madura).await;
    assert_eq!(rel_sem_janela.subidas_auto_aprovadas, 0);
    assert_eq!(estado_entrega(&amb, e_sem_mig).await.0, "pronta");
    assert_eq!(estado_entrega(&amb, e_com_mig).await.0, "pronta");

    // 3) Com janela do portal aberta (SSE em `derrubar_area`), modo `sem_migracao` aprova e
    //    despacha só a entrega sem migration
    let rx_janela = amb.srv.assinar_derrubada_area("adm", "trabalho");
    let rel_com_janela = executar_passo_unico(&amb.nucleo, t_madura).await;
    assert_eq!(rel_com_janela.subidas_auto_aprovadas, 1);
    assert_eq!(rel_com_janela.subidas_mandadas, 1);
    let st_sem = estado_entrega(&amb, e_sem_mig).await;
    assert_eq!(
        st_sem.0, "subindo",
        "entrega sem migration deve ser aprovada e despachada à sessão ativa"
    );
    assert_eq!(st_sem.1, "auto");
    assert_eq!(st_sem.2, "auto");
    let st_com = estado_entrega(&amb, e_com_mig).await;
    assert_eq!(
        st_com.0, "pronta",
        "entrega COM migration deve ficar bloqueada em sem_migracao"
    );
    assert_eq!(st_com.1, "agente");
    drop(rx_janela);

    // 4) Troca para `com_migracao` (`todas`) + `sem_janela = true`: preserva `subida_auto_em` (R09)
    //    e aprova/despacha a entrega COM migration mesmo sem janela aberta
    let r2 = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"com_migracao","sem_janela":true}"#),
    )
    .await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r2.json()["subida_auto_em"].as_i64(), Some(auto_em));

    let rel_todas = executar_passo_unico(&amb.nucleo, t_madura + 5_000).await;
    assert_eq!(rel_todas.subidas_auto_aprovadas, 1);
    assert_eq!(rel_todas.subidas_mandadas, 1);
    let st_com_pos = estado_entrega(&amb, e_com_mig).await;
    assert_eq!(
        st_com_pos.0, "subindo",
        "em com_migracao (todas), entrega COM migration deve ser aprovada e despachada"
    );
    assert_eq!(st_com_pos.1, "auto");
    assert_eq!(st_com_pos.2, "auto");
    assert!(
        st_com_pos.3.is_none(),
        "entrega com migration sobe sempre pela conversa dona, fora de lote @release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disparo_automatico_lote_release_respeita_sem_migracao() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t_entrega = auto_em + 1_000;
    let t_madura = t_entrega + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-lote-1", t_entrega).await;
    let e_rel = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-rel",
            branch: "feat/lote-ok",
            sha: &"c".repeat(40),
            migracao: "",
            sobe: "release",
            t: t_entrega,
        },
    )
    .await;
    let e_mig = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-rel-mig",
            branch: "feat/lote-mig",
            sha: &"d".repeat(40),
            migracao: "0100_migration.sql",
            sobe: "release",
            t: t_entrega,
        },
    )
    .await;

    // Sem nó conectado: aprova o lote, 503 passageiro reverte para `aprovada` preservando o lote.
    let rel = executar_passo_unico(&amb.nucleo, t_madura).await;
    assert_eq!(rel.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel.subidas_auto_aprovadas, 0);
    assert_eq!(rel.subidas_falhas, 0);

    let st_rel = estado_entrega(&amb, e_rel).await;
    assert_eq!(st_rel.0, "aprovada");
    assert_eq!(st_rel.1, "auto");
    assert_eq!(st_rel.2, "auto");
    assert!(
        st_rel.3.is_some(),
        "entrega sem migration via release vai em lote"
    );

    let st_mig = estado_entrega(&amb, e_mig).await;
    assert_eq!(
        st_mig.0, "pronta",
        "entrega com migration bloqueada em sem_migracao"
    );
    assert!(st_mig.3.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lote_release_verifica_primeiro_pedido_b13_e_trata_erro_lote_nasceu() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let no = ligar_no_falso(&amb.srv, "no-adm-b13", "adm", |nome, _| match nome {
        // 1) 200 com sessão válida, mas `primeiro_pedido_erro` permanente -> não fica `subindo`
        "sessao.abrir" => Some(json!({
            "ok": true,
            "resultado": {
                "sessao": "s-rel-pp-perm",
                "agente": "claude",
                "primeiro_pedido_erro": {
                    "mensagem": "modelo bloqueado para @release",
                    "pode_repetir": false
                }
            }
        })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-b13-dona", t0).await;
    let e_perm = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-b13",
            branch: "feat/pp-perm",
            sha: &"1".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;

    let rel1 = executar_passo_unico(&amb.nucleo, t_mad).await;
    assert_eq!(rel1.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel1.subidas_lotes_mandados, 0);
    assert_eq!(rel1.subidas_falhas, 1);
    let st1 = estado_entrega_completo(&amb, e_perm).await;
    assert_eq!(
        st1.0, "falhou",
        "primeiro_pedido_erro permanente deve encerrar o lote em falhou e liberar o produto"
    );
    assert!(
        st1.4.contains("modelo bloqueado para @release"),
        "motivo preservado em resultado: {}",
        st1.4
    );

    // 2) Produto `prod-b13` ficou livre (`ocupados` liberado): nova entrega com
    //    `primeiro_pedido: null` (passageiro B13) vincula sessão e recupera via `sessao.enviar`.
    no.trocar_handler(|nome, _| match nome {
        "sessao.abrir" => Some(json!({
            "ok": true,
            "resultado": {
                "sessao": "s-rel-pp-rec",
                "agente": "claude",
                "primeiro_pedido": null
            }
        })),
        "sessao.enviar" => Some(json!({ "ok": true, "resultado": { "enviado": true } })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    });
    let e_rec = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-b13",
            branch: "feat/pp-rec",
            sha: &"2".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;
    let rel2 = executar_passo_unico(&amb.nucleo, t_mad + 5_000).await;
    assert_eq!(rel2.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel2.subidas_lotes_mandados, 1);
    assert_eq!(rel2.subidas_falhas, 0);
    let st2 = estado_entrega_completo(&amb, e_rec).await;
    assert_eq!(st2.0, "subindo");
    let lote_rec = st2.3.unwrap();
    let sess_rec: String =
        sqlx::query_scalar("SELECT COALESCE(sessao, '') FROM lotes WHERE id = ?1")
            .bind(lote_rec)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(sess_rec, "s-rel-pp-rec");
    assert!(
        no.pedidos()
            .iter()
            .any(|p| p["nome"] == "sessao.enviar" && p["dados"]["sessao"] == "s-rel-pp-rec"),
        "falha passageira de primeiro_pedido deve reenviar o texto na sessão já aberta"
    );

    // 3) Erro em `lote_nasceu` (simulado por gatilho SQLite que aborta gravar `lotes.sessao`)
    //    não pode ser descartado nem deixar o lote preso em `subindo`.
    sqlx::query(
        "CREATE TRIGGER trg_falha_lote_nasceu BEFORE UPDATE OF sessao ON lotes \
         WHEN NEW.sessao = 's-rel-db-err' \
         BEGIN SELECT RAISE(ABORT, 'falha simulada lote_nasceu'); END;",
    )
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    no.trocar_handler(|nome, _| match nome {
        "sessao.abrir" => Some(json!({
            "ok": true,
            "resultado": {
                "sessao": "s-rel-db-err",
                "agente": "claude",
                "primeiro_pedido": { "ok": true }
            }
        })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    });
    let e_db_err = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-lote-nasceu-err",
            branch: "feat/lote-nasceu-err",
            sha: &"3".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;
    let rel3 = executar_passo_unico(&amb.nucleo, t_mad + 10_000).await;
    assert_eq!(rel3.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel3.subidas_lotes_mandados, 0);
    assert_eq!(rel3.subidas_falhas, 1);
    let st3 = estado_entrega_completo(&amb, e_db_err).await;
    assert_eq!(
        st3.0, "falhou",
        "erro em lote_nasceu deve encerrar o lote em falhou para não travar ocupados"
    );
    assert!(
        st3.4.contains("falha simulada lote_nasceu"),
        "erro de lote_nasceu registrado em resultado: {}",
        st3.4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lote_release_202_reconcilia_idempotente_e_orq_subida_nao_da_403() {
    let amb = subir_com(|cfg| {
        cfg.prazo_abrir_s = 1;
    })
    .await;
    let adm_email = email_de(&amb, "adm");
    let chamadas = Arc::new(Mutex::new(0usize));
    let ch_c = chamadas.clone();
    let no = ligar_no_falso(&amb.srv, "no-adm-202", "adm", move |nome, _| {
        if nome != "sessao.abrir" {
            return Some(json!({ "ok": true, "resultado": {} }));
        }
        let mut n = ch_c.lock().unwrap();
        *n += 1;
        if *n == 1 {
            // 1ª chamada: aceita (`recebido = true`) e não responde em 1 s -> HTTP 202 Accepted
            None
        } else {
            // 2ª chamada (reconciliação com a mesma chave de idempotência): conclui abertura
            Some(json!({
                "ok": true,
                "resultado": {
                    "sessao": "s-rel-202-ok",
                    "agente": "claude",
                    "primeiro_pedido": { "ok": true }
                }
            }))
        }
    })
    .await;

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-202-dona", t0).await;
    let e_id = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-202",
            branch: "feat/release-202",
            sha: &"4".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;

    // Passo 1: recebe 202 Accepted -> NÃO reverte para `aprovada`, preserva `subindo` e `mandado_em`
    let rel1 = executar_passo_unico(&amb.nucleo, t_mad).await;
    assert_eq!(rel1.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel1.subidas_lotes_mandados, 0);
    assert_eq!(rel1.subidas_falhas, 0);
    let st1 = estado_entrega_completo(&amb, e_id).await;
    assert_eq!(
        st1.0, "subindo",
        "202 Accepted deve manter o lote em subindo, sem reverter cegamente para aprovada"
    );
    let lote_id = st1.3.unwrap();
    let (mandado_em, sess_p1): (Option<i64>, Option<String>) =
        sqlx::query_as("SELECT mandado_em, sessao FROM lotes WHERE id = ?1")
            .bind(lote_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(mandado_em, Some(t_mad));
    assert!(sess_p1.as_deref().unwrap_or("").is_empty());

    // Passo 2: reconciliação reenvia com a MESMA chave de idempotência e vincula `lote_nasceu`
    let rel2 = executar_passo_unico(&amb.nucleo, t_mad + 5_000).await;
    assert_eq!(rel2.subidas_lotes_mandados, 1);
    assert_eq!(rel2.subidas_falhas, 0);
    let aberturas: Vec<Value> = no
        .pedidos()
        .into_iter()
        .filter(|p| p["nome"] == "sessao.abrir")
        .collect();
    assert_eq!(aberturas.len(), 2);
    assert_eq!(
        aberturas[0]["chave"], aberturas[1]["chave"],
        "reconciliação pós-202 deve usar exatamente a mesma chave de idempotência"
    );

    let sess_p2: String =
        sqlx::query_scalar("SELECT COALESCE(sessao, '') FROM lotes WHERE id = ?1")
            .bind(lote_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert_eq!(sess_p2, "s-rel-202-ok");

    // Passo 3: `@release` encerra via `orq_subida` (`subida_pelo_chat`) -> 200/Ok, nunca 403!
    let p_chat = PessoaAgenda {
        email: adm_email.clone(),
        nome: "Adm".to_owned(),
        via: "chat".to_owned(),
        usuario: "adm".to_owned(),
        eh_ponte: false,
    };
    let fim = amb
        .nucleo
        .subida
        .subida_pelo_chat(
            &p_chat,
            "s-rel-202-ok",
            &EntradaSubidaChat {
                entrega: e_id,
                lote: Some(lote_id),
                situacao: "no_ar".to_owned(),
                resultado: "deploy ok".to_owned(),
            },
            t_mad + 10_000,
        )
        .await
        .expect("orq_subida de @release após reconciliação de 202 não pode dar 403");
    assert_eq!(fim.estado, "no_ar");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn falha_permanente_sessao_sumida_ou_fechada_marca_falhou_e_libera_produto() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let _no = ligar_no_falso(&amb.srv, "no-adm-perm", "adm", |nome, _| match nome {
        "sessao.enviar" => Some(json!({ "ok": true, "resultado": { "enviado": true } })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;
    registrar_sessao_em_no(
        &amb.srv,
        "s-viva-ok",
        "no-adm-perm",
        "adm",
        "trabalho",
        "ativa",
    );
    registrar_sessao_em_no(
        &amb.srv,
        "s-fechada-1",
        "no-adm-perm",
        "adm",
        "trabalho",
        "fechada",
    );

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":false}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    // 1) SessaoSumida (sessão não existe em `SESSOES`) -> `falhou` imediato, sem loop em `aprovada`
    let conv_sumida = criar_conversa_com_sessao(&amb, &adm_email, "s-sumida-404", t0).await;
    let sha_sumida = "5".repeat(40);
    let e_sumida = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_sumida,
            produto: "prod-trava",
            branch: "feat/sumida",
            sha: &sha_sumida,
            migracao: "",
            sobe: "dona",
            t: t0,
        },
    )
    .await;

    let rel1 = executar_passo_unico(&amb.nucleo, t_mad).await;
    assert_eq!(rel1.subidas_auto_aprovadas, 1);
    assert_eq!(rel1.subidas_mandadas, 0);
    assert_eq!(rel1.subidas_falhas, 1);
    let st_sumida = estado_entrega_completo(&amb, e_sumida).await;
    assert_eq!(st_sumida.0, "falhou");
    assert!(
        !st_sumida.4.is_empty(),
        "resultado deve trazer o motivo claro"
    );
    assert_eq!(
        st_sumida.5, sha_sumida,
        "auto_sha deve travar repetição no mesmo SHA"
    );

    // Passo seguinte não tenta o mesmo SHA de novo
    let rel_rep = executar_passo_unico(&amb.nucleo, t_mad + 5_000).await;
    assert_eq!(rel_rep.subidas_auto_aprovadas, 0);
    assert_eq!(rel_rep.subidas_mandadas, 0);
    assert_eq!(rel_rep.subidas_falhas, 0);

    // 2) Produto `prod-trava` foi liberado de `ocupados`: outra entrega do MESMO produto sobe!
    let conv_viva = criar_conversa_com_sessao(&amb, &adm_email, "s-viva-ok", t0).await;
    let e_nova = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_viva,
            produto: "prod-trava",
            branch: "feat/nova-ok",
            sha: &"6".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t0,
        },
    )
    .await;
    let rel2 = executar_passo_unico(&amb.nucleo, t_mad + 10_000).await;
    assert_eq!(rel2.subidas_auto_aprovadas, 1);
    assert_eq!(rel2.subidas_mandadas, 1);
    assert_eq!(estado_entrega(&amb, e_nova).await.0, "subindo");

    // 3) Sessão fechada (`Permanente`) também transita imediatamente para `falhou`
    let conv_fechada = criar_conversa_com_sessao(&amb, &adm_email, "s-fechada-1", t0).await;
    let e_fechada = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_fechada,
            produto: "prod-fechada",
            branch: "feat/fechada",
            sha: &"7".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t0,
        },
    )
    .await;
    let rel3 = executar_passo_unico(&amb.nucleo, t_mad + 15_000).await;
    assert_eq!(rel3.subidas_auto_aprovadas, 1);
    assert_eq!(rel3.subidas_falhas, 1);
    let st_fechada = estado_entrega_completo(&amb, e_fechada).await;
    assert_eq!(st_fechada.0, "falhou");
    assert!(
        st_fechada.4.contains("fechada"),
        "motivo deve explicar sessão fechada: {}",
        st_fechada.4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn avisos_sse_subida_automatica_publicam_na_area_real_da_conversa() {
    let amb = subir_com(|cfg| {
        let raiz_ops = cfg.raiz_areas.as_ref().unwrap().join("ops");
        std::fs::create_dir_all(&raiz_ops).unwrap();
        cfg.area.push(AreaConfig {
            id: "ops".to_owned(),
            nome: "Operações".to_owned(),
            descricao: String::new(),
            caminho: raiz_ops,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["adm".to_owned(), "ana".to_owned()],
        });
    })
    .await;
    let adm_email = email_de(&amb, "adm");
    let _no = ligar_no_falso(&amb.srv, "no-adm-ops", "adm", |nome, _| match nome {
        "sessao.enviar" => Some(json!({ "ok": true, "resultado": { "enviado": true } })),
        "sessao.abrir" => Some(json!({
            "ok": true,
            "resultado": {
                "sessao": "s-rel-ops-1",
                "agente": "claude",
                "primeiro_pedido": { "ok": true }
            }
        })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;
    registrar_sessao_em_no(&amb.srv, "s-ops-dona", "no-adm-ops", "adm", "ops", "ativa");

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    let conv_ops = criar_conversa_em_area(&amb, &adm_email, "s-ops-dona", "ops", t0).await;
    let conv_ops_sumida = criar_conversa_em_area(&amb, &adm_email, "s-ops-sumida", "ops", t0).await;
    let _e_dona = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_ops,
            produto: "prod-ops-dona",
            branch: "feat/ops-dona",
            sha: &"8".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t0,
        },
    )
    .await;
    let _e_lote = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_ops,
            produto: "prod-ops-lote",
            branch: "feat/ops-lote",
            sha: &"9".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;
    let _e_falha = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_ops_sumida,
            produto: "prod-ops-falha",
            branch: "feat/ops-falha",
            sha: &"e".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t0,
        },
    )
    .await;

    let mut rx = amb.srv.avisos.subscribe();
    let rel = executar_passo_unico(&amb.nucleo, t_mad).await;
    assert_eq!(rel.subidas_auto_aprovadas, 2);
    assert_eq!(rel.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel.subidas_mandadas, 1);
    assert_eq!(rel.subidas_lotes_mandados, 1);
    assert_eq!(rel.subidas_falhas, 1);

    let avisos = drenar_avisos_orq(&mut rx);
    for tipo_esperado in [
        "entrega.aprovada",
        "entrega.subindo",
        "entrega.falhou",
        "lote.aprovado",
        "lote.subindo",
    ] {
        let achado = avisos
            .iter()
            .find(|(t, a, _)| t == tipo_esperado && a == "ops");
        assert!(
            achado.is_some(),
            "aviso '{tipo_esperado}' deveria ir na área real 'ops', recebidos: {avisos:?}"
        );
    }
    assert!(
        !avisos.iter().any(|(t, a, _)| {
            matches!(
                t.as_str(),
                "entrega.aprovada"
                    | "entrega.subindo"
                    | "entrega.falhou"
                    | "lote.aprovado"
                    | "lote.subindo"
            ) && a == "trabalho"
        }),
        "nenhum aviso de subida da área 'ops' pode vazar para area_casa 'trabalho': {avisos:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprovar_entrega_via_dona_pela_tela_e_despacho_para_conversa_dona() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let _no = ligar_no_falso(&amb.srv, "no-dona-1", "adm", |nome, _| match nome {
        "sessao.enviar" => Some(json!({ "ok": true, "resultado": { "enviado": true } })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;
    registrar_sessao_em_no(&amb.srv, "s-dona-tela", "no-dona-1", "adm", "trabalho", "ativa");

    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-dona-tela", t0).await;
    let sha = "a".repeat(40);
    let eid = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "painel-do-afiliado",
            branch: "fix/dona-tela",
            sha: &sha,
            migracao: "001_teste.sql",
            sobe: "dona",
            t: t0,
        },
    )
    .await;
    // Simula auto_sha já tentado antes: subida automática não pega, mas a tela precisa conseguir aprovar.
    sqlx::query("UPDATE entregas SET auto_sha = ?1 WHERE id = ?2")
        .bind(&sha)
        .bind(eid)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    // Commit diferente -> 409
    let r_err = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/subidas/entregas/{eid}/aprovar"),
        &mutacao(TOK_ADM),
        Some(r#"{"commit_confirmado":"bbbbbbbbbb"}"#),
    )
    .await;
    assert_eq!(r_err.status, 409, "SHA divergente deve retornar 409");

    // Commit correto -> 200 e estado aprovada (sem lote)
    let corpo_ok = format!(r#"{{"sha_esperado":"{sha}","commit_confirmado":"{sha}"}}"#);
    let r_ok = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/subidas/entregas/{eid}/aprovar"),
        &mutacao(TOK_ADM),
        Some(&corpo_ok),
    )
    .await;
    assert_eq!(
        r_ok.status,
        200,
        "aprovação via dona deve retornar 200: {}",
        String::from_utf8_lossy(&r_ok.corpo)
    );
    assert_eq!(r_ok.json()["estado"], "aprovada");

    let (estado, aprovada_via, lote): (String, String, Option<i64>) = sqlx::query_as(
        "SELECT estado, aprovada_via, lote FROM entregas WHERE id = ?1",
    )
    .bind(eid)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(estado, "aprovada");
    assert_eq!(aprovada_via, "tela");
    assert_eq!(lote, None);

    // Mesmo com subida automática desligada, aprovação manual pela tela precisa despachar na hora
    let r_pol = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"desligada","sem_janela":false,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r_pol.status, 200);
    sqlx::query("UPDATE pessoas SET entrega_servidor = 1 WHERE email = ?1")
        .bind(&adm_email)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let rel = executar_passo_unico(&amb.nucleo, t0 + 10_000).await;
    assert_eq!(rel.subidas_mandadas, 1);
    let estado_dep: String = sqlx::query_scalar("SELECT estado FROM entregas WHERE id = ?1")
        .bind(eid)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(estado_dep, "subindo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lote_aprovado_sem_despacho_expira_apos_janela_e_libera_produto() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-exp-lote", t0).await;
    let e1 = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-exp-lote",
            branch: "feat/lote-exp-1",
            sha: &"a".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;

    // Sem nó conectado: aprova o lote e reverte para `aprovada` (sessao=NULL, mandado_em=NULL).
    let rel1 = executar_passo_unico(&amb.nucleo, t_mad).await;
    assert_eq!(rel1.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel1.subidas_falhas, 0);
    let st1 = estado_entrega_completo(&amb, e1).await;
    assert_eq!(st1.0, "aprovada");
    assert!(st1.3.is_some());

    // Segunda entrega do mesmo produto nasce depois e fica segurada pelo produto ocupado.
    let e2 = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-exp-lote",
            branch: "feat/lote-exp-2",
            sha: &"b".repeat(40),
            migracao: "",
            sobe: "release",
            t: t_mad + 60_000,
        },
    )
    .await;

    // Ainda dentro dos 15 min (`RECENTE_MS`): não expira prematuramente.
    let rel_meio = executar_passo_unico(&amb.nucleo, t_mad + 10 * 60_000).await;
    assert_eq!(rel_meio.subidas_falhas, 0);
    assert_eq!(estado_entrega_completo(&amb, e1).await.0, "aprovada");

    // Passou dos 15 min e o nó voltou: lote #1 expira em `falhou` (liberando `ocupados`) e a
    // entrega #2 é aprovada e despachada no mesmo passo sem ficar presa em `ocupado`.
    let _no = ligar_no_falso(&amb.srv, "no-adm-exp-lote", "adm", |nome, _| match nome {
        "sessao.abrir" => Some(json!({
            "ok": true,
            "resultado": {
                "sessao": "s-rel-exp-ok",
                "agente": "claude",
                "primeiro_pedido": { "enviado": true }
            }
        })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;

    let t_exp = t_mad + nucleo_regras::fluxo::RECENTE_MS + 1_000;
    let rel_exp = executar_passo_unico(&amb.nucleo, t_exp).await;
    assert_eq!(rel_exp.subidas_falhas, 1);
    assert_eq!(rel_exp.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel_exp.subidas_lotes_mandados, 1);

    let st1_fim = estado_entrega_completo(&amb, e1).await;
    assert_eq!(st1_fim.0, "falhou");
    assert!(
        st1_fim.4.contains("15 min") && st1_fim.4.contains("último motivo"),
        "motivo deve explicar a expiração e preservar o último erro: {}",
        st1_fim.4
    );
    assert_eq!(estado_entrega_completo(&amb, e2).await.0, "subindo");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entrega_dona_aprovada_sem_despacho_expira_apos_janela_e_libera_produto() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":false}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-exp-dona", t0).await;
    let e1 = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-exp-dona",
            branch: "feat/dona-exp-1",
            sha: &"c".repeat(40),
            migracao: "",
            sobe: "dona",
            t: t0,
        },
    )
    .await;

    // Simula entrega individual presa em `aprovada` (ex.: `subida_voltou` seguida de queda/timeout).
    sqlx::query(
        "UPDATE entregas SET estado = 'aprovada', estado_de = 'auto', aprovada_via = 'auto', \
         aprovada_em = ?1, mandada_em = NULL, auto_sha = sha, atualizado_em = ?1 WHERE id = ?2",
    )
    .bind(t_mad)
    .bind(e1)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    let t_exp = t_mad + nucleo_regras::fluxo::RECENTE_MS + 1_000;
    let rel = executar_passo_unico(&amb.nucleo, t_exp).await;
    assert_eq!(rel.subidas_falhas, 1);

    let st1 = estado_entrega_completo(&amb, e1).await;
    assert_eq!(st1.0, "falhou");
    assert!(
        st1.4.contains("15 min"),
        "motivo deve explicar a expiração da entrega individual: {}",
        st1.4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lote_release_409_agente_falhou_ao_iniciar_nao_vira_em_andamento_e_recupera() {
    let amb = subir().await;
    let adm_email = email_de(&amb, "adm");
    let no = ligar_no_falso(&amb.srv, "no-adm-32602", "adm", |nome, _| match nome {
        "sessao.abrir" => Some(json!({
            "ok": false,
            "erro": {
                "codigo": "agente.falhou_ao_iniciar",
                "mensagem": "O agente não abriu a sessão: erro -32602 do agente: Invalid params",
                "pode_repetir": true
            }
        })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    })
    .await;

    let r = pedir(
        amb.porta,
        "PUT",
        POLITICA,
        &mutacao(TOK_ADM),
        Some(r#"{"modo_automatico":"sem_migracao","sem_janela":true,"agente_release":true}"#),
    )
    .await;
    assert_eq!(r.status, 200);
    let auto_em = r.json()["subida_auto_em"].as_i64().unwrap();
    let t0 = auto_em + 1_000;
    let t_mad = t0 + 3 * 60_000;

    let conv_id = criar_conversa_com_sessao(&amb, &adm_email, "s-adm-32602-dona", t0).await;
    let e1 = inserir_entrega(
        &amb,
        EntregaTeste {
            email: &adm_email,
            conversa_id: conv_id,
            produto: "prod-32602",
            branch: "feat/lote-32602",
            sha: &"d".repeat(40),
            migracao: "",
            sobe: "release",
            t: t0,
        },
    )
    .await;

    // 409 `agente.falhou_ao_iniciar` com `pode_repetir: true` não pode virar `EmAndamento`
    // (que deixava o lote preso em `subindo` até estourar o prazo de abertura): deve reverter
    // para `aprovada` como falha passageira, sem entrada órfã em `lotes_abertura_pendente`.
    let rel1 = executar_passo_unico(&amb.nucleo, t_mad).await;
    assert_eq!(rel1.subidas_auto_lotes_aprovados, 1);
    assert_eq!(rel1.subidas_lotes_mandados, 0);
    assert_eq!(rel1.subidas_falhas, 0);
    let st1 = estado_entrega_completo(&amb, e1).await;
    assert_eq!(
        st1.0, "aprovada",
        "409 agente.falhou_ao_iniciar deve voltar para aprovada, não ficar subindo como EmAndamento"
    );
    let lote_id = st1.3.expect("lote deve continuar vinculado em aprovada");
    let (mandado_em, sessao): (Option<i64>, Option<String>) =
        sqlx::query_as("SELECT mandado_em, sessao FROM lotes WHERE id = ?1")
            .bind(lote_id)
            .fetch_one(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    assert!(
        mandado_em.is_none() && sessao.is_none(),
        "lote revertido por 409 agente.falhou_ao_iniciar não pode ficar marcado em abertura: mandado_em={mandado_em:?}, sessao={sessao:?}"
    );

    // Nó volta a abrir normalmente dentro da janela de 15 min: lote sobe limpo.
    no.trocar_handler(|nome, _| match nome {
        "sessao.abrir" => Some(json!({
            "ok": true,
            "resultado": {
                "sessao": "s-rel-32602-ok",
                "agente": "claude",
                "primeiro_pedido": { "enviado": true }
            }
        })),
        _ => Some(json!({ "ok": true, "resultado": {} })),
    });
    let rel2 = executar_passo_unico(&amb.nucleo, t_mad + 30_000).await;
    assert_eq!(rel2.subidas_lotes_mandados, 1);
    assert_eq!(estado_entrega_completo(&amb, e1).await.0, "subindo");
}
