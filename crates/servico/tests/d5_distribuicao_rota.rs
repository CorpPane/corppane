//! D5 da distribuição entre nós: `POST /api/v1/sessoes` **sem `no`** com `[distribuicao] ligada`
//! (o servidor escolhe), com nós falsos da `ana` em `srv.conexoes`.
//!
//! **Escritos e não rodados** (regra das fatias: nenhum `cargo`); a rodada da coordenação roda.
//!
//! - sem `no`: a casa saturada cede ao outro nó ligado à área; a decisão é gravada;
//! - mesma `Idempotency-Key`: volta ao mesmo nó (sem decisão nova) e a repetição é a mesma sessão;
//! - `no` explícito: escolha da pessoa, sem decisão (mesmo no nó saturado);
//! - distribuição desligada: sem `no` continua `400` (igual a hoje).
//!
//! Regressões da revisão cross-model:
//! - achado 1: `perfil` sem o módulo de contas (perfil local do nó) abre como com `no`;
//! - achado 2: conta alheia (ou inexistente) dá a mesma resposta e nenhum nó é escolhido por ela;
//! - achado 3: pasta já na raiz da área no nó escolhido vale (conta restrita), sem `403`;
//! - achado 4: a mesma `Idempotency-Key` noutra área é conflito, nunca o nó da outra área;
//! - achado 7: caminho Windows só vai a nó Windows;
//! - achado 11: área inválida, chave inválida e conta escolhida pelo serviço são recusadas
//!   antes de gravar decisão.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use i2_comum::{Ambiente, TOK_ANA, acao, bearer, origem, pedir, subir_com};
use serde_json::{Value, json};
use servico::banco::NOS;
use servico::config::{AreaConfig, Papel, TipoAtor, Token};
use servico::{Conexao, Saida, travar, util};
use tokio::sync::{mpsc, watch};

const ANA: &str = "ana";
const GIB: u64 = 1 << 30;

fn estado(acordadas: u32, teto: u32) -> Value {
    json!({
        "sessoes_acordadas": acordadas,
        "memoria_bytes": 0,
        "carga": {
            "lido_em": util::agora(),
            "cpus": 8, "carga_1m": 0.5, "cpu_pct": 10.0,
            "mem_total_bytes": 16 * GIB, "mem_disponivel_bytes": 12 * GIB,
            "psi_cpu_some10": 0.0, "psi_mem_some10": 0.0,
            "disco_livre_bytes": 100 * GIB, "fila_local": 0,
            "tetos": {"sessoes_acordadas": teto, "memoria_no_mb": 0},
            "saturado": false, "motivo": ""
        }
    })
}

type Log = Arc<Mutex<Vec<Value>>>;

/// Nó falso da ana que abre sessão (`s-<no>-<n>`) e responde ok ao resto.
async fn ligar_no(amb: &Ambiente, no_id: &str, est: Value) -> Log {
    ligar_no_de(amb, no_id, ANA, &[], est, None).await
}

/// Como [`ligar_no`]; com `recusa`, recusa todo `sessao.abrir` com esse código.
async fn ligar_no_com(
    amb: &Ambiente,
    no_id: &str,
    est: Value,
    recusa: Option<&'static str>,
) -> Log {
    ligar_no_de(amb, no_id, ANA, &[], est, recusa).await
}

/// Nó falso com dono e lista de autorizados explícitos (para testar nó compartilhado).
async fn ligar_no_de(
    amb: &Ambiente,
    no_id: &str,
    dono: &str,
    autorizados: &[&str],
    est: Value,
    recusa: Option<&'static str>,
) -> Log {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-teste-d5r",
        "impressao_digital": util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": autorizados,
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": "leo",
        "ultimo_no_estado": est,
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
            let env = match (v["nome"] == "sessao.abrir", recusa) {
                (true, Some(codigo)) => json!({
                    "v": 1, "tipo": "resposta", "id": id, "ok": false,
                    "erro": {"codigo": codigo, "mensagem": "recusado pelo nó falso"}
                }),
                (true, None) => {
                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({"v": 1, "tipo": "resposta", "id": id, "ok": true,
                           "resultado": {"sessao": format!("{prefixo}-{n}")}})
                }
                (false, _) => {
                    json!({"v": 1, "tipo": "resposta", "id": id, "ok": true, "resultado": {}})
                }
            };
            if let Some(p) = travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(env);
            }
        }
    });
    log
}

fn aberturas(log: &Log) -> usize {
    log.lock()
        .unwrap()
        .iter()
        .filter(|v| v["nome"] == "sessao.abrir")
        .count()
}

async fn ligar_area(amb: &Ambiente, no: &str) {
    let raiz = amb.raiz_trabalho.to_string_lossy().into_owned();
    ligar_area_com(amb, no, "trabalho", &raiz).await;
}

/// Liga o nó da ana à área com esta raiz no nó (como a rota do dono, direto na tabela).
async fn ligar_area_com(amb: &Ambiente, no: &str, area: &str, raiz: &str) {
    ligar_area_por(amb, no, area, raiz, ANA).await;
}

/// Liga o nó de `dono` à área com esta raiz no nó.
async fn ligar_area_por(amb: &Ambiente, no: &str, area: &str, raiz: &str, dono: &str) {
    let t = util::agora_unix();
    sqlx::query(
        "INSERT INTO nos_areas (no_id, area_id, raiz_no, teto_sessoes, ligado_por, ligado_em, \
         atualizado_em) VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?5)",
    )
    .bind(no)
    .bind(area)
    .bind(raiz)
    .bind(dono)
    .bind(t)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

/// Casa da ana na área `trabalho`.
async fn casa(amb: &Ambiente, no: &str) {
    sqlx::query(
        "INSERT INTO distribuicao_preferencias \
         (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados, atualizado_em) \
         VALUES (?1, 'trabalho', 'auto', NULL, ?2, 0, ?3)",
    )
    .bind(ANA)
    .bind(no)
    .bind(util::agora_unix())
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
}

/// Os `dados` de cada `sessao.abrir` que o nó recebeu.
fn dados_abertos(log: &Log) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|v| v["nome"] == "sessao.abrir")
        .map(|v| v["dados"].clone())
        .collect()
}

async fn abrir_sem_no(amb: &Ambiente, chave: Option<&str>, corpo: Value) -> i2_comum::Resp {
    let corpo = corpo.to_string();
    pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(chave),
        Some(&corpo),
    )
    .await
}

async fn n_decisoes(amb: &Ambiente) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM distribuicao_decisoes WHERE pessoa = ?1")
        .bind(ANA)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

fn cab(chave: Option<&str>) -> Vec<(&'static str, String)> {
    let mut c = vec![bearer(TOK_ANA), origem(), acao()];
    if let Some(k) = chave {
        c.push(("Idempotency-Key", k.to_owned()));
    }
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_sem_no_decide_e_com_no_respeita_a_escolha() {
    let amb = subir_com(|cfg| cfg.distribuicao.ligada = true).await;
    let log_a = ligar_no(&amb, "no-a", estado(4, 4)).await;
    let log_b = ligar_no(&amb, "no-b", estado(0, 10)).await;
    ligar_area(&amb, "no-a").await;
    ligar_area(&amb, "no-b").await;
    sqlx::query(
        "INSERT INTO distribuicao_preferencias \
         (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados, atualizado_em) \
         VALUES (?1, 'trabalho', 'auto', NULL, 'no-a', 0, ?2)",
    )
    .bind(ANA)
    .bind(util::agora_unix())
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Sem `no`: a casa está saturada, abre no outro nó ligado.
    let corpo = json!({"area": "trabalho"}).to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(None),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["sessao"], "s-no-b-1");
    assert_eq!((aberturas(&log_a), aberturas(&log_b)), (0, 1));
    assert_eq!(n_decisoes(&amb).await, 1);

    // Mesma chave duas vezes: uma decisão só, o mesmo nó, a mesma sessão.
    let corpo2 = json!({"area": "trabalho", "primeiro_pedido": {"texto": "oi"}}).to_string();
    let r1 = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(Some("d5-rota-1")),
        Some(&corpo2),
    )
    .await;
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.corpo));
    let r2 = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(Some("d5-rota-1")),
        Some(&corpo2),
    )
    .await;
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.corpo));
    assert_eq!(r1.json()["sessao"], r2.json()["sessao"]);
    assert_eq!(r2.json()["repetida"], true);
    assert_eq!(n_decisoes(&amb).await, 2);
    assert_eq!(aberturas(&log_a), 0);

    // `no` explícito: a escolha da pessoa vale, mesmo saturado, e não gera decisão.
    let corpo3 = json!({"no": "no-a", "area": "trabalho"}).to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(None),
        Some(&corpo3),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["sessao"], "s-no-a-1");
    assert_eq!(n_decisoes(&amb).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_sem_no_com_distribuicao_desligada_continua_400() {
    let amb = subir_com(|_| {}).await;
    let log_a = ligar_no(&amb, "no-a", estado(0, 10)).await;
    let corpo = json!({"area": "trabalho"}).to_string();
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(None),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(aberturas(&log_a), 0);
    assert_eq!(n_decisoes(&amb).await, 0);
}

/// Achado 4: a mesma `Idempotency-Key` com outra área é conflito; nunca reaproveita o nó
/// decidido para a outra área (que só é ligado a ela).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_chave_reusada_noutra_area_e_conflito() {
    let amb = subir_com(|cfg| {
        cfg.distribuicao.ligada = true;
        let raiz = cfg.raiz_areas.clone().unwrap().join("outra");
        std::fs::create_dir_all(&raiz).unwrap();
        cfg.area.push(AreaConfig {
            id: "outra".to_owned(),
            nome: "Outra".to_owned(),
            descricao: String::new(),
            caminho: raiz,
            cor: "verde".to_owned(),
            arquivada: false,
            membros: vec!["ana".to_owned()],
        });
    })
    .await;
    let log_a = ligar_no(&amb, "no-a", estado(0, 10)).await;
    // `no-b` só da área `outra`, e falha sem garantia (a resposta não fica guardada).
    let log_b = ligar_no_com(&amb, "no-b", estado(0, 10), Some("no.interno")).await;
    ligar_area(&amb, "no-a").await;
    let raiz_outra = amb
        .raiz_trabalho
        .with_file_name("outra")
        .to_string_lossy()
        .into_owned();
    ligar_area_com(&amb, "no-b", "outra", &raiz_outra).await;

    let r = abrir_sem_no(&amb, Some("d5-k1"), json!({"area": "outra"})).await;
    assert!(
        r.status >= 500,
        "{} {}",
        r.status,
        String::from_utf8_lossy(&r.corpo)
    );
    assert_eq!(aberturas(&log_b), 1);

    let r = abrir_sem_no(&amb, Some("d5-k1"), json!({"area": "trabalho"})).await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["erro"]["codigo"], "contrato.conflito_idempotencia");
    assert_eq!(aberturas(&log_b), 1, "nunca o nó da outra área");
    assert_eq!(aberturas(&log_a), 0);
    assert_eq!(n_decisoes(&amb).await, 1, "o conflito não grava decisão");
}

/// Achado 11: o que a abertura recusaria por forma é recusado antes de gravar decisão.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_recusa_forma_antes_de_decidir() {
    let amb = subir_com(|cfg| cfg.distribuicao.ligada = true).await;
    let log_a = ligar_no(&amb, "no-a", estado(0, 10)).await;
    ligar_area(&amb, "no-a").await;
    for corpo in [
        json!({"area": ""}),
        json!({"area": 123}),
        json!({"area": "  "}),
    ] {
        let r = abrir_sem_no(&amb, Some("d5-forma"), corpo.clone()).await;
        assert_eq!(
            r.status,
            400,
            "{corpo}: {}",
            String::from_utf8_lossy(&r.corpo)
        );
    }
    let r = abrir_sem_no(&amb, Some("chave com espaco"), json!({"area": "trabalho"})).await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(n_decisoes(&amb).await, 0);
    assert_eq!(aberturas(&log_a), 0);
    // A chave não ficou presa a nó nenhum: a mesma chave, agora válida, decide e abre.
    let r = abrir_sem_no(&amb, Some("d5-forma"), json!({"area": "trabalho"})).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(n_decisoes(&amb).await, 1);
    assert_eq!(aberturas(&log_a), 1);
}

/// Achado 1: `perfil` sem o módulo de contas gerenciadas é o perfil local do nó; sem `no` abre
/// como com `no`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_perfil_sem_modulo_de_contas_abre() {
    let amb = subir_com(|cfg| cfg.distribuicao.ligada = true).await;
    let log_a = ligar_no(&amb, "no-a", estado(0, 10)).await;
    ligar_area(&amb, "no-a").await;
    let corpo = json!({"area": "trabalho", "agente": "claude", "perfil": "padrao"});
    let r = abrir_sem_no(&amb, None, corpo).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(aberturas(&log_a), 1);
}

/// Achado 2: conta pessoal de outra pessoa, pronta no nó, não escolhe nó, e a resposta é a
/// mesma de uma conta que não existe (nada vaza); credencial de serviço é recusada antes de
/// decidir (`403 conta.escolha_so_pessoa`); perfil com o mesmo nome noutro provedor é pulado.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_conta_alheia_nao_escolhe_no() {
    const TOK_ANA_SVC: &str = "tok-d5-ana-svc-0123456789abcdef";
    let amb = subir_com(|cfg| {
        cfg.distribuicao.ligada = true;
        cfg.token.push(Token {
            resumo: format!("sha256:{}", util::sha256_hex(TOK_ANA_SVC.as_bytes())),
            pessoa: ANA.to_owned(),
            nome: "ana-svc".to_owned(),
            papel: Papel::Usuario,
            tipo_ator: TipoAtor::Servico,
            escopos: Vec::new(),
        });
    })
    .await;
    let log_a = ligar_no(&amb, "no-a", estado(0, 10)).await;
    let log_b = ligar_no(&amb, "no-b", estado(0, 10)).await;
    // Nó compartilhado do `bob` em que `ana` é autorizada e aceita redistribuição: a conta
    // pessoal do `bob` está pronta nele (`trg_ag_perfis_isolamento` exige nó do dono da conta).
    let log_s = ligar_no_de(&amb, "no-s", "bob", &[ANA], estado(0, 10), None).await;
    ligar_area(&amb, "no-a").await;
    ligar_area(&amb, "no-b").await;
    let raiz = amb.raiz_trabalho.to_string_lossy().into_owned();
    ligar_area_por(&amb, "no-s", "trabalho", &raiz, "bob").await;
    let agora = util::agora_unix();
    sqlx::query(
        "INSERT INTO distribuicao_preferencias \
         (pessoa, area_id, modo, no_fixo, no_casa, incluir_autorizados, atualizado_em) \
         VALUES (?1, 'trabalho', 'auto', NULL, NULL, 1, ?2)",
    )
    .bind(ANA)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    let hash_bob = util::sha256_hex(b"teste.conta\0d5-bob");
    sqlx::query(
        "INSERT INTO agentes_contas \
         (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
          estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
          risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
          identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
          criada_em, conectada_em, atualizada_em) \
         VALUES ('ct_bob_d5', 'pessoal', 'bob', 'claude', 'login_assinatura', 'Bob D5', 'dono', \
                 'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'b•••@exemplo.com', 'bob', \
                 'titular_reauth', ?1, 'etag-12345678', ?2, ?2, ?2)",
    )
    .bind(&hash_bob)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agentes_contas_perfis \
         (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
         VALUES ('ct_bob_d5', 'no-s', 'p-bob-s', 'importado_pasta', 'pronto', 'bob', ?1, ?1)",
    )
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();

    // Credencial de serviço com `conta_id` ou `perfil`: recusada antes de decidir.
    let cab_svc = vec![bearer(TOK_ANA_SVC), origem(), acao()];
    for corpo in [
        json!({"area": "trabalho", "agente": "claude", "conta_id": "ct_bob_d5"}),
        json!({"area": "trabalho", "agente": "claude", "perfil": "p-bob-s"}),
    ] {
        let r = pedir(
            amb.porta,
            "POST",
            "/api/v1/sessoes",
            &cab_svc,
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(
            r.status,
            403,
            "{corpo}: {}",
            String::from_utf8_lossy(&r.corpo)
        );
        assert_eq!(r.json()["erro"]["codigo"], "conta.escolha_so_pessoa");
    }
    let total_dec: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM distribuicao_decisoes")
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(total_dec, 0, "serviço recusado antes de decidir");

    let mut codigos = Vec::new();
    for corpo in [
        json!({"area": "trabalho", "agente": "claude", "conta_id": "ct_bob_d5"}),
        json!({"area": "trabalho", "agente": "claude", "conta_id": "ct_nao_existe"}),
        json!({"area": "trabalho", "agente": "claude", "perfil": "p-bob-s"}),
    ] {
        let r = abrir_sem_no(&amb, None, corpo.clone()).await;
        assert_eq!(
            r.status,
            409,
            "{corpo}: {}",
            String::from_utf8_lossy(&r.corpo)
        );
        codigos.push(r.json()["erro"]["codigo"].clone());
    }
    assert!(
        codigos.iter().all(|c| c == "distribuicao.sem_no"),
        "{codigos:?}"
    );
    assert_eq!(
        (aberturas(&log_a), aberturas(&log_b), aberturas(&log_s)),
        (0, 0, 0),
        "nenhum nó escolhido pela conta alheia"
    );
    let escolhidos: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM distribuicao_decisoes WHERE no_escolhido IS NOT NULL",
    )
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(escolhidos, 0);

    // Mesmo `perfil_nome` em dois nós com provedores diferentes (`codex` em `no-a`, `claude` em
    // `no-b`): pedindo `claude` + `p-dup`, `no-a` é descartado e `no-b` abre.
    let hash_a = util::sha256_hex(b"teste.conta\0d5-ana-codex");
    let hash_b = util::sha256_hex(b"teste.conta\0d5-ana-claude");
    for (cid, prov, apelido, hash, no) in [
        ("ct_ana_codex", "codex", "Ana Codex", &hash_a, "no-a"),
        ("ct_ana_claude", "claude", "Ana Claude", &hash_b, "no-b"),
    ] {
        sqlx::query(
            "INSERT INTO agentes_contas \
             (conta_id, escopo_conta, dono_pessoa, provedor, tipo, apelido, quem_usa, \
              estado_tecnico, pausada, estado_conta, motivo_estado, ciclo, \
              risco_aceito_por, risco_aceito_em, risco_aviso_versao, \
              identificacao_mascarada, criada_por, desafio_tipo, desafio_hash, etag, \
              criada_em, conectada_em, atualizada_em) \
             VALUES (?1, 'pessoal', 'ana', ?2, 'login_assinatura', ?3, 'dono', \
                     'ativa', 0, 'ativa', '', 'vigente', NULL, NULL, '', 'a•••@exemplo.com', 'ana', \
                     'titular_reauth', ?4, 'etag-12345678', ?5, ?5, ?5)",
        )
        .bind(cid)
        .bind(prov)
        .bind(apelido)
        .bind(hash)
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agentes_contas_perfis \
             (conta_id, no_id, perfil_nome, origem, estado_local, conduzido_por, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'p-dup', 'importado_pasta', 'pronto', 'ana', ?3, ?3)",
        )
        .bind(cid)
        .bind(no)
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    }
    let r = abrir_sem_no(
        &amb,
        None,
        json!({"area": "trabalho", "agente": "claude", "perfil": "p-dup"}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.json()["sessao"], "s-no-b-1");
    assert_eq!((aberturas(&log_a), aberturas(&log_b)), (0, 1));
}

/// Achados 3 e 7: a pasta que já está na raiz da área no nó `no-b` vai para `no-b` mesmo com a
/// casa `no-a` livre (para conta restrita, `no-a` recusaria com 403), e chega ao nó como pedida.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_pasta_na_raiz_do_no_abre_la() {
    let amb = subir_com(|cfg| cfg.distribuicao.ligada = true).await;
    let log_a = ligar_no(&amb, "no-a", estado(0, 10)).await;
    let log_b = ligar_no(&amb, "no-b", estado(0, 10)).await;
    ligar_area(&amb, "no-a").await;
    ligar_area_com(&amb, "no-b", "trabalho", "/srv/nob/trabalho").await;
    casa(&amb, "no-a").await;
    let corpo = json!({"area": "trabalho", "pasta": "/srv/nob/trabalho/sub"});
    let r = abrir_sem_no(&amb, None, corpo).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(aberturas(&log_a), 0);
    let d = dados_abertos(&log_b);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["pasta"], "/srv/nob/trabalho/sub");

    // Fora da raiz no nó (e fora da área no servidor): a conta restrita continua recusada.
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/sessoes",
        &cab(None),
        Some(&json!({"no": "no-b", "area": "trabalho", "pasta": "/srv/nob/outra"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(dados_abertos(&log_b).len(), 1);
}

/// Achado 7: caminho Windows só vai a nó Windows (o nó Linux livre não serve para ele).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_rota_pasta_windows_so_em_no_windows() {
    let amb = subir_com(|cfg| cfg.distribuicao.ligada = true).await;
    let log_a = ligar_no(&amb, "no-a", estado(4, 4)).await;
    let log_b = ligar_no(&amb, "no-b", estado(0, 10)).await;
    let log_c = ligar_no(&amb, "no-c", estado(0, 10)).await;
    ligar_area(&amb, "no-a").await;
    ligar_area_com(&amb, "no-b", "trabalho", "/srv/nob/trabalho").await;
    ligar_area_com(&amb, "no-c", "trabalho", "C:\\areas\\trabalho").await;
    casa(&amb, "no-a").await;
    let corpo = json!({"area": "trabalho", "pasta": "C:\\Projetos\\app"});
    let r = abrir_sem_no(&amb, None, corpo).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!((aberturas(&log_a), aberturas(&log_b)), (0, 0));
    let d = dados_abertos(&log_c);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["pasta"], "C:\\Projetos\\app");
}

/// Caso #108307 (outro lado): pedido manual da Caixa (`origem = "pessoa"`) e resposta de dúvida
/// (`origem = "duvida"`) seguem podendo ser redistribuídos para outro nó livre quando a casa está
/// saturada, enquanto rotina (`origem = "rotina"`) continua presa na casa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn d5_caixa_manual_e_resposta_de_duvida_continuam_distribuidas_quando_casa_satura() {
    let amb = subir_com(|cfg| cfg.distribuicao.ligada = true).await;
    let log_a = ligar_no(&amb, "no-a", estado(4, 4)).await;
    let log_b = ligar_no(&amb, "no-b", estado(0, 10)).await;
    ligar_area(&amb, "no-a").await;
    ligar_area(&amb, "no-b").await;
    casa(&amb, "no-a").await;

    let r_pessoa = abrir_sem_no(
        &amb,
        None,
        json!({"area": "trabalho", "primeiro_pedido": {"texto": "pedido manual", "origem": "pessoa"}}),
    )
    .await;
    assert_eq!(
        r_pessoa.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_pessoa.corpo)
    );
    assert_eq!(r_pessoa.json()["sessao"], "s-no-b-1");

    let r_duvida = abrir_sem_no(
        &amb,
        None,
        json!({"area": "trabalho", "primeiro_pedido": {"texto": "resposta da duvida", "origem": "duvida"}}),
    )
    .await;
    assert_eq!(
        r_duvida.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_duvida.corpo)
    );
    assert_eq!(r_duvida.json()["sessao"], "s-no-b-2");
    assert_eq!((aberturas(&log_a), aberturas(&log_b)), (0, 2));

    let r_rotina = abrir_sem_no(
        &amb,
        None,
        json!({"area": "trabalho", "primeiro_pedido": {"texto": "rodada de rotina", "origem": "rotina"}}),
    )
    .await;
    assert_eq!(
        r_rotina.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_rotina.corpo)
    );
    assert_eq!(r_rotina.json()["sessao"], "s-no-a-1");
    assert_eq!((aberturas(&log_a), aberturas(&log_b)), (1, 2));
}
