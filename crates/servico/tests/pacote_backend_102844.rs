//! Testes de integração do pacote completo CorpPane Backend (#102844):
//! - Item 1: auto-leitura de avisos resolvidos (`duvida-*`, `concluida-*`, `duvida-fora`);
//! - Item 2: `POST /api/orq/conversas/concluir-lote` (`legadas`, `zumbis_sem_pendencia`, `ids`,
//!   `dry_run`, proteções de `rodando`/dúvida/entrega/agendado, `so_apps` 403, auditoria);
//! - Item 5: ausência de starvation em `cobrar_esperas()` (>100 trocas antigas/fechadas/legadas/com
//!   `sinoEm`) e limpeza em `retirar_sinos_de_espera()`;
//! - Item 7: `HostRiscoReal` real no `NucleoDominio` (despacho cross-model, fila em limite de
//!   concorrência + dreno `FilaTrocaDados::Revisao` e devolução de `ajustes` ao autor).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use i2_comum::{Ambiente, TOK_ANA, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir_com};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::c6::avisos::GravidadeAviso;
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::NovoAvisoC6;
use nucleo_equipe::trocas::{
    ConversaAberta, DespachanteConversas, FutAbrir, FutEnviar, PedidoAbrirConversa,
    PedidoEnviarConversa,
};
use nucleo_fundacao::Recusa;
use nucleo_subir::risco::{AchadoEntrada, AchadoEstruturado, EntradaRevisarChat, GravidadeAchado};
use serde_json::json;
use servico::nucleo::estado::{ConfigNucleoDominio, NucleoDominio};

fn idem() -> (&'static str, String) {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    (
        "Idempotency-Key",
        format!("p102844-idem-{n:08}-{}", servico::i2_comum::agora_ms()),
    )
}

async fn garantir_ana_auth_contas(amb: &Ambiente) {
    let hash = servico::sessao_web::derivar(i2_comum::SENHA).expect("derivar senha");
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', 'ana@exemplo.invalid', 'Ana', 'usuario', 'completo', 'ativa', 'local', ?1, ?2, ?2)",
    )
    .bind(&hash)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("semear ana em auth_contas");
}

fn email_de(amb: &Ambiente, conta: &str) -> String {
    amb.nucleo
        .areas_srv
        .resolver_identidade_sync(conta)
        .expect("resolver identidade")
        .email
}

async fn emitir_aviso_sistema(
    amb: &Ambiente,
    pessoa: &str,
    origem_id: &str,
    gravidade: GravidadeAviso,
) {
    let req = NovoAvisoC6 {
        destinatario: pessoa.to_owned(),
        area_id: None,
        origem_tipo: "sistema".to_owned(),
        origem_id: origem_id.to_owned(),
        categoria_push: "aviso".to_owned(),
        gravidade,
        chave_dedupe: origem_id.to_owned(),
        titulo: format!("Aviso {origem_id}"),
        detalhe: String::new(),
        rota_destino: Some("/#duvidas".to_owned()),
        silencioso: false,
        origem_taxa: None,
        agora_s: servico::util::agora_unix(),
    };
    amb.nucleo
        .c6
        .emitir_aviso(&req, &RedatorSegredos::novo())
        .await
        .expect("emitir aviso");
}

#[tokio::test]
async fn item1_auto_leitura_avisos_duvida_fora_e_conclusoes() {
    let amb = subir_com(|_| {}).await;
    garantir_ana_auth_contas(&amb).await;
    let email = email_de(&amb, "ana");
    let pool = amb.nucleo.pool_nucleo();
    let t = servico::nucleo::agora_ms();

    // Cria 3 conversas com sessão para Ana.
    let mut convs = Vec::new();
    for i in 1..=3 {
        let cid: i64 = sqlx::query_scalar(
            "INSERT INTO conversas \
             (email, titulo, estado, situacao, situacao_de, orquestrada, area_trabalho, sessao, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'ativa', 'trabalhando', 'agente', 1, 'trabalho', ?3, ?4, ?4) \
             RETURNING id",
        )
        .bind(&email)
        .bind(format!("Conv {i}"))
        .bind(format!("sess-i1-{i}"))
        .bind(t)
        .fetch_one(pool)
        .await
        .unwrap();
        convs.push(cid);
    }

    // Cria 3 dúvidas abertas (d1 respondida via /api/v1/por-ti, d2 descartada via /api/orq, d3 duvida-fora).
    let mut duvs = Vec::new();
    for i in 1..=3 {
        let did: i64 = sqlx::query_scalar(
            "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, estado, criado_em) \
             VALUES (?1, ?2, 'Prosseguir?', '[\"Sim\",\"Nao\"]', ?3, 'aberta', ?4) RETURNING id",
        )
        .bind(&email)
        .bind(convs[0])
        .bind(format!("Duvida {i}"))
        .bind(t)
        .fetch_one(pool)
        .await
        .unwrap();
        duvs.push(did);
    }

    // Emite 6 avisos correspondentes (3 duvida-*, 3 concluida-*).
    for &did in &duvs {
        emitir_aviso_sistema(
            &amb,
            "ana",
            &format!("duvida-{did}"),
            GravidadeAviso::Atencao,
        )
        .await;
    }
    for &cid in &convs {
        emitir_aviso_sistema(
            &amb,
            "ana",
            &format!("concluida-{cid}-{t}"),
            GravidadeAviso::Info,
        )
        .await;
    }

    let c0 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c0.nao_lidos_total, 6);

    // 1a) Responder d1 pelo `/api/v1/por-ti/duvidas/{id}/responder` marca `duvida-<d1>` como lido.
    let lista = pedir(
        amb.porta,
        "GET",
        "/api/v1/por-ti/duvidas",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(lista.status, 200);
    let resumo_d1 = lista.json()["duvidas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"].as_str() == Some(&duvs[0].to_string()))
        .expect("d1 na lista")["resumo"]
        .as_str()
        .unwrap()
        .to_owned();

    let resp_d1 = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/por-ti/duvidas/{}/responder", duvs[0]),
        &[bearer(TOK_ANA), origem(), acao(), idem()],
        Some(
            &json!({
                "opcao": "Sim",
                "resumo": resumo_d1,
                "origem_entrada": "app"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(
        resp_d1.status,
        200,
        "{}",
        String::from_utf8_lossy(&resp_d1.corpo)
    );
    let c1 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c1.nao_lidos_total, 5);

    // 1b) Descartar d2 pelo `/api/orq/duvidas/{id}/descartar` marca `duvida-<d2>` como lido.
    let desc_d2 = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/duvidas/{}/descartar", duvs[1]),
        &[bearer(TOK_ANA), origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(desc_d2.status, 200);
    let c2 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c2.nao_lidos_total, 4);

    // 1c) `duvida-fora` (rotina descartou d3 fora da lista): `retirar_sinos_de_espera` marca como lido.
    sqlx::query("UPDATE duvidas SET estado = 'descartada', motivo = 'fora' WHERE id = ?1")
        .bind(duvs[2])
        .execute(pool)
        .await
        .unwrap();
    servico::nucleo::situacao::retirar_sinos_de_espera(&amb.nucleo).await;
    let c3 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c3.nao_lidos_total, 3);

    // 1d) Concluir c1 pelo `/api/orq/conversas/{id}/concluir` marca `concluida-<c1>-*` como lido.
    let conc_c1 = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/conversas/{}/concluir", convs[0]),
        &[bearer(TOK_ANA), origem()],
        Some("{}"),
    )
    .await;
    assert_eq!(conc_c1.status, 200);
    let c4 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c4.nao_lidos_total, 2);

    // 1e) `conferir-todas` em c2 marca `concluida-<c2>-*` como lido.
    let conf_c2 = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/conferir-todas",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "ids": [convs[1]] }).to_string()),
    )
    .await;
    assert_eq!(conf_c2.status, 200);
    let c5 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c5.nao_lidos_total, 1);

    // 1f) `mudar` com `visto: true` em c3 marca `concluida-<c3>-*` como lido.
    let mudar_c3 = pedir(
        amb.porta,
        "POST",
        &format!("/api/orq/conversas/{}/mudar", convs[2]),
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "concluir": false, "visto": true }).to_string()),
    )
    .await;
    assert_eq!(mudar_c3.status, 200);
    let c6 = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(c6.nao_lidos_total, 0);
}

#[tokio::test]
async fn item2_concluir_lote_modos_protecoes_auditoria_e_avisos() {
    let amb = subir_com(|_| {}).await;
    garantir_ana_auth_contas(&amb).await;
    let email = email_de(&amb, "ana");
    let pool = amb.nucleo.pool_nucleo();
    let t = servico::nucleo::agora_ms();
    let t_velho = t - 30 * 3_600_000;

    // Semeia conta `soapps` com `so_apps` e confirma bloqueio 403 C6-04 + serviço 403.
    let r_soapps = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_SO_APPS), origem()],
        Some(&json!({ "modo": "legadas", "dry_run": true }).to_string()),
    )
    .await;
    assert_eq!(
        r_soapps.status,
        403,
        "{}",
        String::from_utf8_lossy(&r_soapps.corpo)
    );

    let r_svc = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_SVC), origem()],
        Some(&json!({ "modo": "legadas", "dry_run": true }).to_string()),
    )
    .await;
    assert_eq!(r_svc.status, 403);

    // Validações de entrada (modo inválido e ids vazio).
    let r_bad_modo = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "modo": "invalido" }).to_string()),
    )
    .await;
    assert_eq!(r_bad_modo.status, 400);

    let r_bad_ids = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "modo": "ids", "ids": [] }).to_string()),
    )
    .await;
    assert_eq!(r_bad_ids.status, 400);

    // Semeia conversas:
    // - 500: legada elegível (id < 10000, rodando=0, com escopo e troca entregue)
    // - 501: legada RODANDO (protegida)
    // - 502: legada com dúvida aberta (protegida)
    // - 503: legada com entrega pronta (protegida)
    // - 20001: zumbi >24h sem pendência (com sessão no núcleo)
    // - 20002: zumbi >24h com agendado futuro (protegida em zumbis_sem_pendencia)
    // - 20003: recente (<24h) com sessão no núcleo (só elegível em modo "ids")
    for (id, titulo, rodando, ult_ativ, sessao) in [
        (500i64, "Legada limpa", 0i64, t_velho, "sess-leg-500"),
        (501, "Legada rodando", 1, t_velho, "sess-leg-501"),
        (502, "Legada com duvida", 0, t_velho, "sess-leg-502"),
        (503, "Legada com entrega", 0, t_velho, "sess-leg-503"),
        (504, "Legada agendada", 0, t_velho, "sess-leg-504"),
        (20_001, "Zumbi limpa", 0, t_velho, "sess-nv-20001"),
        (20_002, "Zumbi agendada", 0, t_velho, "sess-nv-20002"),
        (20_003, "Recente limpa", 0, t - 60_000, "sess-nv-20003"),
    ] {
        sqlx::query(
            "INSERT INTO conversas \
             (id, email, titulo, estado, situacao, situacao_de, orquestrada, rodando, \
              area_trabalho, sessao, escopo, ultima_atividade, criado_em, atualizado_em) \
             VALUES (?1, ?2, ?3, 'ativa', 'trabalhando', 'agente', 1, ?4, 'trabalho', ?5, \
                     '{\"arquivos\":[\"a.rs\"]}', ?6, ?6, ?6)",
        )
        .bind(id)
        .bind(&email)
        .bind(titulo)
        .bind(rodando)
        .bind(sessao)
        .bind(ult_ativ)
        .execute(pool)
        .await
        .unwrap();
    }
    for sessao in ["sess-nv-20001", "sess-nv-20002", "sess-nv-20003"] {
        sqlx::query(
            "INSERT INTO servico_sessoes (sessao_id, no_id, dono_sessao, area_id, estado, dados_json, atualizado_em) \
             VALUES (?1, 'no-1', 'ana', 'trabalho', 'aberta', '{}', ?2)",
        )
        .bind(sessao)
        .bind(t)
        .execute(pool)
        .await
        .unwrap();
    }

    sqlx::query(
        "INSERT INTO duvidas (email, conversa_id, pergunta, opcoes, titulo, estado, criado_em) \
         VALUES (?1, 502, 'Aprova?', '[]', 'Duv', 'aberta', ?2)",
    )
    .bind(&email)
    .bind(t)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO entregas (email, conversa_id, produto, repo, branch, sha, muda, alvo, estado, criado_em, atualizado_em) \
         VALUES (?1, 503, 'corppane', 'projetos/orquestrador-nucleo', 'fix/a', 'abcdef1234', 'x', 'vps', 'pronta', ?2, ?2)",
    )
    .bind(&email)
    .bind(t)
    .execute(pool)
    .await
    .unwrap();

    for cid_ag in [504i64, 20_002] {
        sqlx::query(
            "INSERT INTO agendados (email, conversa_id, texto, quando, estado, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'Lembrete', ?3, 'agendado', ?4, ?4)",
        )
        .bind(&email)
        .bind(cid_ag)
        .bind(t + 3_600_000)
        .bind(t)
        .execute(pool)
        .await
        .unwrap();
    }

    let troca_legada_id: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, criado_em, atualizado_em) \
         VALUES (?1, 'consulta', 500, 1, 20003, 'antiga', 'oi', 'entregue', ?2, ?2) RETURNING id",
    )
    .bind(&email)
    .bind(t_velho)
    .fetch_one(pool)
    .await
    .unwrap();

    emitir_aviso_sistema(&amb, "ana", "concluida-500-1", GravidadeAviso::Info).await;
    emitir_aviso_sistema(
        &amb,
        "ana",
        &format!("espera-troca-{troca_legada_id}"),
        GravidadeAviso::Atencao,
    )
    .await;

    // 2a) Dry-run de "legadas": devolve exatamente [500] sem mutar.
    let dry = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "modo": "legadas", "dry_run": true }).to_string()),
    )
    .await;
    assert_eq!(dry.status, 200, "{}", String::from_utf8_lossy(&dry.corpo));
    let j_dry = dry.json();
    assert_eq!(j_dry["ok"], json!(true));
    assert_eq!(j_dry["dry_run"], json!(true));
    assert_eq!(j_dry["total"], json!(1));
    assert_eq!(j_dry["concluidas"], json!(0));
    assert_eq!(j_dry["ids"], json!([500]));
    assert_eq!(j_dry["amostra"][0]["id"], json!(500));

    let sit_500_antes: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = 500")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(sit_500_antes, "trabalhando");

    // 2b) Execução de "legadas": conclui 500, limpa escopo, encerra troca e marca avisos como lidos.
    let exec_leg = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "modo": "legadas", "dry_run": false }).to_string()),
    )
    .await;
    assert_eq!(
        exec_leg.status,
        200,
        "{}",
        String::from_utf8_lossy(&exec_leg.corpo)
    );
    let j_leg = exec_leg.json();
    assert_eq!(j_leg["dry_run"], json!(false));
    assert_eq!(j_leg["total"], json!(1));
    assert_eq!(j_leg["concluidas"], json!(1));
    assert_eq!(j_leg["ids"], json!([500]));

    let (sit_500, de_500, esc_500): (String, String, String) =
        sqlx::query_as("SELECT situacao, situacao_de, escopo FROM conversas WHERE id = 500")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(sit_500, "concluida");
    assert_eq!(de_500, "pessoa");
    assert_eq!(esc_500, "");

    let est_troca: String = sqlx::query_scalar("SELECT estado FROM trocas WHERE id = ?1")
        .bind(troca_legada_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est_troca, "bloqueada");

    // Nenhum aviso novo foi emitido e os 2 anteriores foram marcados como lidos.
    let cont = amb.nucleo.c6.obter_contadores_avisos("ana").await.unwrap();
    assert_eq!(cont.nao_lidos_total, 0);

    // Auditoria registrada em eventos.db::registro.
    let audit_qtd: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM registro WHERE email = ?1 AND acao = 'conversas.concluir_lote' AND alvo = 'legadas'",
    )
    .bind(&email)
    .fetch_one(amb.nucleo.pool_eventos())
    .await
    .unwrap();
    assert_eq!(audit_qtd, 1);

    // 2c) "zumbis_sem_pendencia": conclui apenas 20001 (não 20002 agendada nem 20003 recente).
    let exec_z = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "modo": "zumbis_sem_pendencia" }).to_string()),
    )
    .await;
    assert_eq!(exec_z.status, 200);
    assert_eq!(exec_z.json()["ids"], json!([20_001]));
    assert_eq!(exec_z.json()["concluidas"], json!(1));

    // 2d) "ids": tenta concluir [20003, 501, 502, 503] -> só 20003 é elegível (protegidas intactas).
    let exec_ids = pedir(
        amb.porta,
        "POST",
        "/api/orq/conversas/concluir-lote",
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "modo": "ids", "ids": [20_003, 501, 502, 503] }).to_string()),
    )
    .await;
    assert_eq!(exec_ids.status, 200);
    assert_eq!(exec_ids.json()["ids"], json!([20_003]));
    assert_eq!(exec_ids.json()["concluidas"], json!(1));

    for protegida in [501i64, 502, 503, 504, 20_002] {
        let sit: String = sqlx::query_scalar("SELECT situacao FROM conversas WHERE id = ?1")
            .bind(protegida)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(
            sit, "trabalhando",
            "conversa protegida #{protegida} foi alterada"
        );
    }
}

/// Despachante de captura em memória para testar `cobrar_esperas` e `HostRiscoReal`.
struct DespachanteCaptura {
    aberturas: Mutex<Vec<PedidoAbrirConversa>>,
    envios: Mutex<Vec<PedidoEnviarConversa>>,
    simular_limite_filhas: AtomicBool,
    seq: AtomicU64,
}

impl DespachanteCaptura {
    fn novo() -> Self {
        Self {
            aberturas: Mutex::new(Vec::new()),
            envios: Mutex::new(Vec::new()),
            simular_limite_filhas: AtomicBool::new(false),
            seq: AtomicU64::new(1),
        }
    }
}

impl DespachanteConversas for DespachanteCaptura {
    fn disponivel(&self) -> bool {
        true
    }

    fn abrir_conversa<'a>(&'a self, req: PedidoAbrirConversa) -> FutAbrir<'a> {
        Box::pin(async move {
            if self.simular_limite_filhas.load(Ordering::Acquire) {
                return Err(Recusa::conflito(
                    "Já há conversas abertas por agente trabalhando agora (limite_filhas).",
                ));
            }
            let n = self.seq.fetch_add(1, Ordering::Relaxed);
            let agente = req.agente.clone();
            let modelo = req.modelo.clone();
            let cwd = req.cwd.clone();
            let titulo = req.titulo.clone();
            self.aberturas.lock().unwrap().push(req);
            Ok(ConversaAberta {
                agente,
                sessao: format!("sess-cap-{n}"),
                titulo,
                cwd,
                modelo,
            })
        })
    }

    fn enviar_conversa<'a>(&'a self, req: PedidoEnviarConversa) -> FutEnviar<'a> {
        Box::pin(async move {
            self.envios.lock().unwrap().push(req);
            Ok("agora".to_owned())
        })
    }
}

async fn abrir_nucleo_com_desp(
    desp: Arc<DespachanteCaptura>,
) -> (tempfile::TempDir, Arc<NucleoDominio>) {
    let dir = tempfile::tempdir().unwrap();
    let dados = dir.path().join("dados");
    let trabalho = dados.join("areas").join("trabalho");
    std::fs::create_dir_all(&trabalho).unwrap();
    let mut cfg = ConfigNucleoDominio::padrao(dados);
    cfg.despachante_equipe = Some(desp as Arc<dyn DespachanteConversas>);
    let nucleo = NucleoDominio::abrir(cfg)
        .await
        .expect("abrir NucleoDominio");
    (dir, nucleo)
}

#[tokio::test]
async fn item5_cobrar_esperas_nao_sofre_starvation_por_trocas_antigas_ou_fechadas() {
    let desp = Arc::new(DespachanteCaptura::novo());
    let (_dir, nucleo) = abrir_nucleo_com_desp(Arc::clone(&desp)).await;
    let pool = nucleo.pool_nucleo();
    let email = "ana@teste.local";
    let agora = servico::nucleo::agora_ms();

    // Semeia 2 conversas legadas (id 500/501, sem servico_sessoes), 1 origem concluída (10500),
    // 2 conversas vivas atuais (10600/10601), 1 filha que parou (10602) e 1 filha concluída sem
    // responder (10603).
    for (id, sit, sess) in [
        (500i64, "trabalhando", "sess-leg-500"),
        (501, "trabalhando", "sess-leg-501"),
        (10_500, "concluida", "sess-conc-10500"),
        (10_600, "trabalhando", "sess-viva-10600"),
        (10_601, "trabalhando", "sess-viva-10601"),
        (10_602, "parou", "sess-parou-10602"),
        (10_603, "concluida", "sess-conc-10603"),
    ] {
        sqlx::query(
            "INSERT INTO conversas \
             (id, email, agente, sessao, titulo, estado, situacao, orquestrada, rodando, \
              area_trabalho, criado_em, atualizado_em) \
             VALUES (?1, ?2, 'claude', ?3, 'Conv', 'ativa', ?4, 1, 0, 'trabalho', ?5, ?5)",
        )
        .bind(id)
        .bind(email)
        .bind(sess)
        .bind(sit)
        .bind(agora - 3_600_000)
        .execute(pool)
        .await
        .unwrap();
    }

    // Insere 120 trocas bloqueadoras ANTES da troca nova (mais que LOTE_ESPERAS = 100):
    // - 30 trocas legadas (500 -> 501)
    // - 30 trocas cuja origem já concluiu (10500 -> 10601)
    // - 40 trocas com mais de 24 h (25 h) para destino `parou` (ignoradas pela idade, não pela situação)
    // - 20 trocas em conversas vivas que já emitiram `sinoEm`
    let vencido = agora - 30 * 60_000;
    let velho_25h = agora - 25 * 3_600_000;
    for _ in 0..30 {
        sqlx::query(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
              assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
             VALUES (?1, 'consulta', 500, 1, 501, 'legada', 'm', 'entregue', '', ?2, ?2)",
        )
        .bind(email)
        .bind(vencido)
        .execute(pool)
        .await
        .unwrap();
    }
    for _ in 0..30 {
        sqlx::query(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
              assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
             VALUES (?1, 'repasse', 10500, 1, 10601, 'origem_fechada', 'm', 'entregue', '', ?2, ?2)",
        )
        .bind(email)
        .bind(vencido)
        .execute(pool)
        .await
        .unwrap();
    }
    for _ in 0..40 {
        sqlx::query(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
              assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
             VALUES (?1, 'consulta', 10600, 1, 10602, 'antiga25h', 'm', 'entregue', '', ?2, ?2)",
        )
        .bind(email)
        .bind(velho_25h)
        .execute(pool)
        .await
        .unwrap();
    }
    for _ in 0..20 {
        sqlx::query(
            "INSERT INTO trocas \
             (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
              assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
             VALUES (?1, 'consulta', 10600, 1, 10601, 'ja_com_sino', 'm', 'entregue', \
                     '{\"cobranca\":{\"vencidaEm\":1,\"lembrete\":true,\"estadoDestino\":\"ociosa\",\"sinoEm\":2}}', ?2, ?2)",
        )
        .bind(email)
        .bind(vencido)
        .execute(pool)
        .await
        .unwrap();
    }

    // Por último (ids maiores que os 120 acima), insere:
    // - 1 troca recente vencida entre 10600 -> 10601 (destino ocioso)
    // - 1 troca recente vencida entre 10600 -> 10602 (destino `parou`: sem lembrete, com SEM RESPOSTA e sino 20 min depois)
    // - 1 troca recente vencida entre 10600 -> 10603 (destino `concluida` sem responder: lembrete + SEM RESPOSTA)
    let troca_viva_id: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'repasse', 10600, 1, 10601, 'Frente ativa', 'faz ai', 'entregue', '', ?2, ?2) \
         RETURNING id",
    )
    .bind(email)
    .bind(vencido)
    .fetch_one(pool)
    .await
    .unwrap();
    let troca_parou_id: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', 10600, 1, 10602, 'Filha parou', 'faz ai', 'entregue', '', ?2, ?2) \
         RETURNING id",
    )
    .bind(email)
    .bind(vencido)
    .fetch_one(pool)
    .await
    .unwrap();
    let troca_conc_id: i64 = sqlx::query_scalar(
        "INSERT INTO trocas \
         (email, tipo, origem_conversa_id, destino_funcionario_id, destino_conversa_id, \
          assunto, mensagem, estado, fila_dados, criado_em, atualizado_em) \
         VALUES (?1, 'subchat', 10600, 1, 10603, 'Filha concluiu', 'faz ai', 'entregue', '', ?2, ?2) \
         RETURNING id",
    )
    .bind(email)
    .bind(vencido)
    .fetch_one(pool)
    .await
    .unwrap();

    let res = nucleo.equipe.cobrar_esperas(agora).await.unwrap();
    assert_eq!(
        (
            res.vencidas,
            res.lembretes,
            res.sem_resposta,
            res.sinos.len()
        ),
        (3, 2, 3, 0),
        "trocas ativas (#{troca_viva_id}, #{troca_parou_id}, #{troca_conc_id}) não podem sofrer starvation nem calar destino parou/concluida: {res:?}"
    );
    {
        let envios = desp.envios.lock().unwrap();
        assert_eq!(envios.len(), 5);
        assert!(
            envios.iter().all(|e| e.conversa_id != 10_602),
            "destino `parou` não recebe lembrete"
        );
        let sem_parou = envios
            .iter()
            .find(|e| {
                e.conversa_id == 10_600 && e.texto.contains(&format!("troca #{troca_parou_id}"))
            })
            .expect("mãe deve receber SEM RESPOSTA da filha `parou`");
        assert_eq!(
            sem_parou.de.as_ref().and_then(|d| d.estado.as_deref()),
            Some("parado")
        );
        assert!(
            envios.iter().any(|e| {
                e.conversa_id == 10_603 && e.texto.contains(&format!("troca #{troca_conc_id}"))
            }),
            "filha `concluida` sem responder deve receber 1 lembrete"
        );
    }

    // 20 min depois: os 3 sinos saem (incluindo o da filha `parou`), nenhum para as >24 h.
    let res_sino = nucleo
        .equipe
        .cobrar_esperas(agora + 21 * 60_000)
        .await
        .unwrap();
    assert_eq!(res_sino.sinos.len(), 3, "{res_sino:?}");
    let sino_parou = res_sino
        .sinos
        .iter()
        .find(|s| s.troca == troca_parou_id)
        .expect("sino da filha `parou` deve sair 20 min depois");
    assert_eq!(sino_parou.estado_destino, "parado");
}

#[tokio::test]
async fn item7_host_risco_real_despacha_revisao_enfileira_e_devolve_ajustes() {
    let desp = Arc::new(DespachanteCaptura::novo());
    let (_dir, nucleo) = abrir_nucleo_com_desp(Arc::clone(&desp)).await;
    let pool = nucleo.pool_nucleo();
    let email = "ana@teste.local";
    let agora = servico::nucleo::agora_ms();

    // Semeia conta + pessoa + startup + autor + revisor cross-model.
    let hash = servico::sessao_web::derivar(i2_comum::SENHA).expect("derivar senha");
    let agora_s = servico::util::agora_unix();
    sqlx::query(
        "INSERT OR IGNORE INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, criado_em, atualizado_em) \
         VALUES ('ana', ?1, 'Ana', 'administrador', 'completo', 'ativa', 'local', ?2, ?3, ?3)",
    )
    .bind(email)
    .bind(&hash)
    .bind(agora_s)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT OR IGNORE INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES (?1, 'Ana', 'ana', ?2, ?2)",
    )
    .bind(email)
    .bind(agora)
    .execute(pool)
    .await
    .unwrap();

    let func_rev: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios \
         (slug, nome, especialidade, papel, harness, modelo, ativo, criado_em, atualizado_em) \
         VALUES ('rev-codigo', 'Revisor', 'revisao_cross', 'revisor', 'codex', 'gpt-5', 1, ?1, ?1) \
         RETURNING id",
    )
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();
    let func_autor: i64 = sqlx::query_scalar(
        "INSERT INTO funcionarios \
         (slug, nome, especialidade, papel, revisor_id, ativo, criado_em, atualizado_em) \
         VALUES ('dev-autor', 'Dev Autor', 'codigo', 'especialista', ?1, 1, ?2, ?2) RETURNING id",
    )
    .bind(func_rev)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    let conv_autor: i64 = sqlx::query_scalar(
        "INSERT INTO conversas \
         (email, agente, sessao, titulo, area, area_trabalho, estado, orquestrada, cwd, \
          situacao, funcionario_id, modelo_atual, criado_em, atualizado_em) \
         VALUES (?1, 'claude', 'sess-autor-1', 'Autor', 'dev/autor', 'trabalho', 'ativa', 1, '/tmp', \
                 'esperando', ?2, 'claude-opus-5-6', ?3, ?3) RETURNING id",
    )
    .bind(email)
    .bind(func_autor)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    let ent1: i64 = sqlx::query_scalar(
        "INSERT INTO entregas \
         (email, conversa_id, produto, repo, branch, sha, muda, alvo, estado, revisao_estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'corppane', 'projetos/orquestrador-nucleo', 'fix/a', 'abcdef123456', \
                 'Corrige bug real', 'vps', 'pronta', 'revisar', ?3, ?3) RETURNING id",
    )
    .bind(email)
    .bind(conv_autor)
    .bind(agora)
    .fetch_one(pool)
    .await
    .unwrap();

    // 7a) Despacho real via HostRiscoReal: nunca mais falha com 503 stub!
    let (troca_id, rev_slug, rodada, conv_rev_id) = nucleo
        .risco
        .iniciar_revisao_entrega(email, ent1, None, None, agora)
        .await
        .expect("HostRiscoReal deve despachar revisão cross-model sem 503 stub");
    assert_eq!(rev_slug, "rev-codigo");
    assert_eq!(rodada, 1);
    assert!(conv_rev_id > 0);
    assert!(troca_id > 0);

    let (est_troca, dest_conv): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, destino_conversa_id FROM trocas WHERE id = ?1")
            .bind(troca_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_troca, "entregue");
    assert_eq!(dest_conv, Some(conv_rev_id));

    let (rev_estado, rev_id_salvo): (String, Option<i64>) =
        sqlx::query_as("SELECT revisao_estado, revisor_id FROM entregas WHERE id = ?1")
            .bind(ent1)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(rev_estado, "em_revisao");
    assert_eq!(rev_id_salvo, Some(func_rev));

    // 7b) Revisor devolve `ajustes`: `HostRiscoReal::enviar_devolucao_ajustes` entrega ao autor.
    let pessoa = PessoaAgenda {
        email: email.to_owned(),
        nome: "Ana".to_owned(),
        via: "chat".to_owned(),
        usuario: "ana".to_owned(),
        eh_ponte: false,
    };
    let rev_res = nucleo
        .risco
        .revisar_pelo_chat(
            &pessoa,
            conv_rev_id,
            &EntradaRevisarChat {
                entrega: ent1,
                parecer: "ajustes".to_owned(),
                resumo: "Ajustar validação de limite.".to_owned(),
                achados: vec![AchadoEntrada::Estruturado(AchadoEstruturado {
                    arquivo: "crates/servico/src/nucleo_rotas_api.rs".to_owned(),
                    linha: Some(10),
                    gravidade: GravidadeAchado::Alto,
                    afirmacao: "Falta validar teto.".to_owned(),
                    cenario: "Enviar 501 IDs retorna 500 em vez de 400.".to_owned(),
                })],
            },
            agora + 1_000,
        )
        .await
        .expect("revisar_pelo_chat ajustes");
    assert_eq!(rev_res.parecer, "ajustes");
    assert!(
        rev_res.devolvido,
        "ajustes devem ser entregues à conversa autora"
    );
    {
        let envios = desp.envios.lock().unwrap();
        assert_eq!(envios.len(), 1);
        assert_eq!(envios[0].conversa_id, conv_autor);
        assert!(
            envios[0]
                .texto
                .contains(&format!("[REVISÃO #{ent1} · AJUSTES"))
        );
    }

    // 7c) Com limite de conversas simultâneas, `HostRiscoReal` enfileira com `FilaTrocaDados::Revisao`
    // e `drenar_fila_trocas` despacha assim que a vaga abre.
    let ent2: i64 = sqlx::query_scalar(
        "INSERT INTO entregas \
         (email, conversa_id, produto, repo, branch, sha, muda, alvo, estado, revisao_estado, criado_em, atualizado_em) \
         VALUES (?1, ?2, 'corppane', 'projetos/orquestrador-nucleo', 'fix/b', 'fedcba654321', \
                 'Segunda entrega', 'vps', 'pronta', 'revisar', ?3, ?3) RETURNING id",
    )
    .bind(email)
    .bind(conv_autor)
    .bind(agora + 2_000)
    .fetch_one(pool)
    .await
    .unwrap();

    desp.simular_limite_filhas.store(true, Ordering::Release);
    let (troca_fila_id, _, _, conv_fila) = nucleo
        .risco
        .iniciar_revisao_entrega(email, ent2, None, None, agora + 2_000)
        .await
        .expect("revisão sob limite deve enfileirar sem erro");
    assert_eq!(conv_fila, 0);

    let (est_fila, fila_dados): (String, String) =
        sqlx::query_as("SELECT estado, fila_dados FROM trocas WHERE id = ?1")
            .bind(troca_fila_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_fila, "enfileirada");
    assert!(
        fila_dados.contains("\"revisao\""),
        "fila_dados={fila_dados}"
    );

    // Abre vaga e drena a fila de trocas.
    desp.simular_limite_filhas.store(false, Ordering::Release);
    let despachadas = nucleo
        .equipe
        .drenar_fila_trocas(agora + 3_000)
        .await
        .expect("drenar_fila_trocas");
    assert_eq!(despachadas, 1);

    let (est_apos, dest_apos): (String, Option<i64>) =
        sqlx::query_as("SELECT estado, destino_conversa_id FROM trocas WHERE id = ?1")
            .bind(troca_fila_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(est_apos, "entregue");
    assert!(dest_apos.is_some());
}
