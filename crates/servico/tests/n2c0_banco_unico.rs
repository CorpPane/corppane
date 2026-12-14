//! Testes integrados do Lote N2c-0 (banco único, CM-2, CM-3, CM-18, CM-28, CM-29, CM-31 e C3).

mod banco;

use std::path::Path;
use std::process::Command;

use banco::*;
use serde_json::{Value, json};
use sha2::Digest;

fn sha256_hex(b: &[u8]) -> String {
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn arquivo_0600(p: &Path, conteudo: &str) {
    if let Some(pai) = p.parent() {
        std::fs::create_dir_all(pai).unwrap();
    }
    std::fs::write(p, conteudo).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn abrir_sqlite(p: &Path, ro: bool) -> sqlx::SqlitePool {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(p)
        .read_only(ro);
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap_or_else(|e| panic!("sqlite {}: {e}", p.display()))
}

/// A 009 de `eventos.db` (CADERNO-9) deixa `eventos_consumo` só de acréscimo (gatilho
/// `trg_ev_consumo_imutavel_upd`). Para simular o relógio, o teste reescreve `criado_em` numa
/// transação que tira o gatilho e o recoloca com o mesmo DDL antes do COMMIT: fora dela o banco
/// segue com a forma oficial.
async fn reescrever_eventos_consumo_no_teste(pool: &sqlx::SqlitePool, sql: &str, binds: &[i64]) {
    let ddl: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_ev_consumo_imutavel_upd'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql("DROP TRIGGER trg_ev_consumo_imutavel_upd")
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut q = sqlx::query(sql);
    for b in binds {
        q = q.bind(*b);
    }
    q.execute(&mut *tx).await.unwrap();
    sqlx::raw_sql(&ddl).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

// ------------------------------------------------------------ CM-3.1

#[test]
fn cm3_1_token_pessoa_recusado_sem_env_e_servico_passa() {
    let dir = tempfile::tempdir().unwrap();
    let aut = autoridade(&dir.path().join("tls"));
    let dados = dir.path().join("srv");
    let resumo = format!("sha256:{}", sha256_hex(b"tok-cm31-teste"));
    let base = format!(
        "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:{}\"\nendereco_api = \"127.0.0.1:{}\"\ncertificado = {:?}\nchave_tls = {:?}\n",
        dados.display().to_string(),
        porta_livre(),
        porta_livre(),
        aut.localhost.0.display().to_string(),
        aut.localhost.1.display().to_string()
    );

    // 1) [[token]] com tipo_ator = "pessoa" sem ORQ_TESTE_TOKEN_PESSOA=1 -> recusa.
    let cfg_pessoa = dir.path().join("pessoa.toml");
    arquivo_0600(
        &cfg_pessoa,
        &format!(
            "{base}[[token]]\nresumo = \"{resumo}\"\npessoa = \"ana\"\nnome = \"Ana\"\npapel = \"usuario\"\ntipo_ator = \"pessoa\"\n"
        ),
    );
    let r = Command::new(servico_exe())
        .env_remove("ORQ_TESTE_TOKEN_PESSOA")
        .args(["conferir", "--config"])
        .arg(&cfg_pessoa)
        .output()
        .unwrap();
    assert!(
        !r.status.success(),
        "CM-3.1: tipo_ator=pessoa passou sem ORQ_TESTE_TOKEN_PESSOA=1"
    );
    let stderr = String::from_utf8_lossy(&r.stderr);
    assert!(
        stderr.contains("tipo_ator") || stderr.contains("CM-3"),
        "mensagem inesperada: {stderr}"
    );

    // 2) Mesmo com ORQ_TESTE_TOKEN_PESSOA=1, fora do laço local continua recusado.
    let aut_c = autoridade(&dir.path().join("tls-consumo"));
    let cfg_externo = dir.path().join("pessoa-externo.toml");
    arquivo_0600(
        &cfg_externo,
        &format!(
            "pasta_dados = {:?}\nendereco_nos = \"0.0.0.0:{}\"\nendereco_api = \"0.0.0.0:{}\"\ncertificado = {:?}\nchave_tls = {:?}\n[tls_consumo]\ncertificado = {:?}\nchave = {:?}\n[[token]]\nresumo = \"{resumo}\"\npessoa = \"ana\"\nnome = \"Ana\"\npapel = \"usuario\"\ntipo_ator = \"pessoa\"\n",
            dados.display().to_string(),
            porta_livre(),
            porta_livre(),
            aut.localhost.0.display().to_string(),
            aut.localhost.1.display().to_string(),
            aut_c.localhost.0.display().to_string(),
            aut_c.localhost.1.display().to_string(),
        ),
    );
    let r_ext = Command::new(servico_exe())
        .env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args(["conferir", "--config"])
        .arg(&cfg_externo)
        .output()
        .unwrap();
    assert!(
        !r_ext.status.success(),
        "CM-3.1: tipo_ator=pessoa passou fora do laço local mesmo com ORQ_TESTE_TOKEN_PESSOA=1"
    );

    // 3) [[token]] com tipo_ator = "servico" passa sem ORQ_TESTE_TOKEN_PESSOA.
    let cfg_svc = dir.path().join("servico.toml");
    arquivo_0600(
        &cfg_svc,
        &format!(
            "{base}[[token]]\nresumo = \"{resumo}\"\npessoa = \"ana\"\nnome = \"Robo\"\npapel = \"usuario\"\ntipo_ator = \"servico\"\n"
        ),
    );
    let r_svc = Command::new(servico_exe())
        .env_remove("ORQ_TESTE_TOKEN_PESSOA")
        .args(["conferir", "--config"])
        .arg(&cfg_svc)
        .output()
        .unwrap();
    assert!(
        r_svc.status.success(),
        "CM-3.1: tipo_ator=servico deveria passar: {}",
        String::from_utf8_lossy(&r_svc.stderr)
    );

    // 4) Revisão da 1a: no laço local com ORQ_TESTE_TOKEN_PESSOA=1 a carga aceita o token
    // de pessoa e resolve `permitir_token_pessoa_teste` na própria config; a mesma regra
    // (`Config::token_pessoa_teste_permitido`) decide depois nos pedidos (sem carregar e negar).
    let r_local = Command::new(servico_exe())
        .env("ORQ_TESTE_TOKEN_PESSOA", "1")
        .args(["conferir", "--config"])
        .arg(&cfg_pessoa)
        .output()
        .unwrap();
    assert!(
        r_local.status.success(),
        "CM-3.1: tipo_ator=pessoa deveria passar no laço local com ORQ_TESTE_TOKEN_PESSOA=1: {}",
        String::from_utf8_lossy(&r_local.stderr)
    );

    // 5) Nunca pelo arquivo: a chave `permitir_token_pessoa_teste` no servico.toml é recusada.
    let cfg_chave = dir.path().join("pessoa-chave.toml");
    arquivo_0600(
        &cfg_chave,
        &format!(
            "permitir_token_pessoa_teste = true\n{base}[[token]]\nresumo = \"{resumo}\"\npessoa = \"ana\"\nnome = \"Ana\"\npapel = \"usuario\"\ntipo_ator = \"pessoa\"\n"
        ),
    );
    let r_chave = Command::new(servico_exe())
        .env_remove("ORQ_TESTE_TOKEN_PESSOA")
        .args(["conferir", "--config"])
        .arg(&cfg_chave)
        .output()
        .unwrap();
    assert!(
        !r_chave.status.success(),
        "CM-3.1: permitir_token_pessoa_teste não pode vir do arquivo"
    );
}

// ------------------------------------------------------------ CM-3.2 + CM-18

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm3_2_motor_sessao_e_cm18_parametros_url_proibidos() {
    let m = Mesa::nova(
        "n2c0-cm32",
        "origens_permitidas = [\"https://painel.exemplo\"]\n",
    )
    .await;
    let p = m.srv.porta_api;

    // CM-3.2: `Cookie: motor_sessao=<tok>` retorna 401 mesmo com Origin permitida.
    let (st, r) = http_bruto(
        p,
        "GET",
        "/v1/eu",
        &[
            ("Cookie".into(), format!("motor_sessao={}", m.token("ana"))),
            ("Origin".into(), "https://painel.exemplo".into()),
        ],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, 401, "motor_sessao deveria dar 401: {r}");

    // CM-18: todos os parâmetros proibidos na URL retornam 401 mesmo com Bearer válido.
    let auth = ("Authorization".into(), format!("Bearer {}", m.token("ana")));
    for param in [
        "token=abc",
        "access_token=abc",
        "ticket=abc",
        "api_key=abc",
        "key=abc",
        "orq_at=abc",
        "session=abc",
        "auth=abc",
        "secret=abc",
    ] {
        let (st, r) = http_bruto(
            p,
            "GET",
            &format!("/v1/eu?{param}"),
            std::slice::from_ref(&auth),
            None,
        )
        .await
        .unwrap();
        assert_eq!(st, 401, "CM-18: ?{param} deveria dar 401: {r}");
    }
}

// ------------------------------------------------------------ CM-28 + CM-29 + CM-31 F-3/F-4

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm28_cm29_cm31_cursor_versionado_visto_ate_fila_offline_e_idempotencia_http() {
    let dir_areas = tempfile::tempdir().unwrap();
    let raiz_areas = std::fs::canonicalize(dir_areas.path()).unwrap();
    std::fs::create_dir_all(raiz_areas.join("trabalho")).unwrap();
    let extra = format!(
        "raiz_areas = {:?}\narea_padrao = \"trabalho\"\n[[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = {:?}\ncor = \"ouro\"\nmembros = [\"ana\", \"adm\"]\n",
        raiz_areas.display().to_string(),
        raiz_areas.join("trabalho").display().to_string(),
    );
    let mut m = Mesa::nova("n2c0-cm28", &extra).await;
    m.parear("ana").await;
    m.subir_motor().await;
    let p = m.srv.porta_api;
    let auth_ana = ("Authorization".into(), format!("Bearer {}", m.token("ana")));
    let auth_adm = ("Authorization".into(), format!("Bearer {}", m.token("adm")));

    // 1) Cor legada `ouro` no servico.toml mapeada para `ambar` (com aviso no log); API recusa `ouro`.
    let (st, areas_r) = m.http("GET", "/api/v1/areas", Some("adm"), None).await;
    assert_eq!(st, 200, "{areas_r}");
    let trabalho = areas_r["areas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "trabalho")
        .expect("area trabalho");
    assert_eq!(trabalho["cor"], "ambar", "ouro no toml deve virar ambar");
    let (st_cor, r_cor) = m
        .http(
            "POST",
            "/api/v1/areas",
            Some("adm"),
            Some(json!({"id": "cor-velha", "nome": "Cor Velha", "origem": "vazia", "cor": "ouro"})),
        )
        .await;
    assert_eq!(st_cor, 400, "API não deve aceitar apelido ouro: {r_cor}");

    // 2) CM-31 F-4: `Idempotency-Key` em `POST /api/v1/areas` faz replay sem recriar e dá 409 no conflito.
    let corpo_a1 = json!({"id": "alfa", "nome": "Projeto Alfa", "origem": "vazia", "cor": "verde"});
    let (st1, a1) = http_bruto(
        p,
        "POST",
        "/api/v1/areas",
        &[
            auth_adm.clone(),
            ("Idempotency-Key".into(), "idem-area-alfa-0001".into()),
        ],
        Some(&corpo_a1),
    )
    .await
    .unwrap();
    assert_eq!(st1, 201, "{a1}");
    let (st2, a2) = http_bruto(
        p,
        "POST",
        "/api/v1/areas",
        &[
            auth_adm.clone(),
            ("Idempotency-Key".into(), "idem-area-alfa-0001".into()),
        ],
        Some(&corpo_a1),
    )
    .await
    .unwrap();
    assert_eq!(st2, 201, "replay idempotente: {a2}");
    assert_eq!(a1["area"]["id"], a2["area"]["id"]);

    // Mesma chave com corpo diferente -> 409 contrato.conflito_idempotencia.
    let (st3, a3) = http_bruto(
        p,
        "POST",
        "/api/v1/areas",
        &[
            auth_adm.clone(),
            ("Idempotency-Key".into(), "idem-area-alfa-0001".into()),
        ],
        Some(&json!({"id": "beta", "nome": "Projeto Beta", "origem": "vazia", "cor": "coral"})),
    )
    .await
    .unwrap();
    assert_eq!(st3, 409, "conflito de idempotencia: {a3}");
    assert_eq!(a3["erro"]["codigo"], "contrato.conflito_idempotencia");

    // 3) Abre sessão e produz eventos para testar CM-29 + CM-28 + CM-31 F-3.
    let s = m.abrir("ana", json!({})).await;
    let mut f = m
        .fluxo(&format!("/api/v1/sessoes/{s}/fluxo"), "ana", None)
        .await;
    let _ = m.enviar("ana", &s, "ola").await;
    let lidos = f.ate(20 * S, |e| e.dados["nome"] == "turno.fim").await;
    let ultimo_seq = lidos.last().and_then(|e| e.id).expect("ultimo_seq");
    drop(f);

    // CM-29: versão desconhecida `g2:1` dispara `reconectar` / `ressincronizar`.
    let mut f_g2 = m
        .fluxo(
            &format!("/api/v1/sessoes/{s}/fluxo?desde_seq=g2:1"),
            "ana",
            None,
        )
        .await;
    let ev_g2 = f_g2.proximo(5 * S).await.expect("reconectar g2");
    assert_eq!(ev_g2.tipo, "reconectar");
    assert_eq!(ev_g2.dados["motivo"], "ressincronizar");

    // CM-28: `visto_ate_evento_id` sem versão -> 409 `contrato.cursor_sem_versao`.
    let (st_sv, r_sv) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        std::slice::from_ref(&auth_ana),
        Some(&json!({"texto": "x", "visto_ate_evento_id": "42"})),
    )
    .await
    .unwrap();
    assert_eq!(st_sv, 409, "{r_sv}");
    assert_eq!(r_sv["erro"]["codigo"], "contrato.cursor_sem_versao");

    // CM-28: `visto_ate_evento_id` à frente do entregue -> 409 `contrato.cursor_invalido`.
    let (st_ci, r_ci) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        std::slice::from_ref(&auth_ana),
        Some(&json!({"texto": "x", "visto_ate_evento_id": format!("g1:{}", ultimo_seq + 9999)})),
    )
    .await
    .unwrap();
    assert_eq!(st_ci, 409, "{r_ci}");
    assert_eq!(r_ci["erro"]["codigo"], "contrato.cursor_invalido");

    // CM-28: `visto_ate_evento_id` válido (`g1:<ultimo_seq>`) passa.
    let (st_ok, r_ok) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        std::slice::from_ref(&auth_ana),
        Some(&json!({"texto": "ok", "visto_ate_evento_id": format!("g1:{ultimo_seq}")})),
    )
    .await
    .unwrap();
    assert_eq!(st_ok, 200, "{r_ok}");

    // CM-31 F-3: `origem_entrada: "fila_offline"` com cursor mais antigo que 24 h -> 409 `fila.vencida`.
    let pool_ev = abrir_sqlite(&m.srv.dados.join("bancos/eventos.db"), false).await;
    reescrever_eventos_consumo_no_teste(
        &pool_ev,
        "UPDATE eventos_consumo SET criado_em = criado_em - 90000 WHERE seq_global = ?1",
        &[ultimo_seq as i64],
    )
    .await;
    pool_ev.close().await;

    let (st_fv, r_fv) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{s}/mensagens"),
        std::slice::from_ref(&auth_ana),
        Some(&json!({
            "texto": "atrasada",
            "visto_ate_evento_id": format!("g1:{ultimo_seq}"),
            "origem_entrada": "fila_offline"
        })),
    )
    .await
    .unwrap();
    assert_eq!(st_fv, 409, "{r_fv}");
    assert_eq!(r_fv["erro"]["codigo"], "fila.vencida");
}

// ------------------------------------------------------------ CM-2.4 outbox crash recovery

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm2_4_outbox_recupera_apos_sigkill_sem_perda_nem_duplicata() {
    let mut m = Mesa::nova("n2c0-outbox", "").await;
    m.parear("ana").await;
    m.subir_motor().await;
    // Reinicia o servidor com `ORQ_TESTE_PAUSAR_OUTBOX=1`: eventos ficam no outbox em `nucleo.db`
    // sem serem drenados para `eventos_consumo` em `eventos.db`.
    m.srv.sigterm().await;
    m.srv.env_extra = vec![("ORQ_TESTE_PAUSAR_OUTBOX".into(), "1".into())];
    m.srv.subir().await;
    m.esperar_conectado(true).await;

    let s = m.abrir("ana", json!({})).await;
    let _ = m.enviar("ana", &s, "oi").await;
    // Dá tempo ao motor para gravar o turno no outbox.
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    m.srv.sigkill().await;

    // Com o servidor caído: há pendências no outbox em `nucleo.db` que não chegaram ao `eventos.db`.
    let pool_n = abrir_sqlite(&m.srv.dados.join("bancos/nucleo.db"), true).await;
    let pendentes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL")
            .fetch_one(&pool_n)
            .await
            .unwrap();
    let total_outbox_sessao: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox WHERE sessao_id = ?1 AND evento_id IS NOT NULL",
    )
    .bind(&s)
    .fetch_one(&pool_n)
    .await
    .unwrap();
    pool_n.close().await;
    assert!(
        pendentes > 0 && total_outbox_sessao > 0,
        "esperava pendências no outbox: pendentes={pendentes}, sessao={total_outbox_sessao}"
    );

    let pool_e = abrir_sqlite(&m.srv.dados.join("bancos/eventos.db"), true).await;
    let consumo_antes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo WHERE sessao_id = ?1")
            .bind(&s)
            .fetch_one(&pool_e)
            .await
            .unwrap();
    pool_e.close().await;
    assert_eq!(
        consumo_antes, 0,
        "outbox pausado não deveria ter copiado para eventos_consumo"
    );

    // Sobe de novo sem a variável: o arranque drena todo o outbox antes de servir.
    m.srv.env_extra.clear();
    m.srv.subir().await;

    let pool_n2 = abrir_sqlite(&m.srv.dados.join("bancos/nucleo.db"), true).await;
    let pendentes_depois: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL")
            .fetch_one(&pool_n2)
            .await
            .unwrap();
    pool_n2.close().await;
    assert_eq!(pendentes_depois, 0, "outbox deveria ter sido drenado");

    let pool_e2 = abrir_sqlite(&m.srv.dados.join("bancos/eventos.db"), true).await;
    let consumo_depois: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo WHERE sessao_id = ?1")
            .bind(&s)
            .fetch_one(&pool_e2)
            .await
            .unwrap();
    let meta_linhas: i64 =
        sqlx::query_scalar("SELECT total_linhas FROM eventos_consumo_meta WHERE id = 1")
            .fetch_one(&pool_e2)
            .await
            .unwrap();
    pool_e2.close().await;
    assert!(
        consumo_depois >= total_outbox_sessao,
        "consumo_depois={consumo_depois} < total_outbox_sessao={total_outbox_sessao}"
    );
    assert!(meta_linhas >= consumo_depois);

    let h = m.historico("ana", &s).await;
    assert!(h.len() as i64 >= total_outbox_sessao);
    sem_buraco_nem_repetido(&h);
}

// ------------------------------------------------------------ CM-2.6 importar-redb

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cm2_6_importar_redb_migra_v48_e_redb_sem_perda_e_idempotente() {
    let dir = tempfile::tempdir().unwrap();
    let dados = dir.path().join("srv");
    let bancos_dir = dados.join("bancos");
    let n2_bancos = dados.join("nucleo-n2/bancos");
    let raiz_areas = dir.path().join("areas");
    std::fs::create_dir_all(&bancos_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dados, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&bancos_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir_all(&n2_bancos).unwrap();
    std::fs::create_dir_all(raiz_areas.join("trabalho")).unwrap();
    std::fs::create_dir_all(raiz_areas.join("fin")).unwrap();
    let raiz_areas = std::fs::canonicalize(&raiz_areas).unwrap();

    // 1) Monta `nucleo-n2/bancos/{nucleo.db,eventos.db,busca.db}` na v48 (Onda 1) com cores antigas e pessoa_identidades.
    let b48 = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        n2_bancos.join("nucleo.db").to_str().unwrap(),
        1,
        &nucleo_fundacao::esquema::MIGRACOES_NUCLEO[..3],
    )
    .await
    .unwrap();
    let v48: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&b48.pool)
        .await
        .unwrap();
    assert_eq!(v48, 48);
    sqlx::query(
        "INSERT INTO areas (id, nome, descricao, caminho, cor, origem, arquivada, etag, criada_por, criada_em, atualizada_em) VALUES \
         ('trabalho', 'Trabalho', '', ?1, 'ouro', 'config', 0, '', 'ana', 1000, 1000), \
         ('fin', 'Financeiro', '', ?2, 'laranja', 'painel', 0, '', 'ana', 1000, 1000)",
    )
    .bind(raiz_areas.join("trabalho").to_string_lossy().as_ref())
    .bind(raiz_areas.join("fin").to_string_lossy().as_ref())
    .execute(&b48.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO areas_membros (area_id, pessoa, papel_area, adicionado_em) VALUES \
         ('trabalho', 'ana', 'administrador', 1000), \
         ('fin', 'carla', 'operador', 1000)",
    )
    .execute(&b48.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pessoa_identidades (pessoa_casca, email, usuario, atualizado_em) VALUES \
         ('ana', 'ana@empresa.com', 'ana', 1000), \
         ('carla', 'carla@empresa.com', 'carla', 1000)",
    )
    .execute(&b48.pool)
    .await
    .unwrap();
    b48.pool.close().await;

    let ev_n2 = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        n2_bancos.join("eventos.db").to_str().unwrap(),
        1,
        &nucleo_fundacao::esquema::MIGRACOES_EVENTOS[..2],
    )
    .await
    .unwrap();
    ev_n2.pool.close().await;
    let bu_n2 = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        n2_bancos.join("busca.db").to_str().unwrap(),
        1,
        nucleo_fundacao::esquema::MIGRACOES_BUSCA,
    )
    .await
    .unwrap();
    bu_n2.pool.close().await;

    // 2) Monta `bancos/estado.redb` e `bancos/eventos.redb` sintéticos (como pré-N2c-0).
    let senha_ana = "senha-pre-n2c0-2026!";
    let hash_ana = servico::sessao_web::derivar(senha_ana).unwrap();
    let cookie_antigo = "sessao-legada-invalida-apos-migracao";
    let hash_cookie_antigo = sha256_hex(cookie_antigo.as_bytes());
    {
        let db_est = redb::Database::create(bancos_dir.join("estado.redb")).unwrap();
        let tx = db_est.begin_write().unwrap();
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<&str, &[u8]>::new("contas"))
                .unwrap();
            let conta_ana = json!({
                "pessoa": "ana",
                "nome": "Ana",
                "papel": "administrador",
                "senha_hash": hash_ana,
                "criada_em": "2026-11-29T00:00:00Z",
                "atualizada_em": "2026-11-29T00:00:00Z"
            })
            .to_string();
            t.insert("ana", conta_ana.as_bytes()).unwrap();
        }
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<&str, &[u8]>::new("sessoes_web"))
                .unwrap();
            let sw = json!({
                "pessoa": "ana",
                "criado_unix": 1_700_000_000,
                "ultimo_uso_unix": 1_700_000_100,
                "expira_unix": 2_000_000_000,
                "revogada_unix": null
            })
            .to_string();
            t.insert(hash_cookie_antigo.as_str(), sw.as_bytes())
                .unwrap();
        }
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<&str, &[u8]>::new("idem"))
                .unwrap();
            let reg =
                json!({"criado_unix": 1_700_000_000, "pessoa": "ana", "acao": "sessao.enviar"})
                    .to_string();
            t.insert("chave-legada-0001", reg.as_bytes()).unwrap();
        }
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<u64, &[u8]>::new("auditoria"))
                .unwrap();
            let aud = json!({"tipo": "sessao_web.entrou", "pessoa": "ana", "hora": "2026-11-29T00:00:00Z"}).to_string();
            t.insert(1u64, aud.as_bytes()).unwrap();
        }
        tx.commit().unwrap();

        let db_ev = redb::Database::create(bancos_dir.join("eventos.redb")).unwrap();
        let tx = db_ev.begin_write().unwrap();
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<u64, &[u8]>::new("eventos"))
                .unwrap();
            for i in 1u64..=3 {
                let ev = json!({
                    "evento_id": i,
                    "no": "no-antigo",
                    "epoca": "ep1",
                    "seq": i,
                    "nome": "mensagem.pedaco",
                    "sessao": "s-legada",
                    "hora": "2026-11-29T00:00:00Z",
                    "dados": {"texto": format!("pedaco {i}")}
                })
                .to_string();
                t.insert(i, ev.as_bytes()).unwrap();
            }
        }
        tx.commit().unwrap();
    }

    // 3) Configuração TOML limpa (sem token tipo_ator=pessoa, apenas login web).
    let aut = autoridade(&dir.path().join("tls"));
    let porta_api = porta_livre();
    let cfg_path = dir.path().join("servico.toml");
    arquivo_0600(
        &cfg_path,
        &format!(
            "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:{}\"\nendereco_api = \"127.0.0.1:{porta_api}\"\ncertificado = {:?}\nchave_tls = {:?}\norigens_permitidas = [\"https://painel.exemplo\"]\nraiz_areas = {:?}\narea_padrao = \"trabalho\"\n",
            dados.display().to_string(),
            porta_livre(),
            aut.localhost.0.display().to_string(),
            aut.localhost.1.display().to_string(),
            raiz_areas.display().to_string(),
        ),
    );

    // 4) Executa `servico importar-redb --config ...`.
    let out1 = Command::new(servico_exe())
        .args(["importar-redb", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "importar-redb falhou: {}\n{}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let rel1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(rel1["ok"], true, "{rel1}");
    assert_eq!(rel1["ja_migrado"], false, "{rel1}");
    assert_eq!(rel1["eventos"], 3, "{rel1}");
    assert_eq!(rel1["contas_importadas"], 1, "{rel1}");
    // Carla veio de pessoa_identidades sem senha -> listada em contas_convite_pendente sem ser apagada.
    let pendentes: Vec<String> = rel1["contas_convite_pendente"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["pessoa"].as_str().map(str::to_owned))
        .collect();
    assert!(
        pendentes.contains(&"carla".to_owned()),
        "carla deveria estar listada em contas_convite_pendente: {rel1}"
    );
    assert!(
        !pendentes.contains(&"ana".to_owned()),
        "ana foi promovida para ativa e não deve estar pendente: {rel1}"
    );
    assert!(!bancos_dir.join("estado.redb").exists());
    assert!(!bancos_dir.join("eventos.redb").exists());
    assert!(
        !n2_bancos.exists(),
        "nucleo-n2/bancos deve ter sido renomeado .guardar-7d"
    );

    // 5) Reexecução é no-op idempotente (`ja_migrado: true`).
    let out2 = Command::new(servico_exe())
        .args(["importar-redb", "--config"])
        .arg(&cfg_path)
        .output()
        .unwrap();
    assert!(out2.status.success());
    let rel2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(rel2["ja_migrado"], true, "{rel2}");

    // 6) Confere banco unificado diretamente (v50, cores migradas, sessoes_web vazia, integrity_check ok).
    let pool_n = abrir_sqlite(&bancos_dir.join("nucleo.db"), true).await;
    let ver: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    assert_eq!(
        ver,
        i64::from(nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO)
    );
    let cor_trab: String = sqlx::query_scalar("SELECT cor FROM areas WHERE id = 'trabalho'")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    let cor_fin: String = sqlx::query_scalar("SELECT cor FROM areas WHERE id = 'fin'")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    assert_eq!((cor_trab.as_str(), cor_fin.as_str()), ("ambar", "coral"));
    let (ana_estado, ana_email): (String, String) =
        sqlx::query_as("SELECT estado, email FROM auth_contas WHERE pessoa = 'ana'")
            .fetch_one(&pool_n)
            .await
            .unwrap();
    assert_eq!(ana_estado, "ativa");
    assert_eq!(ana_email, "ana@empresa.com");
    let (carla_estado, carla_senha): (String, Option<String>) =
        sqlx::query_as("SELECT estado, senha_hash FROM auth_contas WHERE pessoa = 'carla'")
            .fetch_one(&pool_n)
            .await
            .unwrap();
    assert_eq!(carla_estado, "convite_pendente");
    assert!(carla_senha.is_none());
    let sw_qtd: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessoes_web")
        .fetch_one(&pool_n)
        .await
        .unwrap();
    assert_eq!(sw_qtd, 0, "sessões web antigas não devem ser importadas");
    pool_n.close().await;

    // 7) Sobe `servico executar` sobre o banco migrado e testa login real + cookie antigo 401 + convite_pendente bloqueada.
    let mut srv = Servidor {
        dados: dados.clone(),
        ca_consumo: None,
        env_extra: Vec::new(),
        args_extra: Vec::new(),
        arquivo_cfg: cfg_path,
        log: dir.path().join("servico.log"),
        porta_nos: 0,
        porta_api,
        filho: None,
    };
    srv.subir().await;

    // Cookie de sessão web anterior à migração -> 401.
    let (st_old, _) = http_bruto(
        porta_api,
        "GET",
        "/api/v1/sessao-web/atual",
        &[("Cookie".into(), format!("orq_sessao={cookie_antigo}"))],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_old, 401, "sessão web pré-migração deve dar 401");

    // Conta `carla` (`convite_pendente`) não consegue entrar -> 401.
    let (st_carla, _) = http_bruto(
        porta_api,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[("Origin".into(), "https://painel.exemplo".into())],
        Some(&json!({"pessoa": "carla", "senha": "qualquer-senha-longa"})),
    )
    .await
    .unwrap();
    assert_eq!(st_carla, 401, "convite_pendente não pode entrar");

    // Conta `ana` entra normalmente com a senha Argon2id antiga.
    let (st_ana, j_ana) = http_bruto(
        porta_api,
        "POST",
        "/api/v1/sessao-web/entrar",
        &[("Origin".into(), "https://painel.exemplo".into())],
        Some(&json!({"pessoa": "ana", "senha": senha_ana})),
    )
    .await
    .unwrap();
    assert_eq!(st_ana, 200, "login pós-migração da ana falhou: {j_ana}");
    assert_eq!(j_ana["pessoa"], "ana");

    let st_exit = srv.sigterm().await;
    assert!(st_exit.success());
    assert!(!bancos_dir.join("estado.redb").exists());
    assert!(!bancos_dir.join("eventos.redb").exists());
}

// ------------------------------------------------------------ Revisão (achados 1..9)

/// Achados críticos #1 e #2 + alto #5:
/// (1) `eventos.redb` com lacunas de retenção S-38 (`evento_id = [1, 10]`) avança `eventos_outbox`
///     para `max(ultimo_seq_global, ultimo_ev_id) = 10`, gerando novos eventos a partir de `11`
///     sem colidir em `UNIQUE(evento_id)` nem travar o outbox/boot;
/// (2) `Banco::abrir_com_raiz` recusa subir enquanto houver `.redb` ou `nucleo-n2/bancos` pendentes,
///     e `importar-redb` aborta fail-closed se `bancos/nucleo.db` já existir sem `servico_migracao_redb`;
/// (5) falha na transação de `nucleo.db` (colisão de e-mail em `auth_contas`) mantém `eventos.db`
///     100% intocado, permitindo retry limpo sem colisão em `UNIQUE(evento_id)` nem duplicata em `registro`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1_importar_redb_lacunas_retencao_guarda_boot_e_retry_nucleo() {
    let dir = tempfile::tempdir().unwrap();
    let dados = dir.path().join("srv");
    let bancos_dir = dados.join("bancos");
    let n2_bancos = dados.join("nucleo-n2").join("bancos");
    let raiz_areas = dir.path().join("areas");
    std::fs::create_dir_all(&bancos_dir).unwrap();
    std::fs::create_dir_all(&n2_bancos).unwrap();
    std::fs::create_dir_all(raiz_areas.join("trabalho")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dados, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&bancos_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // 1) Banco N2 v48 com colisão de e-mail intencional para testar rollback do achado #5:
    // `outra` já ocupa `ana@local.invalid`, que colide com conta `ana` do `estado.redb`.
    let n2_arq = n2_bancos.join("nucleo.db");
    let b48 = nucleo_fundacao::banco::abrir_banco_com_migracoes(
        n2_arq.to_str().unwrap(),
        1,
        &nucleo_fundacao::esquema::MIGRACOES_NUCLEO[..3],
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pessoa_identidades (pessoa_casca, email, usuario, atualizado_em) \
         VALUES ('outra', 'ana@local.invalid', 'outra', 1700000000)",
    )
    .execute(&b48.pool)
    .await
    .unwrap();
    b48.pool.close().await;

    // 2) Guarda de boot (achado #2): `Banco::abrir_com_raiz` deve recusar enquanto `nucleo-n2/bancos` existir.
    let err_n2 = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas)).err();
    assert!(
        err_n2
            .as_deref()
            .is_some_and(|m| m.contains("importar-redb")),
        "esperada recusa de boot com nucleo-n2/bancos pendente, obtido: {err_n2:?}"
    );
    assert!(
        !bancos_dir.join("nucleo.db").exists(),
        "guarda de boot não pode criar bancos/nucleo.db vazio"
    );

    // 3) Grava `estado.redb` e `eventos.redb` com lacuna de retenção S-38 (`evento_id = [1, 10]`).
    let senha_ana = "senha-lacuna-retencao-01";
    let hash_ana = servico::sessao_web::derivar(senha_ana).unwrap();
    {
        let db = redb::Database::create(bancos_dir.join("estado.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<&str, &[u8]>::new("contas"))
                .unwrap();
            let c = json!({
                "pessoa": "ana",
                "nome": "Ana",
                "papel": "administrador",
                "senha_hash": hash_ana,
                "atualizada_em": "2026-11-29T00:00:00Z"
            })
            .to_string();
            t.insert("ana", c.as_bytes()).unwrap();
        }
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<u64, &[u8]>::new("auditoria"))
                .unwrap();
            let reg =
                json!({"tipo": "conta.definida", "pessoa": "ana", "hora": "2026-11-29T00:00:00Z"})
                    .to_string();
            t.insert(1u64, reg.as_bytes()).unwrap();
        }
        tx.commit().unwrap();
    }
    {
        let db = redb::Database::create(bancos_dir.join("eventos.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        {
            let mut t = tx
                .open_table(redb::TableDefinition::<u64, &[u8]>::new("eventos"))
                .unwrap();
            for (seq_i, ev_id) in [(1u64, 1u64), (2u64, 10u64)] {
                let ev = json!({
                    "evento_id": ev_id,
                    "no": "no-antigo",
                    "epoca": "ep1",
                    "seq": seq_i,
                    "nome": "mensagem.pedaco",
                    "sessao": "s-legada",
                    "hora": "2026-11-29T00:00:00Z",
                    "dados": {"texto": format!("ev {ev_id}")}
                })
                .to_string();
                t.insert(ev_id, ev.as_bytes()).unwrap();
            }
        }
        tx.commit().unwrap();
    }

    // Guarda de boot também recusa com `.redb` presente.
    let err_redb = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas)).err();
    assert!(err_redb.is_some(), "deveria recusar boot com .redb");

    // Prepara config TOML.
    let aut = autoridade(&dir.path().join("tls"));
    let cfg_path = dir.path().join("servico.toml");
    arquivo_0600(
        &cfg_path,
        &format!(
            "pasta_dados = {:?}\nendereco_nos = \"127.0.0.1:{}\"\nendereco_api = \"127.0.0.1:{}\"\ncertificado = {:?}\nchave_tls = {:?}\nraiz_areas = {:?}\narea_padrao = \"trabalho\"\n",
            dados.display().to_string(),
            porta_livre(),
            porta_livre(),
            aut.localhost.0.display().to_string(),
            aut.localhost.1.display().to_string(),
            raiz_areas.display().to_string(),
        ),
    );
    let cfg = servico::config::Config::ler(&cfg_path).unwrap();

    // 4) Falha proposital em `nucleo.db` (colisão de e-mail): `eventos.db` não pode ser commitado (achado #5).
    let err_col = servico::importar_redb::executar_importar_redb(&cfg)
        .await
        .expect_err("colisão de e-mail em auth_contas deve falhar");
    assert!(
        err_col.contains("colide"),
        "erro inesperado de colisão: {err_col}"
    );
    let pool_ev_check = abrir_sqlite(&bancos_dir.join("eventos.db"), true).await;
    let qtd_ev_apos_falha: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo")
        .fetch_one(&pool_ev_check)
        .await
        .unwrap();
    let qtd_reg_apos_falha: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM registro")
        .fetch_one(&pool_ev_check)
        .await
        .unwrap();
    pool_ev_check.close().await;
    assert_eq!(
        (qtd_ev_apos_falha, qtd_reg_apos_falha),
        (0, 0),
        "eventos.db deve ficar intocado quando nucleo.db falhar"
    );

    // 5) Também valida achado #2: se `nucleo-n2/bancos` ainda existe junto com `bancos/nucleo.db`
    // não migrado, reexecutar `importar-redb` falha fail-closed (nunca pula silenciosamente).
    let err_dup_n2 = servico::importar_redb::executar_importar_redb(&cfg)
        .await
        .expect_err("não pode pular nucleo-n2/bancos silenciosamente");
    assert!(
        err_dup_n2.contains("pendente de consolidação"),
        "mensagem esperada de aborto fail-closed, obtido: {err_dup_n2}"
    );

    // 6) Corrige o conflito de e-mail em `nucleo.db` e remove `nucleo-n2/bancos` já consolidado
    // (ou limpa o destino parcial e corrige na origem): simulamos o operador limpando destino e
    // corrigindo o e-mail na origem antes de reexecutar `importar-redb`.
    for f in ["nucleo.db", "eventos.db", "busca.db"] {
        let _ = std::fs::remove_file(bancos_dir.join(f));
        let _ = std::fs::remove_file(bancos_dir.join(format!("{f}-wal")));
        let _ = std::fs::remove_file(bancos_dir.join(format!("{f}-shm")));
    }
    let pool_n2_fix = abrir_sqlite(&n2_arq, false).await;
    sqlx::query(
        "UPDATE pessoa_identidades SET email = 'outra@empresa.test' WHERE pessoa_casca = 'outra'",
    )
    .execute(&pool_n2_fix)
    .await
    .unwrap();
    pool_n2_fix.close().await;

    let rel = servico::importar_redb::executar_importar_redb(&cfg)
        .await
        .expect("retry após corrigir conflito deve concluir limpo");
    assert_eq!(rel["ok"], true, "{rel}");
    assert_eq!(rel["eventos"], 2, "{rel}");
    assert_eq!(rel["ultimo_evento_id"], 10, "{rel}");
    assert_eq!(rel["piso_outbox"], 10, "{rel}");

    // 7) Achado #1: grava 12 eventos novos via `gravar_lote_e_estado` após virada com lacuna [1, 10].
    // Todos devem sair com `seq_global == evento_id >= 11`, sem `UNIQUE(evento_id)` e sem travar boot.
    let b = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas)).unwrap();
    let lote: Vec<Value> = (1u64..=12)
        .map(|s| {
            json!({
                "no": "no-novo",
                "epoca": "ep2",
                "seq": s,
                "nome": "mensagem.pedaco",
                "sessao": "s-nova",
                "hora": "2026-12-01T00:00:00Z",
                "dados": {"texto": format!("novo {s}")}
            })
        })
        .collect();
    let gravados = b
        .gravar_lote_e_estado("no-novo", &lote, |_tx, _g| Ok(()))
        .expect("gravação pós-lacuna deve passar sem erro");
    assert_eq!(gravados.len(), 12);
    assert_eq!(gravados[0].seq_global, 11);
    assert_eq!(gravados[0].evento_id, 11);
    assert_eq!(gravados[11].seq_global, 22);
    assert_eq!(gravados[11].evento_id, 22);
    drop(b);

    // Reabrir no boot seguinte também deve passar 100% (sem travar `drenar_outbox_async`).
    let b2 = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas))
        .expect("boot seguinte após novos eventos deve passar");
    let qtd_final: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM eventos_consumo")
        .fetch_one(b2.pool_eventos())
        .await
        .unwrap();
    assert_eq!(qtd_final, 14, "2 legados [1, 10] + 12 novos [11..22] = 14");
    let ult_seq = b2.ultimo_seq_global().unwrap();
    assert_eq!(ult_seq, 22);
}

/// Achados médios #6 e #9:
/// - Drenagem concorrente de `servico_auditoria_outbox` (8 threads × 5 registros = 40) + simulação
///   de crash entre `tx_ev.commit()` e `DELETE` não duplica nenhuma linha em `eventos.db/registro`;
/// - `PonteSync` executa rajadas concorrentes de dentro do runtime Tokio multi-thread sem criar
///   OS threads por chamada.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r1_auditoria_outbox_concorrente_e_crash_idempotente() {
    let dir = tempfile::tempdir().unwrap();
    let bancos_dir = dir.path().join("bancos");
    let raiz_areas = dir.path().join("areas");
    std::fs::create_dir_all(&bancos_dir).unwrap();
    std::fs::create_dir_all(&raiz_areas).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bancos_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let b = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas)).unwrap();

    // Rajada concorrente de 8 tasks Tokio gravando 5 auditorias cada (40 total).
    let mut handles = Vec::new();
    for t in 0..8usize {
        let bc = b.clone();
        handles.push(tokio::spawn(async move {
            for i in 0..5usize {
                bc.auditar(json!({
                    "tipo": "teste.concorrente",
                    "pessoa": "ana",
                    "alvo": format!("t{t}-i{i}"),
                }));
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let _ = b.repassar_outbox().unwrap();

    let qtd1: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'teste.concorrente'")
            .fetch_one(b.pool_eventos())
            .await
            .unwrap();
    assert_eq!(
        qtd1, 40,
        "concorrência não pode duplicar nem perder auditoria"
    );

    // Simula queda entre `tx_ev.commit()` e `DELETE FROM servico_auditoria_outbox`:
    // reinsere uma entrada com `id = 1` (já <= `ultimo_auditoria_outbox_id`) e repassa o outbox.
    sqlx::query(
        "INSERT INTO servico_auditoria_outbox (id, email, via, acao, alvo, detalhe, em, copiado_em) \
         VALUES (1, 'ana', 'servico', 'teste.concorrente', 'dup-crash', '{\"tipo\":\"teste.concorrente\"}', 1700000000000, NULL)",
    )
    .execute(b.pool_nucleo())
    .await
    .unwrap();
    let (_, aud_novas) = b.repassar_outbox().unwrap();
    assert_eq!(
        aud_novas, 0,
        "id já copiado antes do crash não deve ser reinserido"
    );

    let qtd2: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'teste.concorrente'")
            .fetch_one(b.pool_eventos())
            .await
            .unwrap();
    assert_eq!(
        qtd2, 40,
        "contagem deve continuar exatamente 40 após recovery de crash"
    );
}

/// Achados alto #4 e médios #7 e #8:
/// (4) `papel_area = "dono"` -> `400` (não `500` no CHECK); `papel_area = "administrador"` -> `201`/`200`;
/// (7) `POST /api/v1/sessoes` com mesma `Idempotency-Key` e `no` diferente -> `409 contrato.conflito_idempotencia`;
/// (8) Replay de `fila_offline` com a mesma `Idempotency-Key` após >24 h devolve o cache (`200`/`201`)
///     em vez de `409 fila.vencida`, enquanto nova chave devolve `409 fila.vencida`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r1_papel_area_idempotencia_no_e_replay_fila_offline_24h() {
    let dir_areas = tempfile::tempdir().unwrap();
    let raiz_areas = dir_areas.path().join("areas");
    std::fs::create_dir_all(raiz_areas.join("trabalho")).unwrap();
    let extra = format!(
        "raiz_areas = {:?}\narea_padrao = \"trabalho\"\n[[area]]\nid = \"trabalho\"\nnome = \"Trabalho\"\ncaminho = {:?}\ncor = \"azul\"\n",
        raiz_areas.display().to_string(),
        raiz_areas.join("trabalho").display().to_string(),
    );
    let mut m = Mesa::nova("n2c0-r1", &extra).await;
    m.parear("ana").await;
    m.subir_motor().await;
    let no_a = m.no.clone().expect("no_a pareado");
    let p = m.srv.porta_api;
    let auth_ana = ("Authorization".into(), format!("Bearer {}", m.token("ana")));
    let auth_adm = ("Authorization".into(), format!("Bearer {}", m.token("adm")));

    // Cria segundo nó `no-b` no banco (acessível à `ana`) para testar conflito de `no` na idempotência.
    let no_b = "no-segundo-b".to_owned();
    let pool_n = abrir_sqlite(&m.srv.dados.join("bancos").join("nucleo.db"), false).await;
    let dados_no_b = json!({
        "no": no_b,
        "chave_publica": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "impressao_digital": "0000 0000 0000 0000 0000 0000 0000 0000",
        "dono": "ana",
        "autorizados": [],
        "estado": "ativo",
        "maquina": "maq-b",
        "usuario": "ana",
        "motor": "0.1.0",
        "ultimo_seq": 0,
        "epoca": null,
        "versao_incompativel": false,
        "ultimo_no_estado": null,
        "sinal_de_vida": null,
        "criado_em": "2026-12-01T00:00:00Z"
    })
    .to_string();
    sqlx::query(
        "INSERT INTO servico_nos (no_id, dono, estado, ultimo_seq, epoca, dados_json, criado_em, atualizado_em) \
         VALUES (?1, 'ana', 'ativo', 0, 0, ?2, '2026-12-01T00:00:00Z', 1700000000)",
    )
    .bind(&no_b)
    .bind(&dados_no_b)
    .execute(&pool_n)
    .await
    .unwrap();
    pool_n.close().await;

    // --- Achado #4: papel_area = "dono" -> 400; "administrador" -> 201 (POST) e 200 (PATCH) ---
    let (st_dono, j_dono) = m
        .http(
            "POST",
            "/api/v1/areas",
            Some("adm"),
            Some(json!({
                "id": "area-dono-err",
                "nome": "Area Dono",
                "cor": "azul",
                "membros": [{"pessoa": "adm", "papel_area": "dono"}]
            })),
        )
        .await;
    assert_eq!(
        st_dono, 400,
        "papel_area 'dono' deve retornar 400 (não 500): {j_dono}"
    );

    let (st_adm, j_adm) = m
        .http(
            "POST",
            "/api/v1/areas",
            Some("adm"),
            Some(json!({
                "id": "area-adm-ok",
                "nome": "Area Adm",
                "cor": "verde",
                "membros": [{"pessoa": "adm", "papel_area": "administrador"}]
            })),
        )
        .await;
    assert_eq!(
        st_adm, 201,
        "papel_area 'administrador' deve ser aceito no POST: {j_adm}"
    );

    let etag_adm = j_adm["area"]["etag"].as_str().unwrap().to_owned();
    let (st_patch, j_patch) = http_bruto(
        p,
        "PATCH",
        "/api/v1/areas/area-adm-ok",
        &[auth_adm.clone(), ("If-Match".into(), etag_adm)],
        Some(&json!({
            "nome": "Area Adm Editada",
            "membros": [{"pessoa": "adm", "papel_area": "administrador"}]
        })),
    )
    .await
    .unwrap();
    assert_eq!(
        st_patch, 200,
        "PATCH preservando membro 'administrador' deve retornar 200: {j_patch}"
    );

    // --- Achado #7: POST /api/v1/sessoes com mesma Idempotency-Key e `no` diferente -> 409 ---
    let key_sess = "r1-chave-no-diferente-001";
    let (st_s1, j_s1) = http_bruto(
        p,
        "POST",
        "/api/v1/sessoes",
        &[
            auth_ana.clone(),
            ("Idempotency-Key".into(), key_sess.into()),
        ],
        Some(&json!({
            "no": no_a,
            "area": "trabalho",
            "agente": "falso",
            "perfil": "teste",
            "pasta": &m.projeto,
            "modo": {"classe": "pergunta_sempre"},
            "primeiro_pedido": {"texto": "oi"}
        })),
    )
    .await
    .unwrap();
    assert_eq!(st_s1, 200, "abertura 1 falhou: {j_s1}");

    let (st_s2, j_s2) = http_bruto(
        p,
        "POST",
        "/api/v1/sessoes",
        &[
            auth_ana.clone(),
            ("Idempotency-Key".into(), key_sess.into()),
        ],
        Some(&json!({
            "no": no_b,
            "area": "trabalho",
            "agente": "falso",
            "perfil": "teste",
            "pasta": &m.projeto,
            "modo": {"classe": "pergunta_sempre"},
            "primeiro_pedido": {"texto": "oi"}
        })),
    )
    .await
    .unwrap();
    assert_eq!(
        st_s2, 409,
        "mesma Idempotency-Key com outro `no` deve dar 409 conflito: {j_s2}"
    );
    assert_eq!(j_s2["erro"]["codigo"], "contrato.conflito_idempotencia");

    // Garante que ao menos um evento foi gravado e entregue antes de testar `visto_ate_evento_id`.
    let sid = j_s1["resultado"]["sessao"].as_str().unwrap().to_owned();
    let mut f_ev = m
        .fluxo(&format!("/api/v1/sessoes/{sid}/fluxo"), "ana", None)
        .await;
    let _ = m.enviar("ana", &sid, "evento-base").await;
    let _ = f_ev.ate(20 * S, |e| e.dados["nome"] == "turno.fim").await;
    drop(f_ev);

    // --- Achado #8: replay de `fila_offline` após >24 h devolve 200/201 cacheado ---
    let (_, j_atual) = m
        .http("GET", "/api/v1/sessao-web/atual", Some("ana"), None)
        .await;
    let seq_str = j_atual["seq_atual"].as_str().unwrap().to_owned();
    let seq_num: i64 = seq_str.strip_prefix("g1:").unwrap().parse().unwrap();
    assert!(
        seq_num >= 1,
        "esperado ao menos 1 evento gravado: {j_atual}"
    );

    let key_item = "r1-fila-offline-replay-001";
    let corpo_item = json!({
        "texto": "Item enviado da fila offline antes das 24h",
        "area": "trabalho",
        "origem_entrada": "fila_offline",
        "visto_ate_evento_id": seq_str,
    });
    let (st_it1, j_it1) = http_bruto(
        p,
        "POST",
        "/api/orq/itens",
        &[
            auth_ana.clone(),
            ("Idempotency-Key".into(), key_item.into()),
        ],
        Some(&corpo_item),
    )
    .await
    .unwrap();
    assert!(
        st_it1 == 200 || st_it1 == 201,
        "criação de item falhou ({st_it1}): {j_it1}"
    );

    // Envelhece o evento em `eventos.db` para > 25 horas atrás.
    let pool_e = abrir_sqlite(&m.srv.dados.join("bancos").join("eventos.db"), false).await;
    let velho = servico::util::agora_unix() - (25 * 3600);
    reescrever_eventos_consumo_no_teste(
        &pool_e,
        "UPDATE eventos_consumo SET criado_em = ?1 WHERE seq_global <= ?2",
        &[velho, seq_num],
    )
    .await;
    pool_e.close().await;

    // Retry com a MESMA Idempotency-Key -> deve devolver o replay cacheado (200/201), NÃO 409 fila.vencida!
    let (st_it_replay, j_it_replay) = http_bruto(
        p,
        "POST",
        "/api/orq/itens",
        &[
            auth_ana.clone(),
            ("Idempotency-Key".into(), key_item.into()),
        ],
        Some(&corpo_item),
    )
    .await
    .unwrap();
    assert_eq!(
        st_it_replay, st_it1,
        "replay de fila_offline após 24 h deve devolver cache: {j_it_replay}"
    );

    // Nova Idempotency-Key com o mesmo evento velho -> 409 fila.vencida!
    let (st_it_novo, j_it_novo) = http_bruto(
        p,
        "POST",
        "/api/orq/itens",
        &[
            auth_ana.clone(),
            ("Idempotency-Key".into(), "r1-fila-offline-nova-002".into()),
        ],
        Some(&corpo_item),
    )
    .await
    .unwrap();
    assert_eq!(
        st_it_novo, 409,
        "nova chave após 24 h deve dar 409: {j_it_novo}"
    );
    assert_eq!(j_it_novo["erro"]["codigo"], "fila.vencida");

    // Também testa replay pós-24h em comando de sessão (`POST /api/v1/sessoes/{id}/mensagens`).
    let key_cmd = "r1-cmd-offline-replay-001";
    // Rejuvenesce temporariamente para o 1º envio passar, depois envelhece novamente.
    let pool_e2 = abrir_sqlite(&m.srv.dados.join("bancos").join("eventos.db"), false).await;
    reescrever_eventos_consumo_no_teste(
        &pool_e2,
        "UPDATE eventos_consumo SET criado_em = ?1 WHERE seq_global <= ?2",
        &[servico::util::agora_unix(), seq_num],
    )
    .await;
    pool_e2.close().await;

    let corpo_cmd = json!({
        "texto": "comando offline",
        "origem_entrada": "fila_offline",
        "visto_ate_evento_id": seq_str,
    });
    let (st_c1, j_c1) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        &[auth_ana.clone(), ("Idempotency-Key".into(), key_cmd.into())],
        Some(&corpo_cmd),
    )
    .await
    .unwrap();
    assert_eq!(st_c1, 200, "1o enviar falhou: {j_c1}");

    let pool_e3 = abrir_sqlite(&m.srv.dados.join("bancos").join("eventos.db"), false).await;
    reescrever_eventos_consumo_no_teste(
        &pool_e3,
        "UPDATE eventos_consumo SET criado_em = ?1 WHERE seq_global <= ?2",
        &[velho, seq_num],
    )
    .await;
    pool_e3.close().await;

    let (st_c_rep, j_c_rep) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        &[auth_ana.clone(), ("Idempotency-Key".into(), key_cmd.into())],
        Some(&corpo_cmd),
    )
    .await
    .unwrap();
    assert_eq!(
        st_c_rep, 200,
        "replay de mensagens após 24h deve retornar 200: {j_c_rep}"
    );
    assert_eq!(j_c_rep["repetida"], true, "{j_c_rep}");

    let (st_c_novo, j_c_novo) = http_bruto(
        p,
        "POST",
        &format!("/api/v1/sessoes/{sid}/mensagens"),
        &[
            auth_ana.clone(),
            ("Idempotency-Key".into(), "r1-cmd-offline-nova-002".into()),
        ],
        Some(&corpo_cmd),
    )
    .await
    .unwrap();
    assert_eq!(
        st_c_novo, 409,
        "nova chave após 24h deve dar 409: {j_c_novo}"
    );
    assert_eq!(j_c_novo["erro"]["codigo"], "fila.vencida");
}

/// Regressão produção (11/12/2026): `bancos/` em `0700` nunca deve ser afrouxado para `0750`
/// ao abrir/operar o conjunto de bancos (`abrir_conjunto_bancos`, snapshot pré-migração ou
/// `Banco::abrir_com_raiz`), garantindo que uma 2ª partida limpa passe por `pasta_privada`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bancos_0700_preservado_e_segunda_partida_limpa() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let bancos_dir = dir.path().join("bancos");
    let raiz_areas = dir.path().join("areas");
    std::fs::create_dir_all(&bancos_dir).unwrap();
    std::fs::create_dir_all(&raiz_areas).unwrap();
    std::fs::set_permissions(&bancos_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // 1ª partida do serviço.
    let b1 = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas))
        .expect("1ª partida deve abrir bancos/ 0700");
    let modo_pos_boot1 = std::fs::symlink_metadata(&bancos_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        modo_pos_boot1, 0o700,
        "bancos/ deve seguir 0700 após 1ª partida"
    );
    drop(b1);

    // Operação secundária pelo caminho direto da fundação (ex.: agenda/chaves importar, NucleoDominio::abrir)
    // + snapshot pré-migração em `bancos/backups/`.
    let conj = nucleo_fundacao::esquema::abrir_conjunto_bancos(&bancos_dir)
        .await
        .expect("abrir_conjunto_bancos sobre bancos/ 0700");
    let modo_pos_abrir = std::fs::symlink_metadata(&bancos_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        modo_pos_abrir, 0o700,
        "abrir_conjunto_bancos não pode mudar bancos/ para 0750"
    );

    let mut conn = conj.nucleo.pool.acquire().await.unwrap();
    let _snap = nucleo_fundacao::banco::snapshot_antes_de_migrar(
        &mut conn,
        &bancos_dir.join("nucleo.db"),
        nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO,
        nucleo_fundacao::esquema::VERSAO_ESQUEMA_NUCLEO + 1,
    )
    .await
    .expect("snapshot pré-migração");
    drop(conn);
    conj.fechar().await;

    let modo_pos_snap = std::fs::symlink_metadata(&bancos_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        modo_pos_snap, 0o700,
        "bancos/ deve continuar 0700 após snapshot pré-migração"
    );

    // 2ª partida limpa (simula `systemctl restart corppane-servico@prod`).
    let b2 = servico::banco::Banco::abrir_com_raiz(&bancos_dir, Some(&raiz_areas))
        .expect("2ª partida deve abrir bancos/ 0700 sem erro de pasta_privada");
    let modo_pos_boot2 = std::fs::symlink_metadata(&bancos_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        modo_pos_boot2, 0o700,
        "bancos/ deve seguir 0700 após 2ª partida"
    );
    drop(b2);
}
