//! I-2i: C5 versões (diff, restaurar), prévia de Office, sincronização da área e a idempotência
//! do C5 nas mutações de `arquivos.rs` (`crates/servico/src/c5_versoes.rs` + `arquivos.rs`).
//!
//! **Escritos e não rodados** (regra: a fatia não roda cargo); a I-2·Z roda e corrige.
//! Cobrem: login e permissão (membro, administrador, `so_apps`, serviço), `X-Nucleo-Acao` e
//! `Idempotency-Key` nas mutações novas, entrada inválida (sha, caminho, corpo), o `PUT conteudo`
//! repetido com a mesma chave sem gravar duas vezes, restaurar com Nível 3 em `PS-A7`, a rodada de
//! sync órfã reconciliada, a resposta do sync sem credencial e as rotas que seguem em `501`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::path::Path;
use std::process::Command;

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, concreto, origem, pedir,
    subir,
};
use nucleo_arquivos_eventos::c5::repositorio::TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S;
use serde_json::{Value, json};
use servico::c5_versoes::{ROTAS, ROTAS_PUBLICAS};

const AREA: &str = "/api/v1/areas/trabalho";
const COFRE_REF: &str = "cofre://SEGREDO_COFRE_I2I";
const TOKEN_RODADA: &str = "syncrun_tokenI2Inuncavolta0123";

fn idem(n: &str) -> (&'static str, String) {
    ("Idempotency-Key", format!("i2i-{n}-0123456789"))
}

async fn ler(a: &Ambiente, tok: &str, caminho: &str) -> Resp {
    pedir(a.porta, "GET", caminho, &[bearer(tok), origem()], None).await
}

/// Mutação completa: bearer, Origin, `X-Nucleo-Acao: 1` e `Idempotency-Key`.
async fn mudar(
    a: &Ambiente,
    tok: &str,
    metodo: &str,
    caminho: &str,
    chave: &str,
    corpo: Option<&Value>,
) -> Resp {
    let txt = corpo.map(Value::to_string);
    pedir(
        a.porta,
        metodo,
        caminho,
        &[bearer(tok), origem(), acao(), idem(chave)],
        txt.as_deref(),
    )
    .await
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.email=t@exemplo.invalid",
            "-c",
            "user.name=Teste",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

/// Grava uma linha de `versoes_sync_config` direto no banco (esquema oficial 051).
async fn gravar_sync(a: &Ambiente, habilitado: bool, estado: &str, rodada_desde: Option<i64>) {
    let agora = agora_s();
    let (token, iniciada) = match rodada_desde {
        Some(t) => (Some(TOKEN_RODADA), Some(t)),
        None => (None, None),
    };
    sqlx::query(
        "INSERT OR REPLACE INTO versoes_sync_config \
         (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
          cofre_ref, estado, rodada_token, rodada_iniciada_em, etag, atualizado_em) \
         VALUES ('trabalho', ?1, 0, 'https://github.com/exemplo/repo.git?segredo=naovolta#frag', \
                 'main', 15, 'ff_only', ?2, ?3, ?4, ?5, '\"sync-i2i\"', ?6)",
    )
    .bind(i64::from(habilitado))
    .bind(COFRE_REF)
    .bind(estado)
    .bind(token)
    .bind(iniciada)
    .bind(iniciada.unwrap_or(agora))
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
}

/// O seed põe todo membro como `operador`; a sincronização pede `administrador` na área.
async fn promover_adm_na_area(a: &Ambiente) {
    let n = sqlx::query(
        "UPDATE areas_membros SET papel_area = 'administrador' \
          WHERE area_id = 'trabalho' AND pessoa = 'adm'",
    )
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(n, 1, "membro adm da área trabalho");
}

async fn estado_sync_no_banco(a: &Ambiente) -> Option<String> {
    sqlx::query_scalar("SELECT estado FROM versoes_sync_config WHERE area_id = 'trabalho'")
        .fetch_optional(a.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

// ------------------------------------------------------------ login e costura

#[tokio::test]
async fn i2i_sem_login_da_401_e_sem_rotas_publicas() {
    let a = subir().await;
    assert!(ROTAS_PUBLICAS.is_empty());
    for (metodo, caminho) in ROTAS {
        let r = pedir(a.porta, metodo, &concreto(caminho), &[origem()], Some("{}")).await;
        assert_eq!(r.status, 401, "{metodo} {caminho}: {}", r.codigo());
    }
}

#[tokio::test]
async fn i2i_servico_e_so_apps_sao_recusados() {
    let a = subir().await;
    for tok in [TOK_SVC, TOK_SO_APPS] {
        let r = ler(&a, tok, &format!("{AREA}/versoes/sincronizacao")).await;
        assert_eq!(r.status, 403, "{tok}: {}", r.codigo());
        let r = ler(
            &a,
            tok,
            &format!("{AREA}/arquivos/versoes/abcdef1/diff?caminho=docs/ok.txt"),
        )
        .await;
        assert_eq!(r.status, 403, "{tok}: {}", r.codigo());
        let r = ler(
            &a,
            tok,
            &format!("{AREA}/arquivos/office/previa?caminho=docs/p.csv"),
        )
        .await;
        assert_eq!(r.status, 403, "{tok}: {}", r.codigo());
    }
}

// ------------------------------------------------------------ idempotência do C5 em arquivos.rs

#[tokio::test]
async fn i2i_put_conteudo_repetido_com_a_mesma_chave_nao_grava_duas_vezes() {
    let a = subir().await;
    let arq = a.raiz_trabalho.join("docs/ok.txt");
    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/texto?caminho=docs/ok.txt"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    let etag0 = r.json()["etag"].as_str().unwrap().to_owned();

    let corpo = json!({"caminho": "docs/ok.txt", "conteudo": "versao-1\n", "etag_base": etag0});
    let cab = [bearer(TOK_BOB), origem(), idem("put-ok")];
    let r1 = pedir(
        a.porta,
        "PUT",
        &format!("{AREA}/arquivos/conteudo"),
        &cab,
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r1.status, 200, "{}", r1.codigo());
    let etag1 = r1.json()["etag"].as_str().unwrap().to_owned();
    assert_eq!(std::fs::read_to_string(&arq).unwrap(), "versao-1\n");

    // Alguém muda o arquivo por fora; a repetição com a mesma chave e o mesmo corpo devolve a
    // resposta gravada e NÃO grava de novo (o disco continua com a mudança de fora).
    std::fs::write(&arq, "mudanca-de-fora\n").unwrap();
    let r2 = pedir(
        a.porta,
        "PUT",
        &format!("{AREA}/arquivos/conteudo"),
        &cab,
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r2.status, 200, "{}", r2.codigo());
    assert_eq!(r2.json()["etag"], etag1);
    assert_eq!(std::fs::read_to_string(&arq).unwrap(), "mudanca-de-fora\n");

    // Mesma chave com outro corpo: 409, sem gravar.
    let outro = json!({"caminho": "docs/ok.txt", "conteudo": "versao-2\n", "etag_base": etag1});
    let r3 = pedir(
        a.porta,
        "PUT",
        &format!("{AREA}/arquivos/conteudo"),
        &cab,
        Some(&outro.to_string()),
    )
    .await;
    assert_eq!(r3.status, 409);
    assert_eq!(r3.codigo(), "contrato.conflito_idempotencia");
    assert_eq!(std::fs::read_to_string(&arq).unwrap(), "mudanca-de-fora\n");

    // A linha está em `idempotencia_http` (C5), uma só, com a resposta 200.
    let (n, status): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), MAX(status_http) FROM idempotencia_http \
         WHERE pessoa = 'bob' AND metodo = 'PUT' AND rota = '/api/v1/areas/trabalho/arquivos/conteudo'",
    )
    .fetch_one(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!((n, status), (1, 200));
}

#[tokio::test]
async fn i2i_chave_curta_e_normalizada_e_criar_repetido_nao_recria() {
    let a = subir().await;
    let corpo = json!({"caminho": "docs/novo.txt", "tipo": "arquivo", "conteudo": "x"}).to_string();
    // Chave de 5 caracteres: fora do CHECK 16..128 da 049; vira `k256:<48 hex>` como no banco.
    let cab = [
        bearer(TOK_BOB),
        origem(),
        ("Idempotency-Key", "curta".to_owned()),
    ];
    let r1 = pedir(
        a.porta,
        "POST",
        &format!("{AREA}/arquivos/criar"),
        &cab,
        Some(&corpo),
    )
    .await;
    assert_eq!(r1.status, 201, "{}", r1.codigo());
    let r2 = pedir(
        a.porta,
        "POST",
        &format!("{AREA}/arquivos/criar"),
        &cab,
        Some(&corpo),
    )
    .await;
    assert_eq!(
        r2.status,
        201,
        "replay, não 409 de item existente: {}",
        r2.codigo()
    );
    assert_eq!(r1.json()["etag"], r2.json()["etag"]);
    let chave: String = sqlx::query_scalar(
        "SELECT idempotency_key FROM idempotencia_http \
         WHERE pessoa = 'bob' AND metodo = 'POST' AND rota = '/api/v1/areas/trabalho/arquivos/criar'",
    )
    .fetch_one(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert!(chave.starts_with("k256:") && chave.len() == 53, "{chave}");
}

// ------------------------------------------------------------ diff

#[tokio::test]
async fn i2i_diff_de_versao() {
    let a = subir().await;
    let raiz = a.raiz_trabalho.clone();
    git(&raiz, &["init", "-q"]);
    git(&raiz, &["add", "docs/ok.txt"]);
    git(&raiz, &["commit", "-q", "-m", "primeiro"]);
    let sha_criou = git(&raiz, &["rev-parse", "HEAD"]);
    std::fs::write(raiz.join("docs/ok.txt"), "linha-nova-i2i\n").unwrap();
    git(&raiz, &["commit", "-q", "-am", "segundo"]);
    let sha_alterou = git(&raiz, &["rev-parse", "HEAD"]);

    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/versoes/{sha_alterou}/diff?caminho=docs/ok.txt"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    let j = r.json();
    assert_eq!(j["sha"], sha_alterou);
    assert_eq!(j["estado"], "alterado");
    assert!(j["diff"].as_str().unwrap().contains("+linha-nova-i2i"));
    assert_eq!(j["truncado"], false);
    assert!(j["sinais_texto"].as_array().unwrap().is_empty());

    // sha curto do commit que criou o arquivo.
    let r = ler(
        &a,
        TOK_BOB,
        &format!(
            "{AREA}/arquivos/versoes/{}/diff?caminho=docs/ok.txt",
            &sha_criou[..10]
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    assert_eq!(r.json()["estado"], "criado");
    assert_eq!(r.json()["sha"], sha_criou);

    // sha inválido: 400 (maiúsculas, curto demais, não hex).
    for ruim in [
        "ABCDEF1",
        "abc",
        "zzzzzzz",
        &sha_alterou.to_ascii_uppercase(),
    ] {
        let r = ler(
            &a,
            TOK_BOB,
            &format!("{AREA}/arquivos/versoes/{ruim}/diff?caminho=docs/ok.txt"),
        )
        .await;
        assert_eq!(r.status, 400, "{ruim}: {}", r.codigo());
        assert_eq!(r.codigo(), "versoes.sha_invalido");
    }
    // sha bem formado e inexistente: 404.
    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/versoes/abcdef1234/diff?caminho=docs/ok.txt"),
    )
    .await;
    assert_eq!(r.status, 404, "{}", r.codigo());
    // Caminho fora da regra: sem caminho, `..` e `.git` nunca dão 200.
    for cam in ["", "../fora.txt", ".git/config"] {
        let r = ler(
            &a,
            TOK_BOB,
            &format!("{AREA}/arquivos/versoes/{sha_alterou}/diff?caminho={cam}"),
        )
        .await;
        assert!(
            matches!(r.status, 400 | 404),
            "{cam:?}: {} {}",
            r.status,
            r.codigo()
        );
    }
}

// ------------------------------------------------------------ prévia de Office

#[tokio::test]
async fn i2i_previa_office_csv_literal_e_office_binario_501() {
    let a = subir().await;
    std::fs::write(
        a.raiz_trabalho.join("docs/p.csv"),
        "nome,valor\n=1+1,\"com, virgula\"\n",
    )
    .unwrap();
    std::fs::write(a.raiz_trabalho.join("docs/p.xlsx"), b"PK\x03\x04").unwrap();

    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/office/previa?caminho=docs/p.csv"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    let j = r.json();
    assert_eq!(j["formato"], "csv");
    assert_eq!(j["celulas_sempre_literais"], true);
    assert_eq!(j["linhas"][1][0], "=1+1");
    assert_eq!(j["linhas"][1][1], "com, virgula");
    assert_eq!(j["total_linhas"], 2);

    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/office/previa?caminho=docs/p.xlsx"),
    )
    .await;
    assert_eq!(r.status, 501);
    assert_eq!(r.codigo(), "servidor.nao_ligado");

    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/office/previa?caminho=docs/ok.txt"),
    )
    .await;
    assert_eq!(r.status, 415);
    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/office/previa?caminho=docs/p.csv&pagina=0"),
    )
    .await;
    assert_eq!(r.status, 400);
    let r = ler(
        &a,
        TOK_BOB,
        &format!("{AREA}/arquivos/office/previa?caminho=docs/falta.csv"),
    )
    .await;
    assert_eq!(r.status, 404);
}

// ------------------------------------------------------------ restaurar

#[tokio::test]
async fn i2i_restaurar_checagens_nivel3_em_ps_a7_e_501() {
    let a = subir().await;
    let rota = format!("{AREA}/arquivos/versoes/restaurar");
    let ok = json!({"caminho": "docs/ok.txt", "sha": "abcdef1"});

    // Sem X-Nucleo-Acao: 403; sem Idempotency-Key: 400.
    let r = pedir(
        a.porta,
        "POST",
        &rota,
        &[bearer(TOK_BOB), origem(), idem("rest-1")],
        Some(&ok.to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.codigo());
    let r = pedir(
        a.porta,
        "POST",
        &rota,
        &[bearer(TOK_BOB), origem(), acao()],
        Some(&ok.to_string()),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.codigo());

    // Entrada inválida.
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        &rota,
        "rest-2",
        Some(&json!({"caminho": "docs/ok.txt", "sha": "XYZ"})),
    )
    .await;
    assert_eq!(r.codigo(), "versoes.sha_invalido");
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        &rota,
        "rest-3",
        Some(&json!({"caminho": "../fora", "sha": "abcdef1"})),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.codigo());
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        &rota,
        "rest-4",
        Some(&json!({"caminho": "docs/ok.txt", "sha": "abcdef1", "extra": 1})),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.codigo());

    // `.git` e trancado: 403.
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        &rota,
        "rest-5",
        Some(&json!({"caminho": ".git/config", "sha": "abcdef1"})),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.codigo());

    // PS-A7: membro é recusado; administrador cai no executor ausente (501, nunca 200), com a
    // prova que a rota vai pedir quando houver executor (Z8).
    let ps_a7 = json!({"caminho": ".github/workflows/ci.yml", "sha": "abcdef1"});
    let r = mudar(&a, TOK_BOB, "POST", &rota, "rest-6", Some(&ps_a7)).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.codigo(), "arquivo.execucao_automatica");
    let r = mudar(&a, TOK_ADM, "POST", &rota, "rest-7", Some(&ps_a7)).await;
    assert_eq!(r.status, 501);
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "executor_ausente");
    assert_eq!(
        r.json()["erro"]["detalhes"]["prova_exigida"],
        "nivel3_admin"
    );

    // Caminho comum: checagens passam e não há executor (501), sem mexer no disco.
    let antes = std::fs::read(a.raiz_trabalho.join("docs/ok.txt")).unwrap();
    let r = mudar(&a, TOK_BOB, "POST", &rota, "rest-8", Some(&ok)).await;
    assert_eq!(r.status, 501);
    assert_eq!(r.json()["erro"]["detalhes"]["motivo"], "executor_ausente");
    assert_eq!(
        std::fs::read(a.raiz_trabalho.join("docs/ok.txt")).unwrap(),
        antes
    );
}

// ------------------------------------------------------------ sincronização

#[tokio::test]
async fn i2i_ler_sincronizacao_sem_credencial() {
    let a = subir().await;
    let rota = format!("{AREA}/versoes/sincronizacao");
    let r = ler(&a, TOK_BOB, &rota).await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    let j = r.json();
    assert_eq!(j["habilitado"], false);
    assert_eq!(j["estado"], "inativo");
    assert_eq!(j["nada_perdido"], true);

    gravar_sync(&a, true, "ok", None).await;
    let r = ler(&a, TOK_BOB, &rota).await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    let j = r.json();
    assert_eq!(j["habilitado"], true);
    assert_eq!(j["estado"], "ok");
    assert_eq!(j["remoto_seguro"], "https://github.com/exemplo/repo.git");
    assert_eq!(j["etag"], "\"sync-i2i\"");
    let texto = String::from_utf8_lossy(&r.corpo).into_owned();
    for proibido in [
        "cofre_ref",
        "SEGREDO_COFRE_I2I",
        "segredo=naovolta",
        "rodada_token",
    ] {
        assert!(!texto.contains(proibido), "vazou {proibido}: {texto}");
    }
}

#[tokio::test]
async fn i2i_rodada_de_sync_orfa_reconcilia() {
    let a = subir().await;
    let agora = agora_s();
    gravar_sync(
        &a,
        true,
        "rodando",
        Some(agora - TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S - 60),
    )
    .await;
    // A mesma chamada que `c5_versoes::manutencao` faz a cada 30 s.
    let rec = a
        .nucleo
        .c5
        .reconciliar_rodadas_sync_orfas(agora, TIMEOUT_RODADA_SYNC_ORFA_PADRAO_S)
        .await
        .unwrap();
    assert_eq!(rec.len(), 1);
    let r = ler(&a, TOK_BOB, &format!("{AREA}/versoes/sincronizacao")).await;
    assert_eq!(r.status, 200, "{}", r.codigo());
    assert_ne!(r.json()["estado"], "rodando");
    assert!(!String::from_utf8_lossy(&r.corpo).contains(TOKEN_RODADA));
}

#[tokio::test]
async fn i2i_salvar_e_pausar_sincronizacao_pedem_admin_e_nivel3() {
    let a = subir().await;
    let rota = format!("{AREA}/versoes/sincronizacao");
    let cfg = json!({
        "habilitado": true,
        "remoto_url": "https://github.com/exemplo/repo.git",
        "ramo": "main",
        "intervalo_min": 15,
        "cofre_ref": "cofre://GITHUB_TOKEN",
    });
    let r = mudar(&a, TOK_BOB, "PUT", &rota, "sync-1", Some(&cfg)).await;
    assert_eq!(r.status, 403, "{}", r.codigo());

    // Credencial embutida na URL: 400 e a resposta não ecoa a credencial.
    let com_cred = json!({
        "habilitado": true,
        "remoto_url": "https://usuario:senhaI2I@github.com/exemplo/repo.git",
        "ramo": "main",
    });
    let r = mudar(&a, TOK_ADM, "PUT", &rota, "sync-2", Some(&com_cred)).await;
    assert_eq!(r.status, 400, "{}", r.codigo());
    assert!(!String::from_utf8_lossy(&r.corpo).contains("senhaI2I"));
    // Ramo inválido: 400.
    let r = mudar(
        &a,
        TOK_ADM,
        "PUT",
        &rota,
        "sync-3",
        Some(&json!({"habilitado": false, "ramo": "../x"})),
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.codigo());

    // Válido, mas o adm é `operador` na área (seed): 403 antes da prova (Z8).
    let r = mudar(&a, TOK_ADM, "PUT", &rota, "sync-4", Some(&cfg)).await;
    assert_eq!(r.status, 403, "{}", r.codigo());
    assert_eq!(r.codigo(), "area.requer_administrador");
    assert_eq!(estado_sync_no_banco(&a).await, None);
    // Administrador da área sem `desafio_id`: a prova de Nível 3 é pedida, nada gravado.
    promover_adm_na_area(&a).await;
    let r = mudar(&a, TOK_ADM, "PUT", &rota, "sync-5", Some(&cfg)).await;
    assert_eq!(r.status, 403, "{}", r.codigo());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    assert_eq!(estado_sync_no_banco(&a).await, None);

    // Pausar: membro 403; sem `pausado` 400; administrador sem prova 403 (Nível 3).
    let pausar = format!("{AREA}/versoes/sincronizacao/pausar");
    let r = mudar(
        &a,
        TOK_BOB,
        "POST",
        &pausar,
        "pau-1",
        Some(&json!({"pausado": true})),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.codigo());
    let r = mudar(&a, TOK_ADM, "POST", &pausar, "pau-2", Some(&json!({}))).await;
    assert_eq!(r.status, 400, "{}", r.codigo());
    let r = mudar(
        &a,
        TOK_ADM,
        "POST",
        &pausar,
        "pau-3",
        Some(&json!({"pausado": true})),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.codigo());
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    // Sem X-Nucleo-Acao: 403.
    let r = pedir(
        a.porta,
        "POST",
        &pausar,
        &[bearer(TOK_ADM), origem(), idem("pau-4")],
        Some("{\"pausado\":true}"),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.codigo());
}

#[tokio::test]
async fn i2i_sincronizar_dispara_orq_envio_202_idempotente_e_finaliza() {
    let a = subir().await;
    let rota = format!("{AREA}/versoes/sincronizar");
    let r = mudar(&a, TOK_BOB, "POST", &rota, "sinc-1", None).await;
    assert_eq!(r.status, 404, "{}", r.codigo());
    assert_eq!(r.codigo(), "versoes.sync_nao_configurado");

    gravar_sync(&a, false, "inativo", None).await;
    let r = mudar(&a, TOK_BOB, "POST", &rota, "sinc-2", None).await;
    assert_eq!(r.status, 409);
    assert_eq!(r.codigo(), "versoes.sync_inativo");

    gravar_sync(&a, true, "ok", None).await;
    let r = mudar(&a, TOK_BOB, "POST", &rota, "sinc-3", None).await;
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.corpo));
    let j = r.json();
    assert_eq!(j["ok"], true);
    let exec_id = j["execucao_id"].as_str().expect("execucao_id presente");
    assert!(exec_id.starts_with("sync-"));
    // Nunca vaza rodada_token nem cofre_ref na resposta.
    let corpo_txt = String::from_utf8_lossy(&r.corpo);
    assert!(!corpo_txt.contains("syncrun_"));
    assert!(!corpo_txt.contains("SEGREDO_COFRE_I2I"));

    // Repetir com a mesma Idempotency-Key devolve o mesmo 202 sem disparar segunda rodada.
    let r_rep = mudar(&a, TOK_BOB, "POST", &rota, "sinc-3", None).await;
    assert_eq!(r_rep.status, 202);
    assert_eq!(r_rep.json()["execucao_id"], exec_id);

    // Nova chave em seguida recebe 409 (em andamento) ou 429 (taxa 1/15s).
    let r2 = mudar(&a, TOK_BOB, "POST", &rota, "sinc-4", None).await;
    assert!(
        matches!(r2.status, 409 | 429),
        "esperado 409 ou 429 na 2a chamada imediata, veio {}",
        r2.status
    );

    // Aguarda a tarefa em background fechar a rodada no banco (chave ausente no Cofre → pausado_erro).
    let mut est_final = None;
    for _ in 0..40 {
        let est = estado_sync_no_banco(&a).await;
        if est.as_deref() != Some("rodando") {
            est_final = est;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(est_final.as_deref(), Some("pausado_erro"));

    // Sem Idempotency-Key: 400.
    let r = pedir(
        a.porta,
        "POST",
        &rota,
        &[bearer(TOK_BOB), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r.status, 400, "{}", r.codigo());
}

#[tokio::test]
async fn i2i_sincronizar_r2_cofre_externo_501_pasta_ausente_sem_lock_orfao_e_cofre_restrito() {
    use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
    use nucleo_arquivos_eventos::c5::repositorio::{EscopoChaveC5, PedidoSalvarChave};

    let a = subir().await;
    let rota = format!("{AREA}/versoes/sincronizar");
    let agora = agora_s();

    // 1) A8(a): pass:// e op:// NÃO viram None silenciosamente — respondem 501 servidor.nao_ligado
    //    e nunca travam versoes_sync_config em 'rodando'.
    for (idx, ref_ext) in ["op://Cofre/Github/token", "pass://Time/github"]
        .iter()
        .enumerate()
    {
        sqlx::query(
            "INSERT OR REPLACE INTO versoes_sync_config \
             (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
              cofre_ref, estado, rodada_token, rodada_iniciada_em, etag, atualizado_em) \
             VALUES ('trabalho', 1, 0, 'https://github.com/exemplo/repo.git', \
                     'main', 15, 'rebase', ?1, 'ok', NULL, NULL, '\"sync-ext\"', ?2)",
        )
        .bind(ref_ext)
        .bind(agora)
        .execute(a.srv.banco.pool_nucleo())
        .await
        .unwrap();

        let r = mudar(&a, TOK_BOB, "POST", &rota, &format!("ext-{idx}"), None).await;
        assert_eq!(
            r.status,
            501,
            "cofre externo {ref_ext} deve devolver 501: {}",
            String::from_utf8_lossy(&r.corpo)
        );
        assert_eq!(r.codigo(), "servidor.nao_ligado");
        assert_eq!(
            r.json()["erro"]["detalhes"]["motivo"],
            "cofre_externo_nao_ligado"
        );
        assert_eq!(
            estado_sync_no_banco(&a).await.as_deref(),
            Some("ok"),
            "falha 501 não pode deixar lock CAS preso em rodando"
        );
    }

    // 2) M1: Pasta da área ausente retorna 404 SEM adquirir lock CAS em 'rodando'.
    sqlx::query(
        "INSERT OR REPLACE INTO versoes_sync_config \
         (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
          cofre_ref, estado, rodada_token, rodada_iniciada_em, etag, atualizado_em) \
         VALUES ('trabalho', 1, 0, 'https://github.com/exemplo/repo.git', 'main', 15, 'ff_only', \
                 NULL, 'ok', NULL, NULL, '\"sync-dir\"', ?1)",
    )
    .bind(agora)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let backup_dir = a.raiz_trabalho.with_extension("bak-m1");
    std::fs::rename(&a.raiz_trabalho, &backup_dir).unwrap();
    let r_404 = mudar(&a, TOK_BOB, "POST", &rota, "m1-ausente", None).await;
    std::fs::rename(&backup_dir, &a.raiz_trabalho).unwrap();
    assert_eq!(
        r_404.status,
        404,
        "pasta ausente deve dar 404: {}",
        String::from_utf8_lossy(&r_404.corpo)
    );
    assert_eq!(
        estado_sync_no_banco(&a).await.as_deref(),
        Some("ok"),
        "pasta ausente não pode deixar lock CAS preso em rodando"
    );

    // 3) A8(c): Operador (TOK_BOB, Membro) dispara sync com PAT em cofre restrito (sem acesso
    //    direto de Bob em cofres_acessos). A resolução usa o contexto da área e finaliza em 'ok'!
    git(&a.raiz_trabalho, &["init", "-q", "-b", "main"]);
    git(&a.raiz_trabalho, &["add", "docs/ok.txt"]);
    git(&a.raiz_trabalho, &["commit", "-q", "-m", "inicial"]);

    sqlx::query(
        "INSERT INTO cofres_externos \
         (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
          cofres_visiveis_json, ultimo_teste_em, ultimo_erro_sanitizado, criado_por, \
          criado_em, atualizado_em, etag) \
         VALUES ('cfr_sync_restrito', 'Sync Restrito', 'local_hkdf', 'restrito', NULL, 5, \
                 NULL, 'ativo', '[]', ?1, NULL, 'adm', ?1, ?1, '\"cfr-sync\"')",
    )
    .bind(agora)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    a.nucleo
        .c5
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            true,
            &a.nucleo.cofre,
            &PedidoSalvarChave {
                nome: "PAT_SYNC_AREA".to_owned(),
                escopo: EscopoChaveC5::Restrito,
                dono_ou_app_id: Some("cfr_sync_restrito".to_owned()),
                cofre_id: "cfr_sync_restrito".to_owned(),
                valor: "ghp_TokenRestritoDaArea12345".to_owned(),
                servico: "github".to_owned(),
                finalidade: "sync".to_owned(),
                expira_em: None,
            },
            agora,
        )
        .await
        .unwrap();

    // Usa https://127.0.0.1:1/remoto.git (válido pelo CHECK de versoes_sync_config e recusa
    // conexão local em milissegundos sem depender de rede externa). Se a resolução do PAT no
    // cofre restrito falhasse por papel Membro, o erro seria "Credencial do cofre indisponível"
    // antes mesmo de invocar o git; com a resolução no contexto da área, ela passa e chega ao git.
    use base64::Engine as _;
    let remoto_local = "https://127.0.0.1:1/remoto.git";

    sqlx::query(
        "INSERT OR REPLACE INTO versoes_sync_config \
         (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
          cofre_ref, estado, rodada_token, rodada_iniciada_em, etag, atualizado_em) \
         VALUES ('trabalho', 1, 0, ?1, 'main', 15, 'rebase', 'cofre://PAT_SYNC_AREA', \
                 'ok', NULL, NULL, '\"sync-rest\"', ?2)",
    )
    .bind(remoto_local)
    .bind(agora - 60)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();

    let r_bob = mudar(&a, TOK_BOB, "POST", &rota, "bob-restrito", None).await;
    assert_eq!(
        r_bob.status,
        202,
        "operador deve conseguir disparar sync com PAT em cofre restrito: {}",
        String::from_utf8_lossy(&r_bob.corpo)
    );
    let mut est_final = None;
    for _ in 0..80 {
        let est = estado_sync_no_banco(&a).await;
        if est.as_deref() != Some("rodando") {
            est_final = est;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let pat_esperado = "ghp_TokenRestritoDaArea12345";
    let b64_esperado =
        base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{pat_esperado}"));
    assert_eq!(est_final.as_deref(), Some("pausado_erro"));
    let ultimo_erro: Option<String> = sqlx::query_scalar(
        "SELECT ultimo_erro_motivo FROM versoes_sync_config WHERE area_id = 'trabalho'",
    )
    .fetch_one(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let msg_erro = ultimo_erro.unwrap_or_default();
    assert!(
        !msg_erro.contains("Credencial do cofre") && msg_erro.contains("git falhou"),
        "PAT do cofre restrito deve ser resolvido no contexto da área para Membro (chegando ao git): {msg_erro}"
    );
    assert!(
        !msg_erro.contains(pat_esperado) && !msg_erro.contains(&b64_esperado),
        "erro de sync não pode vazar PAT nem Base64: {msg_erro}"
    );

    // Contraste negativo: chave inexistente falha na resolução do cofre (nunca cai para None).
    sqlx::query(
        "INSERT OR REPLACE INTO versoes_sync_config \
         (area_id, habilitado, pausado, remoto_url, ramo, intervalo_min, modo_integracao, \
          cofre_ref, estado, rodada_token, rodada_iniciada_em, etag, atualizado_em) \
         VALUES ('trabalho', 1, 0, ?1, 'main', 15, 'rebase', 'cofre://CHAVE_INEXISTENTE', \
                 'ok', NULL, NULL, '\"sync-miss\"', ?2)",
    )
    .bind(remoto_local)
    .bind(agora - 60)
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r_miss = mudar(&a, TOK_BOB, "POST", &rota, "bob-chave-ausente", None).await;
    assert_eq!(r_miss.status, 202);
    for _ in 0..80 {
        let est = estado_sync_no_banco(&a).await;
        if est.as_deref() != Some("rodando") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let erro_miss: Option<String> = sqlx::query_scalar(
        "SELECT ultimo_erro_motivo FROM versoes_sync_config WHERE area_id = 'trabalho'",
    )
    .fetch_one(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert!(
        erro_miss
            .as_deref()
            .is_some_and(|m| m.contains("Credencial do cofre")),
        "chave ausente deve falhar na resolução do cofre: {erro_miss:?}"
    );
}
