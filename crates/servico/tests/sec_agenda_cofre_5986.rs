//! Regressão de segurança (Achados #7 e #9):
//! - #7: Rotinas/scripts da agenda C6 revalidam acesso ativo à área (`areas_srv.autorizar_ativa`)
//!   em listagem, detalhe/histórico/logs e mutações (`404` sem oráculo para ex-membro/rebaixado).
//! - #9: `EstadoAgentes` e `chaves_importar` usam o mesmo resolvedor de cofre de `NucleoDominio`
//!   (`$CREDENTIALS_DIRECTORY` + rotação `versao_ativa` / `anteriores`), sem gerar `cofre.key`
//!   espúrio em `pasta_dados/nucleo-n2`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use i2_comum::{Ambiente, TOK_ADM, TOK_ANA, TOK_BOB, acao, bearer, origem, pedir, subir};
use nucleo_agenda::c6::execucao::ModoExecScript;
use nucleo_agenda::c6::repositorio::NovoScriptC6;
use nucleo_fundacao::Cofre;
use nucleo_fundacao::chave_mestra::VAR_CREDENCIAIS_SYSTEMD;
use serde_json::Value;

const AREA_RESTRITA: &str = "area-sec-5986";

async fn semear_area_restrita(amb: &Ambiente) {
    let agora = servico::util::agora_unix();
    let pasta_area = amb._tmp.path().join("areas").join(AREA_RESTRITA);
    std::fs::create_dir_all(&pasta_area).expect("criar pasta area-sec-5986");
    sqlx::query(
        "INSERT OR IGNORE INTO areas \
         (id, nome, descricao, raiz_rel, cor, arquivada, politica_acesso, criado_em, atualizado_em) \
         VALUES (?1, 'Area Sec 5986', '', ?1, 'azul', 0, 'lista', ?2, ?2)",
    )
    .bind(AREA_RESTRITA)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("inserir area restrita");

    for (pessoa, papel) in [
        ("adm", "administrador"),
        ("ana", "operador"),
        ("bob", "operador"),
    ] {
        sqlx::query(
            "INSERT OR REPLACE INTO areas_membros \
             (area_id, pessoa, papel_area, adicionado_por, adicionado_em) \
             VALUES (?1, ?2, ?3, 'adm', ?4)",
        )
        .bind(AREA_RESTRITA)
        .bind(pessoa)
        .bind(papel)
        .bind(agora)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("inserir membro na area restrita");
    }
}

async fn semear_item_na_area(
    amb: &Ambiente,
    id: &str,
    tipo: &str,
    pessoa: &str,
    area_id: &str,
    etag: &str,
) {
    let agora = servico::util::agora_unix();
    sqlx::query(
        "INSERT INTO agenda_itens \
         (id, tipo, pessoa, area_id, slug, nome, cron_expr, etag, criado_em, atualizado_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'Item Sec 5986', '0 8 * * *', ?6, ?7, ?7)",
    )
    .bind(id)
    .bind(tipo)
    .bind(pessoa)
    .bind(area_id)
    .bind(format!("slug-{id}"))
    .bind(etag)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("semear agenda_itens");
}

async fn semear_script_espec(amb: &Ambiente, id: &str) {
    amb.nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: id.to_owned(),
                modo_exec: ModoExecScript::Argv,
                executavel: "/usr/bin/env".to_owned(),
                args: vec!["true".to_owned()],
                comando_shell: String::new(),
                cwd_rel: "scripts".to_owned(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            servico::util::agora_unix(),
        )
        .await
        .expect("salvar proposta script");
}

fn contem_id(lista: &Value, id: &str) -> bool {
    lista
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v["id"].as_str() == Some(id)))
}

#[tokio::test]
async fn c6_ex_membro_e_rebaixado_perdem_acesso_a_rotina_e_script_da_area() {
    let amb = subir().await;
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

    semear_area_restrita(&amb).await;

    let rot_ana = "rot-sec-ana-1";
    let scr_ana = "scr-sec-ana-1";
    let rot_bob = "rot-sec-bob-1";
    semear_item_na_area(&amb, rot_ana, "rotina_agente", "ana", AREA_RESTRITA, "e-r1").await;
    semear_item_na_area(&amb, scr_ana, "script", "ana", AREA_RESTRITA, "e-s1").await;
    semear_script_espec(&amb, scr_ana).await;
    semear_item_na_area(&amb, rot_bob, "rotina_agente", "bob", AREA_RESTRITA, "e-b1").await;

    // 1) Membro ativo (ana) lista, lê histórico/logs e pausa/liga a própria rotina.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas",
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(contem_id(&r.json()["rotinas"], rot_ana));

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/scripts",
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(contem_id(&r.json()["scripts"], scr_ana));

    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/agenda/rotinas/{rot_ana}/execucoes"),
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);

    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/agenda/scripts/{scr_ana}/logs"),
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);

    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/rotinas/{rot_ana}/pausar"),
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            ("If-Match", "e-r1".to_owned()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let etag_pausada = r.json()["etag"].as_str().unwrap().to_owned();

    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/rotinas/{rot_ana}/ligar"),
        &[
            bearer(TOK_ANA),
            origem(),
            acao(),
            ("If-Match", etag_pausada.clone()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let etag_ligada = r.json()["etag"].as_str().unwrap().to_owned();

    // 2) Rebaixada para `somente_leitura`: leitura segue ok, escrita dá 404 sem oráculo.
    sqlx::query(
        "UPDATE areas_membros SET papel_area = 'somente_leitura' WHERE area_id = ?1 AND pessoa = 'ana'",
    )
    .bind(AREA_RESTRITA)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .expect("rebaixar ana");

    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/agenda/rotinas/{rot_ana}/execucoes"),
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);

    for (metodo, caminho) in [
        ("POST", format!("/api/v1/agenda/rotinas/{rot_ana}/pausar")),
        ("POST", format!("/api/v1/agenda/rotinas/{rot_ana}/ligar")),
        ("DELETE", format!("/api/v1/agenda/rotinas/{rot_ana}")),
    ] {
        let r = pedir(
            amb.porta,
            metodo,
            &caminho,
            &[
                bearer(TOK_ANA),
                origem(),
                acao(),
                ("If-Match", etag_ligada.clone()),
            ],
            None,
        )
        .await;
        assert_eq!(
            r.status, 404,
            "{metodo} {caminho} deve responder 404 para somente_leitura"
        );
        assert_eq!(r.codigo(), "agenda.item_nao_encontrado");
    }

    // 3) Removida da área: perde leitura, listagem e mutações (404 sem oráculo).
    sqlx::query("DELETE FROM areas_membros WHERE area_id = ?1 AND pessoa = 'ana'")
        .bind(AREA_RESTRITA)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .expect("remover ana da area");

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas",
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        !contem_id(&r.json()["rotinas"], rot_ana),
        "ex-membro não deve listar rotina da área removida"
    );

    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/scripts",
        &[bearer(TOK_ANA)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        !contem_id(&r.json()["scripts"], scr_ana),
        "ex-membro não deve listar script da área removida"
    );

    for (metodo, caminho) in [
        ("GET", format!("/api/v1/agenda/rotinas/{rot_ana}/execucoes")),
        ("GET", format!("/api/v1/agenda/scripts/{scr_ana}/logs")),
    ] {
        let r = pedir(amb.porta, metodo, &caminho, &[bearer(TOK_ANA)], None).await;
        assert_eq!(
            r.status, 404,
            "{metodo} {caminho} deve responder 404 para ex-membro"
        );
        assert_eq!(r.codigo(), "agenda.item_nao_encontrado");
    }

    for (metodo, caminho) in [
        ("POST", format!("/api/v1/agenda/rotinas/{rot_ana}/pausar")),
        ("POST", format!("/api/v1/agenda/rotinas/{rot_ana}/ligar")),
        ("DELETE", format!("/api/v1/agenda/rotinas/{rot_ana}")),
    ] {
        let r = pedir(
            amb.porta,
            metodo,
            &caminho,
            &[
                bearer(TOK_ANA),
                origem(),
                acao(),
                ("If-Match", etag_ligada.clone()),
            ],
            None,
        )
        .await;
        assert_eq!(
            r.status, 404,
            "{metodo} {caminho} deve responder 404 para ex-membro"
        );
        assert_eq!(r.codigo(), "agenda.item_nao_encontrado");
    }

    // 4) Membro ainda ativo (bob) e administrador membro (adm) continuam operando normalmente.
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/agenda/rotinas",
        &[bearer(TOK_BOB)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(contem_id(&r.json()["rotinas"], rot_bob));

    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/rotinas/{rot_ana}/pausar"),
        &[bearer(TOK_ADM), origem(), acao(), ("If-Match", etag_ligada)],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
}

fn escrever_0600(caminho: &Path, conteudo: &str) {
    if let Some(pai) = caminho.parent() {
        std::fs::create_dir_all(pai).expect("criar dir");
    }
    std::fs::write(caminho, conteudo).expect("escrever arquivo");
    std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

#[test]
fn cofre_unificado_systemd_e_rotacao_em_estado_agentes_e_chaves_importar() {
    if std::env::var_os("SEC_5986_COFRE_FILHO").is_none() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cred_dir = tmp.path().join("systemd-creds");
        std::fs::create_dir_all(&cred_dir).expect("criar cred_dir");
        std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod cred_dir");
        let chave_v1 = "chave-mestra-v1-sec-5986-0123456789abcdef0123456789abcdef";
        let chave_v2 = "chave-mestra-v2-sec-5986-fedcba9876543210fedcba9876543210";
        escrever_0600(&cred_dir.join("cofre.key"), chave_v1);
        escrever_0600(&cred_dir.join("cofre-v2.key"), chave_v2);

        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .args([
                "--exact",
                "cofre_unificado_systemd_e_rotacao_em_estado_agentes_e_chaves_importar",
                "--nocapture",
            ])
            .env(VAR_CREDENCIAIS_SYSTEMD, &cred_dir)
            .env("SEC_5986_COFRE_FILHO", "1")
            .env("SEC_5986_BASE", tmp.path())
            .output()
            .expect("executar filho com CREDENTIALS_DIRECTORY");
        assert!(
            out.status.success(),
            "filho falhou: stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let base = std::path::PathBuf::from(std::env::var_os("SEC_5986_BASE").expect("SEC_5986_BASE"));
    let dados = base.join("dados");
    let areas = base.join("areas");
    std::fs::create_dir_all(&dados).expect("dados");
    std::fs::set_permissions(&dados, std::fs::Permissions::from_mode(0o700)).expect("chmod dados");
    std::fs::create_dir_all(&areas).expect("areas");

    let cert = base.join("dummy.crt");
    let key = base.join("dummy.key");
    escrever_0600(&cert, "dummy-cert");
    escrever_0600(&key, "dummy-key");

    let cfg_path = base.join("servico.toml");
    escrever_0600(
        &cfg_path,
        &format!(
            "pasta_dados = {:?}\n\
             endereco_nos = \"127.0.0.1:0\"\n\
             endereco_api = \"127.0.0.1:0\"\n\
             certificado = {:?}\n\
             chave_tls = {:?}\n\
             raiz_areas = {:?}\n\
             area_padrao = \"trabalho\"\n\
             [cadernos.c5_cofres]\n\
             versao_ativa = 2\n\
             versoes_anteriores = [1]\n",
            dados.display().to_string(),
            cert.display().to_string(),
            key.display().to_string(),
            areas.display().to_string(),
        ),
    );
    let cfg = servico::config::Config::ler(&cfg_path).expect("ler config");

    // 1) `chaves_importar` grava usando v2 de `$CREDENTIALS_DIRECTORY`, sem criar cofre.key em `pasta_dados`.
    let env_file = base.join("importar.env");
    escrever_0600(&env_file, "CHAVE_SEC_5986=segredo-importado-v2-5986\n");
    let rel_raw = servico::chaves_importar::cli_importar(&[
        "--config".to_owned(),
        cfg_path.display().to_string(),
        "--escopo".to_owned(),
        "time".to_owned(),
        "--arquivo".to_owned(),
        env_file.display().to_string(),
    ])
    .expect("cli_importar com $CREDENTIALS_DIRECTORY e v2");
    let rel: Value = serde_json::from_str(&rel_raw).expect("json relatorio");
    assert_eq!(rel["resumo"]["gravadas"].as_u64(), Some(1));

    let caminho_n2 = dados.join("nucleo-n2").join("cofre.key");
    assert!(
        !caminho_n2.exists(),
        "não deve criar pasta_dados/nucleo-n2/cofre.key quando a chave vem de $CREDENTIALS_DIRECTORY"
    );

    // Ensaio também funciona sem criar cofre.key em `pasta_dados`.
    let ensaio_raw = servico::chaves_importar::cli_importar(&[
        "--config".to_owned(),
        cfg_path.display().to_string(),
        "--escopo".to_owned(),
        "time".to_owned(),
        "--arquivo".to_owned(),
        env_file.display().to_string(),
        "--ensaio".to_owned(),
    ])
    .expect("cli_importar --ensaio");
    let ensaio: Value = serde_json::from_str(&ensaio_raw).expect("json ensaio");
    assert_eq!(ensaio["resumo"]["iguais"].as_u64(), Some(1));
    assert!(!caminho_n2.exists());

    // 2) `EstadoAgentes::da_config` abre com v2 + anterior v1 de `$CREDENTIALS_DIRECTORY` e decifra ambos.
    let agentes = servico::agentes_contas::EstadoAgentes::da_config(&cfg, b"semente-teste-5986")
        .expect("EstadoAgentes::da_config");
    assert!(!caminho_n2.exists());

    let chave_v1 = "chave-mestra-v1-sec-5986-0123456789abcdef0123456789abcdef";
    let chave_v2 = "chave-mestra-v2-sec-5986-fedcba9876543210fedcba9876543210";
    let cofre_v1 = Cofre::novo(chave_v1);
    let cofre_v2 = Cofre::com_rotacao((2, chave_v2), &[]).expect("cofre v2");

    let cif_v1 = cofre_v1.cifrar("valor-legado-v1").expect("cifrar v1");
    assert_eq!(
        agentes
            .cofre
            .abrir(&cif_v1)
            .expect("abrir v1 via EstadoAgentes")
            .as_str(),
        "valor-legado-v1"
    );

    let cif_ag = agentes
        .cofre
        .cifrar("valor-novo-v2")
        .expect("cifrar via EstadoAgentes");
    assert_eq!(
        cofre_v2
            .abrir(&cif_ag)
            .expect("abrir v2 via cofre_v2")
            .as_str(),
        "valor-novo-v2"
    );
    assert!(
        cofre_v1.abrir(&cif_ag).is_none(),
        "valor cifrado por EstadoAgentes deve usar v2 (ativa), não v1"
    );

    // 3) Confirma que o valor gravado no banco por `chaves_importar` abre com `EstadoAgentes.cofre`.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let banco = servico::banco::Banco::abrir_com_raiz(&dados.join("bancos"), Some(&areas))
            .expect("abrir banco");
        let valor_enc: String =
            sqlx::query_scalar("SELECT valor_enc FROM chaves_cofre WHERE nome = 'CHAVE_SEC_5986'")
                .fetch_one(banco.pool_nucleo())
                .await
                .expect("buscar valor_enc");
        let ec = servico::agentes_contas::escopo_cofre_chave("time", "_");
        let aberto = agentes
            .cofre
            .abrir_no_escopo(&ec, &valor_enc)
            .expect("abrir chave importada com EstadoAgentes.cofre");
        assert_eq!(aberto.as_str(), "segredo-importado-v2-5986");
    });
}
