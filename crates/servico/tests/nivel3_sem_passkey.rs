//! Nível 3 sem Passkey por configuração (decisão do Leo na, detalhada em).
//!
//! `[cadernos.c3_pessoas] nivel3_sem_passkey = [...]` lista as ações de Nível 3 administrativo que
//! confirmam só com a sessão já logada. O caminho é o de sempre: `POST /auth/nivel3/desafios` cria,
//! o `GET` anuncia `sessao` em `metodos_aceitos` só quando o `acao_codigo` casa a lista, e o
//! `/confirmar` aceita `{"metodo":"sessao"}` só nesse caso, depois das travas de quem pede e com o
//! mesmo CAS de uso único. A trilha grava `nivel3_confirmado` com
//! `metodo: sessao_sem_passkey_config`.
//!
//! Cobertura: sem config, `sessao` não aparece e o `/confirmar` com ele é recusado sem efeito; com
//! `["agenda.dono_lote"]`, aparece para essa ação e não para outra; quem não é administrador é
//! recusado; uso único (o desafio confirmado serve a uma ação só, e não se confirma duas vezes); o
//! evento de segurança sai com o método certo; o prefixo `agenda.` casa `agenda.script.aprovar`;
//! config inválida não carrega.
//!
//! Escrito sem rodar (sem cargo na VPS): o integrador roda no PC.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Ambiente, ORIGEM_PORTAL, Resp, TOK_ADM, acao, bearer, origem, pedir, subir_com};
use nucleo_clientes_nativos::b64url_codificar;
use serde_json::{Value, json};
use servico::c3_pessoas::{ConfigC3Pessoas, METODO_TRILHA_SESSAO_SEM_PASSKEY};
use servico::util;

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

fn idem(k: &str) -> (&'static str, String) {
    ("Idempotency-Key", k.to_owned())
}

/// Sobe o servidor com `nivel3_sem_passkey = lista`.
async fn subir_sem_passkey(lista: &[&str]) -> Ambiente {
    let lista: Vec<String> = lista.iter().map(|s| (*s).to_owned()).collect();
    subir_com(move |c| c.cadernos.c3_pessoas.nivel3_sem_passkey = lista).await
}

/// Sessão de navegador (cookie `motor_web`) com 2FA validado há 5 s, como a tela usa.
async fn sessao_web(amb: &Ambiente, pessoa: &str) -> String {
    let id = b64url_codificar(&util::aleatorio::<32>().unwrap());
    let agora = util::agora_unix();
    let pool = amb.srv.banco.pool_nucleo();
    sqlx::query(
        "UPDATE auth_contas SET totp_segredo_enc = COALESCE(totp_segredo_enc, 'v2:teste'), totp_ativo = 1 WHERE pessoa = ?1",
    )
        .bind(pessoa)
        .execute(pool)
        .await
        .unwrap();
    let vs: i64 = sqlx::query_scalar("SELECT versao_seguranca FROM auth_contas WHERE pessoa = ?1")
        .bind(pessoa)
        .fetch_one(pool)
        .await
        .unwrap();
    let eg: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT epoca_seguranca_global FROM auth_instalacao_estado WHERE id = 1), 1)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessoes_web \
         (sessao_hash, pessoa, versao_seguranca, epoca_seguranca_global, mfa_verificado_em, mfa_metodo, \
          criado_em, ultimo_uso_em, expira_em) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'totp', ?6, ?6, ?7)",
    )
    .bind(util::sha256_hex(id.as_bytes()))
    .bind(pessoa)
    .bind(vs)
    .bind(eg)
    .bind(agora - 5)
    .bind(agora)
    .bind(agora + 3600)
    .execute(pool)
    .await
    .unwrap();
    format!("motor_web={id}")
}

/// Cria um desafio `admin_nivel3` de `adm` para `acao_codigo` e `alvo`; devolve o id.
async fn desafio_n3(amb: &Ambiente, acao_codigo: &str, alvo: Value) -> String {
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/nivel3/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(&json!({ "acao_codigo": acao_codigo, "alvo": alvo }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "criar desafio n3: {}", texto(&r));
    r.json()["desafio_id"].as_str().unwrap().to_owned()
}

/// `metodos_aceitos` do `GET` do desafio, lido por `adm`.
async fn metodos(amb: &Ambiente, id: &str) -> Vec<String> {
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/nivel3/desafios/{id}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    r.json()["metodos_aceitos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// `POST .../confirmar` com `{"metodo":"sessao"}` pela sessão de navegador `cookie`.
async fn confirmar_sessao(amb: &Ambiente, cookie: &str, id: &str, chave: &str) -> Resp {
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/auth/nivel3/desafios/{id}/confirmar"),
        &[
            ("Cookie", cookie.to_owned()),
            ("Origin", ORIGEM_PORTAL.to_owned()),
            acao(),
            idem(chave),
        ],
        Some(r#"{"metodo":"sessao"}"#),
    )
    .await
}

async fn estado_desafio(amb: &Ambiente, id: &str) -> String {
    sqlx::query_scalar("SELECT estado FROM auth_desafios WHERE id = ?1")
        .bind(id)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

/// `(aparelho_id, detalhe)` de cada `nivel3_confirmado` do desafio `id`.
async fn trilha(amb: &Ambiente, id: &str) -> Vec<(String, Value)> {
    let linhas: Vec<(String, String)> = sqlx::query_as(
        "SELECT aparelho_id, detalhe_sanitizado_json FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'nivel3_confirmado' AND referencia_id = ?1 ORDER BY seq",
    )
    .bind(id)
    .fetch_all(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
    linhas
        .into_iter()
        .map(|(ap, d)| (ap, serde_json::from_str(&d).unwrap()))
        .collect()
}

// ------------------------------------------------------------ sem config

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_config_sessao_nao_aparece_e_confirmar_com_ela_e_recusado() {
    let amb = subir_sem_passkey(&[]).await;
    let cookie = sessao_web(&amb, "adm").await;
    let id = desafio_n3(&amb, "agenda.dono_lote", json!({ "lote": ["s1"] })).await;
    let m = metodos(&amb, &id).await;
    assert!(!m.iter().any(|x| x == "sessao"), "{m:?}");
    assert!(m.iter().any(|x| x == "passkey"), "{m:?}");

    let r = confirmar_sessao(&amb, &cookie, &id, "k-sem-config").await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.metodo_nao_aceito");
    assert_eq!(estado_desafio(&amb, &id).await, "aberto", "nada gasto");
    assert!(trilha(&amb, &id).await.is_empty());
}

// ------------------------------------------------------------ com config

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn com_config_sessao_aparece_so_para_a_acao_listada() {
    let amb = subir_sem_passkey(&["agenda.dono_lote"]).await;
    let cookie = sessao_web(&amb, "adm").await;

    let listada = desafio_n3(&amb, "agenda.dono_lote", json!({ "lote": ["s1"] })).await;
    let m = metodos(&amb, &listada).await;
    assert!(m.iter().any(|x| x == "sessao"), "{m:?}");
    assert!(
        m.iter().any(|x| x == "passkey"),
        "a Passkey continua aceita: {m:?}"
    );

    for outra in [
        "agenda.script.aprovar",
        "agenda.dono_lote_x",
        "pessoas.suspender",
    ] {
        let id = desafio_n3(&amb, outra, json!({ "pessoa": "bob" })).await;
        let m = metodos(&amb, &id).await;
        assert!(!m.iter().any(|x| x == "sessao"), "{outra}: {m:?}");
        let r = confirmar_sessao(&amb, &cookie, &id, &format!("k-{outra}")).await;
        assert_eq!(r.status, 403, "{outra}: {}", texto(&r));
        assert_eq!(r.codigo(), "auth.metodo_nao_aceito", "{outra}");
        assert_eq!(estado_desafio(&amb, &id).await, "aberto", "{outra}");
    }

    // A listada confirma só com a sessão.
    let r = confirmar_sessao(&amb, &cookie, &listada, "k-listada").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["confirmado"], true);
    assert_eq!(r.json()["acao_codigo"], "agenda.dono_lote");
    assert_eq!(estado_desafio(&amb, &listada).await, "consumido");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quem_nao_e_administrador_e_recusado_sem_gastar_o_desafio() {
    let amb = subir_sem_passkey(&["agenda.dono_lote"]).await;
    let id = desafio_n3(&amb, "agenda.dono_lote", json!({ "lote": ["s1"] })).await;
    // `bob` é usuário com acesso completo: não passa nas travas do Nível 3.
    let cookie_bob = sessao_web(&amb, "bob").await;
    let r = confirmar_sessao(&amb, &cookie_bob, &id, "k-bob").await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(estado_desafio(&amb, &id).await, "aberto");
    assert!(trilha(&amb, &id).await.is_empty());
    // `soapps` (acesso só a apps) também não.
    let cookie_so_apps = sessao_web(&amb, "soapps").await;
    let r = confirmar_sessao(&amb, &cookie_so_apps, &id, "k-soapps").await;
    assert_ne!(r.status, 200, "{}", texto(&r));
    assert_eq!(estado_desafio(&amb, &id).await, "aberto");
    // O desafio segue servindo ao administrador.
    let cookie_adm = sessao_web(&amb, "adm").await;
    let r = confirmar_sessao(&amb, &cookie_adm, &id, "k-adm").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uso_unico_e_trilha_com_o_metodo_da_config() {
    // `pessoas.suspender` tem rota de ação pronta neste ambiente: prova que o desafio confirmado
    // pela sessão vale para UMA ação, pelo mesmo `exigir_nivel3` da Passkey.
    let amb = subir_sem_passkey(&["agenda.dono_lote", "pessoas.suspender"]).await;
    let cookie = sessao_web(&amb, "adm").await;
    let id = desafio_n3(&amb, "pessoas.suspender", json!({ "pessoa": "bob" })).await;

    let r = confirmar_sessao(&amb, &cookie, &id, "k-conf-1").await;
    assert_eq!(r.status, 200, "{}", texto(&r));

    // Confirmar de novo o mesmo desafio: já consumido.
    let r = confirmar_sessao(&amb, &cookie, &id, "k-conf-2").await;
    assert_ne!(r.status, 200, "{}", texto(&r));

    // A ação com o desafio: roda uma vez.
    let suspender = |chave: &'static str| {
        let corpo = json!({ "desafio_id": id }).to_string();
        let porta = amb.porta;
        async move {
            pedir(
                porta,
                "POST",
                "/api/v1/config/pessoas/bob/suspender",
                &[bearer(TOK_ADM), origem(), acao(), idem(chave)],
                Some(&corpo),
            )
            .await
        }
    };
    let r = suspender("k-susp-1").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["pessoa"]["estado"], "suspensa");
    // Segunda ação com o mesmo desafio (chave nova): recusada.
    let r = suspender("k-susp-2").await;
    assert_ne!(r.status, 200, "{}", texto(&r));

    // Trilha: um `nivel3_confirmado` só, com o método da config e a ação.
    let t = trilha(&amb, &id).await;
    assert_eq!(t.len(), 1, "{t:?}");
    let (aparelho, detalhe) = &t[0];
    assert_eq!(aparelho, "", "pela sessão do navegador não há aparelho");
    assert_eq!(detalhe["metodo"], METODO_TRILHA_SESSAO_SEM_PASSKEY);
    assert_eq!(detalhe["metodo"], "sessao_sem_passkey_config");
    assert_eq!(detalhe["tipo"], "admin_nivel3");
    assert_eq!(detalhe["acao"], "pessoas.suspender");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefixo_agenda_casa_as_acoes_da_agenda() {
    let amb = subir_sem_passkey(&["agenda."]).await;
    let cookie = sessao_web(&amb, "adm").await;
    for acao_codigo in [
        "agenda.script.aprovar",
        "agenda.rotina.aprovar",
        "agenda.aprovar_lote",
        "agenda.dono_lote",
    ] {
        let id = desafio_n3(&amb, acao_codigo, json!({ "id": "x" })).await;
        let m = metodos(&amb, &id).await;
        assert!(m.iter().any(|x| x == "sessao"), "{acao_codigo}: {m:?}");
    }
    let fora = desafio_n3(&amb, "pessoas.suspender", json!({ "pessoa": "bob" })).await;
    assert!(!metodos(&amb, &fora).await.iter().any(|x| x == "sessao"));
    let id = desafio_n3(&amb, "agenda.script.aprovar", json!({ "id": "y" })).await;
    let r = confirmar_sessao(&amb, &cookie, &id, "k-prefixo").await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(trilha(&amb, &id).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn titular_nunca_anuncia_nem_aceita_sessao() {
    let amb = subir_sem_passkey(&["aparelhos."]).await;
    let cookie = sessao_web(&amb, "adm").await;
    let r = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/titular/desafios",
        &[("Cookie", cookie.clone()), origem(), acao()],
        Some(r#"{"acao_codigo":"aparelhos.revogar_todos"}"#),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let id = r.json()["desafio_id"].as_str().unwrap().to_owned();
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/titular/desafios/{id}"),
        &[("Cookie", cookie.clone()), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let m = r.json()["metodos_aceitos"].clone();
    assert!(!m.as_array().unwrap().iter().any(|x| x == "sessao"), "{m}");
    let r = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/auth/titular/desafios/{id}/confirmar"),
        &[("Cookie", cookie), origem(), acao(), idem("k-titular")],
        Some(r#"{"metodo":"sessao"}"#),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.metodo_nao_aceito");
    assert_eq!(estado_desafio(&amb, &id).await, "aberto");
}

// ------------------------------------------------------------ carga da config

fn ler_c3(t: &str) -> Result<ConfigC3Pessoas, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Cadernos {
        c3_pessoas: ConfigC3Pessoas,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Raiz {
        cadernos: Cadernos,
    }
    let r: Raiz = toml::from_str(t).map_err(|e| e.to_string())?;
    r.cadernos.c3_pessoas.conferir()?;
    Ok(r.cadernos.c3_pessoas)
}

#[test]
fn config_valida_carrega_e_casa_exato_e_prefixo() {
    let c = ler_c3("[cadernos.c3_pessoas]\n").unwrap();
    assert!(c.nivel3_sem_passkey.is_empty(), "padrão vazio");
    assert!(!c.nivel3_sem_passkey_aceita("agenda.dono_lote"));

    let c = ler_c3(
        "[cadernos.c3_pessoas]\nnivel3_sem_passkey = [\"agenda.script.aprovar\", \
         \"agenda.rotina.aprovar\", \"agenda.aprovar_lote\", \"agenda.dono_lote\"]\n",
    )
    .unwrap();
    assert!(c.nivel3_sem_passkey_aceita("agenda.dono_lote"));
    assert!(c.nivel3_sem_passkey_aceita("agenda.script.aprovar"));
    assert!(
        !c.nivel3_sem_passkey_aceita("agenda.script.aprovarx"),
        "exato"
    );
    assert!(!c.nivel3_sem_passkey_aceita("agenda.script.editar"));
    assert!(!c.nivel3_sem_passkey_aceita(""));

    let c = ler_c3("[cadernos.c3_pessoas]\nnivel3_sem_passkey = [\"agenda.\"]\n").unwrap();
    assert!(c.nivel3_sem_passkey_aceita("agenda.script.aprovar"));
    assert!(c.nivel3_sem_passkey_aceita("agenda.dono_lote"));
    assert!(
        !c.nivel3_sem_passkey_aceita("agenda."),
        "o prefixo sozinho não é ação"
    );
    assert!(!c.nivel3_sem_passkey_aceita("agendax.dono_lote"));
    assert!(!c.nivel3_sem_passkey_aceita("pessoas.suspender"));
}

#[test]
fn config_invalida_nao_carrega() {
    for ruim in [
        "[\"\"]",
        "[\".\"]",
        "[\"Agenda.dono_lote\"]",
        "[\"agenda dono\"]",
        "[\"agenda.*\"]",
        "[\"agenda/dono\"]",
        "[\"agenda.dono_lote\", \"\"]",
        "\"agenda.dono_lote\"",
    ] {
        let t = format!("[cadernos.c3_pessoas]\nnivel3_sem_passkey = {ruim}\n");
        assert!(ler_c3(&t).is_err(), "deveria recusar {ruim}");
    }
    // Pela conferência da subida também (`Config::conferir` chama esta).
    let c = ConfigC3Pessoas {
        nivel3_sem_passkey: vec!["agenda.".to_owned(), ".".to_owned()],
        ..ConfigC3Pessoas::default()
    };
    let e = c.conferir().unwrap_err();
    assert!(e.contains("nivel3_sem_passkey"), "{e}");

    let c_tit = ConfigC3Pessoas {
        titular_sem_passkey: vec!["agentes.".to_owned(), ".".to_owned()],
        ..ConfigC3Pessoas::default()
    };
    let e_tit = c_tit.conferir().unwrap_err();
    assert!(e_tit.contains("titular_sem_passkey"), "{e_tit}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn titular_sem_passkey_config_anuncia_e_confirma_por_sessao() {
    // Sem config, titular não anuncia nem aceita `sessao`.
    let amb_vazio = subir_sem_passkey(&[]).await;
    let cookie_vazio = sessao_web(&amb_vazio, "adm").await;
    let r_criar_v = pedir(
        amb_vazio.porta,
        "POST",
        "/api/v1/auth/titular/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(
            &json!({ "acao_codigo": "agentes.conta.criar", "alvo": { "agente": "gemini" } })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r_criar_v.status, 200, "{}", texto(&r_criar_v));
    let id_v = r_criar_v.json()["desafio_id"].as_str().unwrap().to_owned();
    let r_get_v = pedir(
        amb_vazio.porta,
        "GET",
        &format!("/api/v1/auth/titular/desafios/{id_v}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    let m_v: Vec<String> = r_get_v.json()["metodos_aceitos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    assert!(!m_v.iter().any(|x| x == "sessao"), "{m_v:?}");
    let r_conf_v = pedir(
        amb_vazio.porta,
        "POST",
        &format!("/api/v1/auth/titular/desafios/{id_v}/confirmar"),
        &[
            ("Cookie", cookie_vazio),
            ("Origin", ORIGEM_PORTAL.to_owned()),
            acao(),
            idem("k-tit-sem"),
        ],
        Some(r#"{"metodo":"sessao"}"#),
    )
    .await;
    assert_eq!(r_conf_v.status, 403, "{}", texto(&r_conf_v));
    assert_eq!(r_conf_v.codigo(), "auth.metodo_nao_aceito");

    // Com `titular_sem_passkey = ["agentes."]`, aceita `agentes.conta.criar`, recusa outras.
    let amb = subir_com(|c| {
        c.cadernos.c3_pessoas.titular_sem_passkey = vec!["agentes.".to_owned()];
    })
    .await;
    let cookie = sessao_web(&amb, "adm").await;
    let r_criar = pedir(
        amb.porta,
        "POST",
        "/api/v1/auth/titular/desafios",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(
            &json!({ "acao_codigo": "agentes.conta.criar", "alvo": { "agente": "gemini" } })
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r_criar.status, 200, "{}", texto(&r_criar));
    let id = r_criar.json()["desafio_id"].as_str().unwrap().to_owned();
    let r_get = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/auth/titular/desafios/{id}"),
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    let m: Vec<String> = r_get.json()["metodos_aceitos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    assert!(m.iter().any(|x| x == "sessao"), "{m:?}");

    let r_conf = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/auth/titular/desafios/{id}/confirmar"),
        &[
            ("Cookie", cookie),
            ("Origin", ORIGEM_PORTAL.to_owned()),
            acao(),
            idem("k-tit-com"),
        ],
        Some(r#"{"metodo":"sessao"}"#),
    )
    .await;
    assert_eq!(r_conf.status, 200, "{}", texto(&r_conf));
    assert_eq!(r_conf.json()["confirmado"], true);
    assert_eq!(estado_desafio(&amb, &id).await, "consumido");
}
