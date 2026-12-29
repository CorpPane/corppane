//! I-2g: C5 cofres, chaves, pedidos de chave e varredura da área (`c5_cofres.rs`).
//!
//! Escritos sem rodar (regra): a I-2·Z roda quando o cargo for liberado. Cobrem o que o
//! PLANO-I2 lista para a fatia: o valor nunca volta (nem em resposta, nem em erro, nem na
//! auditoria), nome fora de `^[A-Z0-9_]{2,64}$` dá 400, cofre que falha no teste não grava e
//! `chaves/soltas` devolve só nomes; mais 401/403 por ator, 404 igual para alheio e inexistente,
//! `X-Nucleo-Acao` e `Idempotency-Key` nas mutações e, desde a Z8, as gravações que pedem a prova
//! de verdade (sem `desafio_id`: `403 auth.*`, nada gravado; o caminho feliz está em
//! `tests/z8_c5.rs`). Cofre externo segue em `501` antes da prova.
//!
//! B1 (onda das ações): `PUT /conexoes/chaves/{id}` trocar e mover, com a prova pelo caminho real
//! do C3 (como a `z8_c5.rs`): corpo inválido, `409` de etag antes da prova, prova de outra ação
//! recusada, caminho feliz com `no-store` e sem valor, replay e corpo diferente na mesma chave de
//! idempotência, mover entre cofres pessoais, mesmo cofre (`422`), destino do time para membro
//! (`403`) e cofre externo (`501` antes da prova).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_BOB, TOK_SO_APPS, TOK_SVC, acao, bearer, origem, pedir, subir,
};
use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::{ContextoAutorizacaoC5, EscopoAparelho};
use std::sync::atomic::{AtomicU64, Ordering};

use nucleo_arquivos_eventos::c5::repositorio::{
    ChaveMetadados, CofreMetadados, EscopoChaveC5, EscopoCofreC5, PedidoChaveMetadados,
    PedidoCriarChaveSolicitacao, PedidoCriarCofre, PedidoSalvarChave, ProvedorCofre,
};
use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
use nucleo_equipe::c3::{
    EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
};
use nucleo_fundacao::cofre::EscopoCofre;
use serde_json::{Value, json};
use servico::i2_comum::guardar_confirmacao;

const SEGREDO: &str = "sk-VALOR-SECRETO-i2g-0123456789";
const CRED_EXTERNA: &str = "ops-CREDENCIAL-EXTERNA-i2g-abcdef";
const CRED_NOVA: &str = "ops-CREDENCIAL-NOVA-i2g-fedcba";

// ------------------------------------------------------------ apoio

fn ler(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok)]
}

fn mutar(tok: &str) -> Vec<(&'static str, String)> {
    vec![bearer(tok), origem(), acao()]
}

/// `Idempotency-Key` com o mínimo de 16 caracteres de `idempotencia_http` (as rotas da Z8 gravam
/// o replay por `com_idempotencia`; chave curta não seria guardada).
fn mutar_idem(tok: &str, chave: &str) -> Vec<(&'static str, String)> {
    let mut c = mutar(tok);
    c.push(("Idempotency-Key", format!("i2g-{chave}-0123456789")));
    c
}

fn texto(r: &Resp) -> String {
    String::from_utf8_lossy(&r.corpo).into_owned()
}

/// Nenhum dos segredos de teste aparece no corpo.
fn sem_segredo(r: &Resp) {
    let t = texto(r);
    for s in [SEGREDO, CRED_EXTERNA, CRED_NOVA] {
        assert!(
            !t.contains(s),
            "segredo vazou na resposta {}: {t}",
            r.status
        );
    }
    assert!(
        !t.contains("valor_enc") && !t.contains("credencial_enc"),
        "{t}"
    );
}

fn agora() -> i64 {
    servico::util::agora_unix()
}

/// Contexto C5-04 do titular comum (membro, aparelho `operacao`) para semear pelo repositório.
fn ctx_titular() -> ContextoAutorizacaoC5 {
    let mut c = ContextoAutorizacaoC5::admin_valido(false);
    c.papel_conta = PapelConta::Usuario;
    c.escopo_aparelho = EscopoAparelho::Operacao;
    c.papel_area = None;
    c
}

/// Cofre `local_hkdf` pessoal de Bob, gravado pelo repositório (com a reautenticação dada).
async fn semear_cofre_bob(env: &Ambiente) -> CofreMetadados {
    env.nucleo
        .c5
        .criar_cofre(
            &ctx_titular(),
            "bob",
            true,
            &env.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "pessoal-bob".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora(),
        )
        .await
        .expect("semear cofre pessoal de bob")
}

/// Cofre 1Password do time, gravado pelo repositório como se o teste externo tivesse passado.
async fn semear_cofre_time_externo(env: &Ambiente) -> CofreMetadados {
    env.nucleo
        .c5
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            false,
            &env.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "time-1password".to_owned(),
                provedor: ProvedorCofre::OnePassword,
                escopo: EscopoCofreC5::Time,
                prioridade: 100,
                credencial: Some(CRED_EXTERNA.to_owned()),
                cofres_visiveis: vec!["Operacao".to_owned()],
                lista_acesso: Vec::new(),
            },
            Some(true),
            agora(),
        )
        .await
        .expect("semear cofre do time")
}

/// Chave pessoal `OPENAI_API_KEY` de Bob com [`SEGREDO`].
async fn semear_chave_bob(env: &Ambiente, cofre_id: &str) -> ChaveMetadados {
    env.nucleo
        .c5
        .salvar_chave_cofre(
            &ctx_titular(),
            "bob",
            true,
            &env.nucleo.cofre,
            &PedidoSalvarChave {
                nome: "OPENAI_API_KEY".to_owned(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some("bob".to_owned()),
                cofre_id: cofre_id.to_owned(),
                valor: SEGREDO.to_owned(),
                servico: "openai".to_owned(),
                finalidade: "testes".to_owned(),
                expira_em: None,
            },
            agora(),
        )
        .await
        .expect("semear chave de bob")
}

async fn semear_pedido_bob(env: &Ambiente, nome: &str) -> PedidoChaveMetadados {
    env.nucleo
        .c5
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "bob".to_owned(),
                sessao_id: "sessao-i2g".to_owned(),
                agente: "claude".to_owned(),
                nome: nome.to_owned(),
                servico: "stripe".to_owned(),
                pra: "cobrar".to_owned(),
                onde: None,
                app_slug: None,
            },
            agora(),
        )
        .await
        .expect("semear pedido de chave")
}

fn nomes_em(v: &Value, lista: &str, campo: &str) -> Vec<String> {
    v[lista]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x[campo].as_str().map(str::to_owned))
        .collect()
}

fn ids_em(v: &Value, lista: &str) -> Vec<String> {
    nomes_em(v, lista, "id")
}

// ------------------------------------------------------------ leituras

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leituras_nunca_devolvem_valor_e_respeitam_o_dono() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let cofre_time = semear_cofre_time_externo(&env).await;
    let chave = semear_chave_bob(&env, &cofre_bob.id).await;

    // 401 antes de tudo; serviço e `so_apps` recebem 403.
    let r = pedir(p, "GET", "/api/v1/conexoes/chaves", &[], None).await;
    assert_eq!(r.status, 401, "{}", texto(&r));
    for tok in [TOK_SVC, TOK_SO_APPS] {
        for rota in [
            "/api/v1/conexoes/chaves",
            "/api/v1/conexoes/cofres",
            "/api/v1/conexoes/chaves/pedidos",
        ] {
            let r = pedir(p, "GET", rota, &ler(tok), None).await;
            assert_eq!(r.status, 403, "{rota}: {}", texto(&r));
        }
    }

    // Bob vê a própria chave só com o sufixo mascarado.
    let r = pedir(p, "GET", "/api/v1/conexoes/chaves", &ler(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    sem_segredo(&r);
    let v = r.json();
    assert_eq!(ids_em(&v, "chaves"), vec![chave.id.clone()]);
    let sufixo = v["chaves"][0]["sufixo_mascarado"].as_str().unwrap();
    assert!(sufixo.starts_with("••••"), "{sufixo}");
    assert!(v["chaves"][0].get("valor").is_none());

    // O administrador não vê chave nem cofre pessoal de outra pessoa.
    let r = pedir(p, "GET", "/api/v1/conexoes/chaves", &ler(TOK_ADM), None).await;
    assert_eq!(r.status, 200);
    assert!(!ids_em(&r.json(), "chaves").contains(&chave.id));
    let r = pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_ADM), None).await;
    assert_eq!(r.status, 200);
    sem_segredo(&r);
    let ids = ids_em(&r.json(), "cofres");
    assert!(ids.contains(&cofre_time.id) && !ids.contains(&cofre_bob.id));

    // Bob vê o pessoal dele antes do time (ordem de busca C5-42.2) e nunca a credencial.
    let r = pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    sem_segredo(&r);
    let v = r.json();
    let ordem: Vec<String> = v["ordem_busca"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ordem, vec![cofre_bob.id.clone(), cofre_time.id.clone()]);
    // `lista_acesso` só para administrador.
    assert!(v["cofres"][1].get("lista_acesso").is_none());

    // A trilha de auditoria do C5 não guarda valor nem credencial.
    let aud = env
        .nucleo
        .c5
        .listar_auditoria_c5(None, None, 500)
        .await
        .unwrap();
    let aud = format!("{aud:?}");
    assert!(!aud.contains(SEGREDO) && !aud.contains(CRED_EXTERNA));
}

// ------------------------------------------------------------ gravar chave

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gravar_chave_valida_sem_eco_e_para_na_prova() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let cofre_time = semear_cofre_time_externo(&env).await;
    let rota = "/api/v1/conexoes/chaves";
    let corpo = |nome: &str, escopo: &str, cofre: &str, valor: &str| {
        json!({ "nome": nome, "escopo": escopo, "cofre_id": cofre, "valor": valor }).to_string()
    };
    let ok = corpo("OPENAI_API_KEY", "pessoal", &cofre_bob.id, SEGREDO);

    // Sem `X-Nucleo-Acao`: 403; sem `Idempotency-Key`: 400.
    let r = pedir(p, "POST", rota, &[bearer(TOK_BOB), origem()], Some(&ok)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    sem_segredo(&r);
    let r = pedir(p, "POST", rota, &mutar(TOK_BOB), Some(&ok)).await;
    assert_eq!(r.status, 400, "{}", texto(&r));
    sem_segredo(&r);
    // Serviço e `so_apps`: 403.
    for tok in [TOK_SVC, TOK_SO_APPS] {
        let r = pedir(p, "POST", rota, &mutar_idem(tok, "k-ator"), Some(&ok)).await;
        assert_eq!(r.status, 403, "{}", texto(&r));
        sem_segredo(&r);
    }

    // Nome fora de `^[A-Z0-9_]{2,64}$`: 400.
    let longo = "X".repeat(65);
    for nome in ["minusculo", "A", "COM-HIFEN", longo.as_str()] {
        let c = corpo(nome, "pessoal", &cofre_bob.id, SEGREDO);
        let r = pedir(p, "POST", rota, &mutar_idem(TOK_BOB, "k-nome"), Some(&c)).await;
        assert_eq!(r.status, 400, "{nome}: {}", texto(&r));
        assert_eq!(r.codigo(), "chave.nome_invalido");
        sem_segredo(&r);
    }

    // JSON com tipo errado ou campo a mais: 400 de texto fixo, sem eco do valor.
    let ruim = json!({ "nome": "OK_NOME", "escopo": "pessoal", "cofre_id": 7, "valor": SEGREDO })
        .to_string();
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_BOB, "k-json"), Some(&ruim)).await;
    assert_eq!(r.status, 400);
    sem_segredo(&r);
    let extra = json!({ "nome": "OK_NOME", "escopo": "pessoal", "cofre_id": cofre_bob.id,
        "valor": SEGREDO, "campo_extra": SEGREDO })
    .to_string();
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_BOB, "k-extra"),
        Some(&extra),
    )
    .await;
    assert_eq!(r.status, 400);
    sem_segredo(&r);

    // Valor com quebra de linha: 400 `chave.valor_invalido`, sem eco.
    let multi = corpo(
        "OK_NOME",
        "pessoal",
        &cofre_bob.id,
        &format!("{SEGREDO}\nx"),
    );
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_BOB, "k-valor"),
        Some(&multi),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "chave.valor_invalido");
    sem_segredo(&r);

    // Cofre inexistente: 404.
    let c = corpo("OK_NOME", "pessoal", "cfr_nao_existe", SEGREDO);
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_BOB, "k-cofre"), Some(&c)).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.codigo(), "cofre.nao_encontrado");
    sem_segredo(&r);

    // Pessoal válido sem `desafio_id`: a reautenticação do titular é exigida (403).
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_BOB, "k-ok"), Some(&ok)).await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    sem_segredo(&r);

    // Membro em chave do time: 403; administrador sem `desafio_id`: Nível 3 exigido (403).
    let time = corpo("TIME_KEY", "time", &cofre_time.id, SEGREDO);
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_BOB, "k-time"), Some(&time)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_ADM, "k-time"), Some(&time)).await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    sem_segredo(&r);

    // Pessoal em nome de outra pessoa: 403.
    let alheia = json!({ "nome": "OK_NOME", "escopo": "pessoal", "dono_ou_app_id": "ana",
        "cofre_id": cofre_bob.id, "valor": SEGREDO })
    .to_string();
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_BOB, "k-alheia"),
        Some(&alheia),
    )
    .await;
    assert_eq!(r.status, 403);
    sem_segredo(&r);

    // Nada foi gravado.
    let r = pedir(p, "GET", rota, &ler(TOK_BOB), None).await;
    assert_eq!(ids_em(&r.json(), "chaves").len(), 0);
    let r = pedir(p, "GET", rota, &ler(TOK_ADM), None).await;
    assert_eq!(ids_em(&r.json(), "chaves").len(), 0);
}

// ------------------------------------------------------------ 404 sem oráculo

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alheio_e_inexistente_dao_o_mesmo_404() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let cofre_time = semear_cofre_time_externo(&env).await;
    let chave = semear_chave_bob(&env, &cofre_bob.id).await;

    let mesmo_404 = |a: &Resp, b: &Resp| {
        assert_eq!(a.status, 404, "{}", texto(a));
        assert_eq!(b.status, 404, "{}", texto(b));
        assert_eq!(a.codigo(), b.codigo());
        assert_eq!(a.json()["erro"]["mensagem"], b.json()["erro"]["mensagem"]);
    };

    // Chave pessoal de Bob, vista pelo administrador, contra uma que não existe.
    let a = pedir(
        p,
        "DELETE",
        &format!("/api/v1/conexoes/chaves/{}", chave.id),
        &mutar_idem(TOK_ADM, "k-d1"),
        None,
    )
    .await;
    let b = pedir(
        p,
        "DELETE",
        "/api/v1/conexoes/chaves/chv_nao_existe",
        &mutar_idem(TOK_ADM, "k-d2"),
        None,
    )
    .await;
    mesmo_404(&a, &b);
    let a = pedir(
        p,
        "PUT",
        &format!("/api/v1/conexoes/chaves/{}", chave.id),
        &mutar_idem(TOK_ADM, "k-p1"),
        Some(&json!({ "valor": SEGREDO, "etag_base": "\"x\"" }).to_string()),
    )
    .await;
    let b = pedir(
        p,
        "PUT",
        "/api/v1/conexoes/chaves/chv_nao_existe",
        &mutar_idem(TOK_ADM, "k-p2"),
        Some(&json!({ "valor": SEGREDO, "etag_base": "\"x\"" }).to_string()),
    )
    .await;
    mesmo_404(&a, &b);
    sem_segredo(&a);

    // Cofre pessoal de Bob, visto pelo administrador, contra um que não existe.
    for (metodo, sufixo) in [("DELETE", ""), ("POST", "/testar")] {
        let a = pedir(
            p,
            metodo,
            &format!("/api/v1/conexoes/cofres/{}{sufixo}", cofre_bob.id),
            &mutar_idem(TOK_ADM, "k-c1"),
            None,
        )
        .await;
        let b = pedir(
            p,
            metodo,
            &format!("/api/v1/conexoes/cofres/cfr_nao_existe{sufixo}"),
            &mutar_idem(TOK_ADM, "k-c2"),
            None,
        )
        .await;
        mesmo_404(&a, &b);
    }

    // O dono chega na prova exigida; o cofre do time pede administrador com Nível 3.
    let r = pedir(
        p,
        "DELETE",
        &format!("/api/v1/conexoes/chaves/{}", chave.id),
        &mutar_idem(TOK_BOB, "k-d3"),
        None,
    )
    .await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    let r = pedir(
        p,
        "DELETE",
        &format!("/api/v1/conexoes/cofres/{}", cofre_time.id),
        &mutar_idem(TOK_BOB, "k-d4"),
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = pedir(
        p,
        "DELETE",
        &format!("/api/v1/conexoes/cofres/{}", cofre_time.id),
        &mutar_idem(TOK_ADM, "k-d5"),
        None,
    )
    .await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // A chave e os cofres continuam lá.
    let r = pedir(p, "GET", "/api/v1/conexoes/chaves", &ler(TOK_BOB), None).await;
    assert_eq!(ids_em(&r.json(), "chaves"), vec![chave.id]);
}

// ------------------------------------------------------------ cofres

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cofres_testar_criar_e_externo_sem_gravar() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let cofre_time = semear_cofre_time_externo(&env).await;

    // Teste do cofre local pelo dono: a chave-mestra cifra e abre.
    let r = pedir(
        p,
        "POST",
        &format!("/api/v1/conexoes/cofres/{}/testar", cofre_bob.id),
        &mutar(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["resultado"], "ok");
    // Sem `X-Nucleo-Acao`: 403.
    let r = pedir(
        p,
        "POST",
        &format!("/api/v1/conexoes/cofres/{}/testar", cofre_bob.id),
        &[bearer(TOK_BOB), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    // Cofre do time: membro 403; administrador recebe status estruturado do teste (200).
    let testar_time = format!("/api/v1/conexoes/cofres/{}/testar", cofre_time.id);
    let r = pedir(p, "POST", &testar_time, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = pedir(p, "POST", &testar_time, &mutar(TOK_ADM), None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["provedor"], "onepassword");
    assert_eq!(r.json()["cli"], "op");
    assert!(matches!(
        r.json()["resultado"].as_str(),
        Some("ok" | "erro")
    ));
    sem_segredo(&r);

    let contar = |r: &Resp| ids_em(&r.json(), "cofres").len();
    let antes = contar(&pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_ADM), None).await);

    // Criar cofre externo sem `desafio_id`: exige Nível 3 (403), sem gravar e sem eco da credencial.
    let externo = json!({ "nome": "novo-1password", "provedor": "onepassword", "escopo": "time",
        "credencial": CRED_NOVA })
    .to_string();
    let rota = "/api/v1/conexoes/cofres";
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_ADM, "k-c1"),
        Some(&externo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    sem_segredo(&r);

    // Com Nível 3 confirmado, cria cofres externos (onepassword, lastpass, bitwarden) sem eco.
    for (i, (nome, prov)) in [
        ("novo-1password", "onepassword"),
        ("cofre-lastpass", "lastpass"),
        ("cofre-bitwarden", "bitwarden"),
    ]
    .iter()
    .enumerate()
    {
        let alvo_ext = json!({
            "nome": *nome,
            "provedor": *prov,
            "escopo": "time",
            "lista_acesso": [],
        });
        let des = n3_adm(&env, "conexoes.cofres.criar", &alvo_ext).await;
        let corpo_ext = json!({
            "nome": *nome,
            "provedor": *prov,
            "escopo": "time",
            "credencial": CRED_NOVA,
            "desafio_id": des,
        })
        .to_string();
        let r = pedir(
            p,
            "POST",
            rota,
            &mutar_idem(TOK_ADM, &format!("k-c1-ok-{i}")),
            Some(&corpo_ext),
        )
        .await;
        assert_eq!(r.status, 201, "{}", texto(&r));
        assert_eq!(r.json()["cofre"]["provedor"], *prov);
        sem_segredo(&r);
    }
    let depois_ext = contar(&pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_ADM), None).await);
    assert_eq!(depois_ext, antes + 3);
    let antes = depois_ext;
    // Membro criando cofre do time: 403, sem eco.
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_BOB, "k-c2"),
        Some(&externo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    sem_segredo(&r);
    // Cofre local com credencial: 400; externo sem credencial: 400.
    let local = json!({ "nome": "local", "provedor": "local_hkdf", "escopo": "pessoal",
        "credencial": CRED_NOVA })
    .to_string();
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_BOB, "k-c3"), Some(&local)).await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "cofre.credencial_inesperada");
    sem_segredo(&r);
    let sem_cred =
        json!({ "nome": "x", "provedor": "proton_pass", "escopo": "pessoal" }).to_string();
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_BOB, "k-c4"),
        Some(&sem_cred),
    )
    .await;
    assert_eq!(r.status, 400);
    assert_eq!(r.codigo(), "cofre.credencial_obrigatoria");
    // Lista de acesso fora de cofre restrito: 400.
    let lista = json!({ "nome": "x", "provedor": "local_hkdf", "escopo": "time",
        "lista_acesso": ["bob"] })
    .to_string();
    let r = pedir(p, "POST", rota, &mutar_idem(TOK_ADM, "k-c5"), Some(&lista)).await;
    assert_eq!(r.status, 400);
    // Pessoal local válido sem `desafio_id`: reautenticação do titular exigida (403).
    let pessoal =
        json!({ "nome": "outro", "provedor": "local_hkdf", "escopo": "pessoal" }).to_string();
    let r = pedir(
        p,
        "POST",
        rota,
        &mutar_idem(TOK_BOB, "k-c6"),
        Some(&pessoal),
    )
    .await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");

    // Cofre que falha no teste do provedor não grava (repositório, C5-40.2).
    let e = env
        .nucleo
        .c5
        .criar_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            false,
            &env.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "falha".to_owned(),
                provedor: ProvedorCofre::ProtonPass,
                escopo: EscopoCofreC5::Time,
                prioridade: 100,
                credencial: Some(CRED_NOVA.to_owned()),
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            Some(false),
            agora(),
        )
        .await
        .expect_err("teste do provedor falhou");
    assert_eq!(e.status, 502);
    assert!(!format!("{e:?}").contains(CRED_NOVA));
    let depois = contar(&pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_ADM), None).await);
    assert_eq!(antes, depois);

    // Acessos: membro 403 (antes do corpo); administrador sem `desafio_id`: Nível 3 exigido.
    let acessos = format!("/api/v1/conexoes/cofres/{}/acessos", cofre_time.id);
    let corpo = json!({ "lista_acesso": ["bob"], "etag_base": cofre_time.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &acessos,
        &mutar_idem(TOK_BOB, "k-a1"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = pedir(
        p,
        "PUT",
        &acessos,
        &mutar_idem(TOK_ADM, "k-a2"),
        Some(&corpo),
    )
    .await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");

    // Credencial: cofre local não tem (400); externo exige Nível 3 (403) e rotaciona com prova (200).
    let cred = json!({ "credencial": CRED_NOVA, "etag_base": cofre_time.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &format!("/api/v1/conexoes/cofres/{}/credencial", cofre_bob.id),
        &mutar_idem(TOK_BOB, "k-r1"),
        Some(&cred),
    )
    .await;
    assert_eq!(r.status, 400);
    sem_segredo(&r);
    let r = pedir(
        p,
        "PUT",
        &format!("/api/v1/conexoes/cofres/{}/credencial", cofre_time.id),
        &mutar_idem(TOK_ADM, "k-r2"),
        Some(&cred),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    sem_segredo(&r);

    let des_cred = n3_adm(
        &env,
        "conexoes.cofres.credencial",
        &json!({ "cofre_id": cofre_time.id }),
    )
    .await;
    let cred_ok = json!({
        "credencial": CRED_NOVA,
        "etag_base": cofre_time.etag,
        "desafio_id": des_cred,
    })
    .to_string();
    let r = pedir(
        p,
        "PUT",
        &format!("/api/v1/conexoes/cofres/{}/credencial", cofre_time.id),
        &mutar_idem(TOK_ADM, "k-r3"),
        Some(&cred_ok),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_ne!(r.json()["cofre"]["etag"], cofre_time.etag);
    sem_segredo(&r);
}

// ------------------------------------------------------------ B1: trocar e mover chave

static N_DESAFIO: AtomicU64 = AtomicU64::new(0);

/// Confirmação do C3 pelo caminho real (criada, consumida por CAS com Passkey `UV` e guardada),
/// como em `tests/z8_c5.rs`. `alvo` tem de ser exatamente o que a rota monta no servidor.
async fn confirmar(
    env: &Ambiente,
    tipo: TipoDesafioConfirmacao,
    pessoa: &str,
    papel: PapelContaS4,
    acao_codigo: &str,
    alvo: &Value,
) -> String {
    let n = N_DESAFIO.fetch_add(1, Ordering::Relaxed);
    let id =
        servico::util::sha256_hex(format!("b1-{n}-{}", servico::i2_comum::agora_ms()).as_bytes());
    let res = servico::agentes_contas::json_canonico(&json!({ "acao": acao_codigo, "alvo": alvo }));
    let t = agora();
    env.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &id,
            tipo,
            pessoa_titular: pessoa,
            acao_codigo,
            resumo_canonico_json: &res,
            ttl_s: 120,
            agora_s: t,
        })
        .await
        .expect("criar desafio");
    let conta = EstadoContaAuth {
        pessoa: pessoa.to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d = env
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &id,
            &PedidoConfirmarDesafio {
                tipo_exigido: tipo,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: acao_codigo,
                resumo_canonico_esperado: &res,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio");
    guardar_confirmacao(&env.nucleo, &d, t).expect("guardar confirmação");
    d.id
}

async fn titular_bob(env: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    confirmar(
        env,
        TipoDesafioConfirmacao::TitularReauth,
        "bob",
        PapelContaS4::Usuario,
        acao_codigo,
        alvo,
    )
    .await
}

async fn n3_adm(env: &Ambiente, acao_codigo: &str, alvo: &Value) -> String {
    confirmar(
        env,
        TipoDesafioConfirmacao::AdminNivel3,
        "adm",
        PapelContaS4::Administrador,
        acao_codigo,
        alvo,
    )
    .await
}

/// Segundo cofre `local_hkdf` pessoal de Bob.
async fn semear_cofre_bob_2(env: &Ambiente) -> CofreMetadados {
    env.nucleo
        .c5
        .criar_cofre(
            &ctx_titular(),
            "bob",
            true,
            &env.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "pessoal-bob-2".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Pessoal,
                prioridade: 200,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora(),
        )
        .await
        .expect("semear segundo cofre de bob")
}

/// Cofre `local_hkdf` do time e uma chave `time` nele, gravados com Nível 3 pelo repositório.
async fn semear_time_local(env: &Ambiente) -> (CofreMetadados, ChaveMetadados) {
    let n3 = ContextoAutorizacaoC5::admin_valido(true);
    let cofre = env
        .nucleo
        .c5
        .criar_cofre(
            &n3,
            "adm",
            false,
            &env.nucleo.cofre,
            &PedidoCriarCofre {
                nome: "time-local".to_owned(),
                provedor: ProvedorCofre::LocalHkdf,
                escopo: EscopoCofreC5::Time,
                prioridade: 100,
                credencial: None,
                cofres_visiveis: Vec::new(),
                lista_acesso: Vec::new(),
            },
            None,
            agora(),
        )
        .await
        .expect("semear cofre local do time");
    let chave = env
        .nucleo
        .c5
        .salvar_chave_cofre(
            &n3,
            "adm",
            false,
            &env.nucleo.cofre,
            &PedidoSalvarChave {
                nome: "TIME_API_KEY".to_owned(),
                escopo: EscopoChaveC5::Time,
                dono_ou_app_id: None,
                cofre_id: cofre.id.clone(),
                valor: SEGREDO.to_owned(),
                servico: "openai".to_owned(),
                finalidade: "testes".to_owned(),
                expira_em: None,
            },
            agora(),
        )
        .await
        .expect("semear chave do time");
    (cofre, chave)
}

/// `(cofre_id, valor_enc, etag)` da chave no banco.
async fn chave_no_banco(env: &Ambiente, id: &str) -> (String, String, String) {
    sqlx::query_as("SELECT cofre_id, valor_enc, etag FROM chaves_cofre WHERE id = ?1")
        .bind(id)
        .fetch_one(env.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

fn no_store(r: &Resp) {
    assert_eq!(r.h("cache-control"), Some("no-store"), "{}", texto(r));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b1_trocar_valor_da_chave_pessoal_com_titular() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let chave = semear_chave_bob(&env, &cofre_bob.id).await;
    let rota = format!("/api/v1/conexoes/chaves/{}", chave.id);
    let antes = chave_no_banco(&env, &chave.id).await;
    let alvo = json!({ "chave_id": chave.id });

    // Corpo: os dois, nenhum, sem `etag_base` ou `ampliar_acesso` no trocar: 400 sem eco.
    for corpo in [
        json!({ "valor": CRED_NOVA, "cofre_id": cofre_bob.id, "etag_base": chave.etag }),
        json!({ "etag_base": chave.etag }),
        json!({ "valor": CRED_NOVA }),
        json!({ "valor": CRED_NOVA, "etag_base": chave.etag, "ampliar_acesso": true }),
    ] {
        let r = pedir(
            p,
            "PUT",
            &rota,
            &mutar_idem(TOK_BOB, "b1-corpo"),
            Some(&corpo.to_string()),
        )
        .await;
        assert_eq!(r.status, 400, "{corpo}: {}", texto(&r));
        sem_segredo(&r);
    }

    // `etag_base` velho: 409 antes da prova (sem `desafio_id` nem confirmação gasta).
    let velho = json!({ "valor": CRED_NOVA, "etag_base": "\"velho\"" }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_BOB, "b1-velho"),
        Some(&velho),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "chave.conflito_versao");
    sem_segredo(&r);

    // Sem `desafio_id`: a reautenticação do titular é pedida, nada muda.
    let sem = json!({ "valor": CRED_NOVA, "etag_base": chave.etag }).to_string();
    let r = pedir(p, "PUT", &rota, &mutar_idem(TOK_BOB, "b1-sem"), Some(&sem)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    sem_segredo(&r);
    assert_eq!(chave_no_banco(&env, &chave.id).await, antes);

    // Prova de outra ação (o `remover`) não vale para trocar.
    let errado = titular_bob(&env, "conexoes.chaves.remover", &alvo).await;
    let corpo = json!({ "valor": CRED_NOVA, "etag_base": chave.etag, "desafio_id": errado });
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_BOB, "b1-errado"),
        Some(&corpo.to_string()),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(chave_no_banco(&env, &chave.id).await, antes);

    // Com a prova certa: 200, `no-store`, sem valor; id igual, cifra e etag novos.
    let d = titular_bob(&env, "conexoes.chaves.trocar", &alvo).await;
    let corpo = json!({ "valor": CRED_NOVA, "etag_base": chave.etag, "desafio_id": d }).to_string();
    let r = pedir(p, "PUT", &rota, &mutar_idem(TOK_BOB, "b1-ok"), Some(&corpo)).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    no_store(&r);
    sem_segredo(&r);
    let v = r.json();
    assert_eq!(v["chave"]["id"], chave.id.as_str());
    assert!(v["chave"].get("valor").is_none());
    let depois = chave_no_banco(&env, &chave.id).await;
    assert_eq!(depois.0, antes.0);
    assert_ne!(depois.1, antes.1);
    assert_ne!(depois.2, antes.2);
    assert_eq!(v["chave"]["etag"], depois.2.as_str());
    let aberto = env
        .nucleo
        .cofre
        .abrir_no_escopo(&EscopoCofre::Pessoa("bob".to_owned()), &depois.1);
    assert_eq!(aberto.as_deref(), Some(CRED_NOVA));

    // Replay (mesma chave, mesmo corpo): a resposta guardada, ainda `no-store`, sem nova prova.
    let r2 = pedir(p, "PUT", &rota, &mutar_idem(TOK_BOB, "b1-ok"), Some(&corpo)).await;
    assert_eq!(r2.status, 200, "{}", texto(&r2));
    no_store(&r2);
    assert_eq!(r2.json(), v);
    assert_eq!(chave_no_banco(&env, &chave.id).await, depois);
    // Mesma chave de idempotência com outro valor: 409, nada muda.
    let outro = json!({ "valor": SEGREDO, "etag_base": depois.2, "desafio_id": "x" }).to_string();
    let r3 = pedir(p, "PUT", &rota, &mutar_idem(TOK_BOB, "b1-ok"), Some(&outro)).await;
    assert_eq!(r3.status, 409, "{}", texto(&r3));
    sem_segredo(&r3);
    assert_eq!(chave_no_banco(&env, &chave.id).await, depois);

    // Auditoria sem valor.
    let aud = env
        .nucleo
        .c5
        .listar_auditoria_c5(None, None, 500)
        .await
        .unwrap();
    let aud = format!("{aud:?}");
    assert!(aud.contains("rotacionar"), "{aud}");
    assert!(!aud.contains(SEGREDO) && !aud.contains(CRED_NOVA));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b1_mover_chave_pessoal_entre_cofres_do_titular() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let cofre_bob_2 = semear_cofre_bob_2(&env).await;
    let cofre_time = semear_cofre_time_externo(&env).await;
    let chave = semear_chave_bob(&env, &cofre_bob.id).await;
    let rota = format!("/api/v1/conexoes/chaves/{}", chave.id);
    let antes = chave_no_banco(&env, &chave.id).await;

    // Destino inexistente: 404 do cofre. Destino do time para um membro: 403 (Nível 3 é de
    // administrador), antes de qualquer prova.
    let corpo = json!({ "cofre_id": "cfr_nao_existe", "etag_base": chave.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_BOB, "b1-m404"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(r.codigo(), "cofre.nao_encontrado");
    let corpo = json!({ "cofre_id": cofre_time.id, "etag_base": chave.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_BOB, "b1-m403"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "acesso.requer_nivel3_admin");

    // Mesmo cofre: 422 antes da prova.
    let corpo = json!({ "cofre_id": cofre_bob.id, "etag_base": chave.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_BOB, "b1-mesmo"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 422, "{}", texto(&r));
    assert_eq!(r.codigo(), "chave.mover_mesmo_cofre");

    // Pessoal → pessoal do mesmo titular: prova do titular com origem e destino no alvo.
    let alvo = json!({
        "chave_id": chave.id,
        "cofre_origem_id": cofre_bob.id,
        "cofre_destino_id": cofre_bob_2.id,
        "ampliar_acesso": false,
    });
    let sem = json!({ "cofre_id": cofre_bob_2.id, "etag_base": chave.etag }).to_string();
    let r = pedir(p, "PUT", &rota, &mutar_idem(TOK_BOB, "b1-msem"), Some(&sem)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    assert_eq!(chave_no_banco(&env, &chave.id).await, antes);

    let d = titular_bob(&env, "conexoes.chaves.mover", &alvo).await;
    let corpo =
        json!({ "cofre_id": cofre_bob_2.id, "etag_base": chave.etag, "desafio_id": d }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_BOB, "b1-mok"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    no_store(&r);
    sem_segredo(&r);
    assert_eq!(r.json()["chave"]["cofre_id"], cofre_bob_2.id.as_str());
    let depois = chave_no_banco(&env, &chave.id).await;
    assert_eq!(depois.0, cofre_bob_2.id);
    assert_ne!(depois.2, antes.2);
    let aberto = env
        .nucleo
        .cofre
        .abrir_no_escopo(&EscopoCofre::Pessoa("bob".to_owned()), &depois.1);
    assert_eq!(aberto.as_deref(), Some(SEGREDO));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b1_chave_do_time_pede_nivel3_e_cofre_externo_da_501_antes_da_prova() {
    let env = subir().await;
    let p = env.porta;
    let cofre_externo = semear_cofre_time_externo(&env).await;
    let (_cofre_local, chave) = semear_time_local(&env).await;
    let rota = format!("/api/v1/conexoes/chaves/{}", chave.id);
    let antes = chave_no_banco(&env, &chave.id).await;

    // Membro vê a chave do time mas não troca (Nível 3 é de administrador).
    let corpo = json!({ "valor": CRED_NOVA, "etag_base": chave.etag }).to_string();
    let r = pedir(p, "PUT", &rota, &mutar_idem(TOK_BOB, "b1-tm"), Some(&corpo)).await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "acesso.requer_nivel3_admin");

    // Mover para cofre externo: 501 antes da prova, com a prova que seria pedida.
    let corpo = json!({ "cofre_id": cofre_externo.id, "etag_base": chave.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_ADM, "b1-t501"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 501, "{}", texto(&r));
    assert_eq!(r.codigo(), "servidor.nao_ligado");
    assert_eq!(
        r.json()["erro"]["detalhes"]["prova_exigida"],
        "nivel3_admin"
    );
    assert_eq!(chave_no_banco(&env, &chave.id).await, antes);

    // Administrador sem `desafio_id`: Nível 3 pedido; com ele, 200.
    let corpo = json!({ "valor": CRED_NOVA, "etag_base": chave.etag }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_ADM, "b1-tsem"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.nivel3_obrigatorio");
    let d = n3_adm(
        &env,
        "conexoes.chaves.trocar",
        &json!({ "chave_id": chave.id }),
    )
    .await;
    let corpo = json!({ "valor": CRED_NOVA, "etag_base": chave.etag, "desafio_id": d }).to_string();
    let r = pedir(
        p,
        "PUT",
        &rota,
        &mutar_idem(TOK_ADM, "b1-tok"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    no_store(&r);
    sem_segredo(&r);
    let depois = chave_no_banco(&env, &chave.id).await;
    let aberto = env
        .nucleo
        .cofre
        .abrir_no_escopo(&EscopoCofre::Time("_".to_owned()), &depois.1);
    assert_eq!(aberto.as_deref(), Some(CRED_NOVA));
}

// ------------------------------------------------------------ pedidos `pedir_chave`

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pedidos_listar_guardar_e_dispensar() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    let pedido = semear_pedido_bob(&env, "STRIPE_KEY").await;

    let r = pedir(
        p,
        "GET",
        "/api/v1/conexoes/chaves/pedidos",
        &ler(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(ids_em(&r.json(), "pedidos"), vec![pedido.id.clone()]);
    let r = pedir(
        p,
        "GET",
        "/api/v1/conexoes/chaves/pedidos",
        &ler(TOK_ADM),
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(ids_em(&r.json(), "pedidos").is_empty());

    // Guardar: o titular chega na reautenticação exigida, sem eco; outra pessoa vê 404.
    let guardar = format!("/api/v1/conexoes/chaves/pedidos/{}/guardar", pedido.id);
    let corpo = json!({ "valor": SEGREDO, "cofre_id": cofre_bob.id }).to_string();
    let r = pedir(
        p,
        "POST",
        &guardar,
        &mutar_idem(TOK_BOB, "k-g1"),
        Some(&corpo),
    )
    .await;
    // Z8: a prova é pedida de verdade; sem `desafio_id`, 403 e nada gravado.
    assert_eq!(r.status, 403, "{}", texto(&r));
    assert_eq!(r.codigo(), "auth.reauth_titular_obrigatoria");
    sem_segredo(&r);
    let r = pedir(
        p,
        "POST",
        &guardar,
        &mutar_idem(TOK_ADM, "k-g2"),
        Some(&corpo),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
    assert_eq!(r.codigo(), "chave.pedido_nao_encontrado");
    sem_segredo(&r);
    let vazio = json!({ "valor": "", "cofre_id": cofre_bob.id }).to_string();
    let r = pedir(
        p,
        "POST",
        &guardar,
        &mutar_idem(TOK_BOB, "k-g3"),
        Some(&vazio),
    )
    .await;
    assert_eq!(r.status, 400);

    // Dispensar: alheio e inexistente dão o mesmo 404.
    let dispensar = format!("/api/v1/conexoes/chaves/pedidos/{}/dispensar", pedido.id);
    let a = pedir(p, "POST", &dispensar, &mutar_idem(TOK_ADM, "k-x1"), None).await;
    let b = pedir(
        p,
        "POST",
        "/api/v1/conexoes/chaves/pedidos/ped_nao_existe/dispensar",
        &mutar_idem(TOK_ADM, "k-x2"),
        None,
    )
    .await;
    assert_eq!(
        (a.status, b.status),
        (404, 404),
        "{} {}",
        texto(&a),
        texto(&b)
    );
    assert_eq!(a.codigo(), b.codigo());
    // Sem `Idempotency-Key`: 400; sem `X-Nucleo-Acao`: 403.
    let r = pedir(p, "POST", &dispensar, &mutar(TOK_BOB), None).await;
    assert_eq!(r.status, 400);
    let r = pedir(
        p,
        "POST",
        &dispensar,
        &[
            bearer(TOK_BOB),
            origem(),
            ("Idempotency-Key", "k-x3".to_owned()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 403);

    // O titular dispensa; a mesma chave repete a resposta; outra chave dá 409.
    let r1 = pedir(p, "POST", &dispensar, &mutar_idem(TOK_BOB, "k-ok"), None).await;
    assert_eq!(r1.status, 200, "{}", texto(&r1));
    assert_eq!(r1.json()["pedido"]["estado"], "recusada");
    let r2 = pedir(p, "POST", &dispensar, &mutar_idem(TOK_BOB, "k-ok"), None).await;
    assert_eq!(r2.status, 200);
    assert_eq!(r1.json(), r2.json());
    let r3 = pedir(p, "POST", &dispensar, &mutar_idem(TOK_BOB, "k-outra"), None).await;
    assert_eq!(r3.status, 409, "{}", texto(&r3));
    let r = pedir(
        p,
        "GET",
        "/api/v1/conexoes/chaves/pedidos",
        &ler(TOK_BOB),
        None,
    )
    .await;
    assert!(ids_em(&r.json(), "pedidos").is_empty());

    // O executor expira o pendente vencido (TTL de 24 h).
    semear_pedido_bob(&env, "OUTRA_KEY").await;
    let n = env
        .nucleo
        .c5
        .expirar_pedidos_chave(agora() + 25 * 3600)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

// ------------------------------------------------------------ varredura da área

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaves_soltas_e_descoberta_devolvem_so_nomes() {
    let env = subir().await;
    let p = env.porta;
    let cofre_bob = semear_cofre_bob(&env).await;
    semear_chave_bob(&env, &cofre_bob.id).await;

    let raiz = &env.raiz_trabalho;
    std::fs::write(
        raiz.join(".env"),
        "OPENAI_API_KEY=sk-SOLTO-i2g-9999\nNODE_ENV=production\nVITE_URL=http://x\nVAZIA=\n\
         # COMENTADA=abc\nexport AWS_SECRET_ACCESS_KEY=\"aws-SOLTO-i2g\"\n",
    )
    .unwrap();
    std::fs::write(raiz.join(".env.example"), "MODELO_KEY=abc\n").unwrap();
    std::fs::create_dir_all(raiz.join("node_modules/pkg")).unwrap();
    std::fs::write(raiz.join("node_modules/pkg/.env"), "ESCONDIDA_KEY=x\n").unwrap();
    std::fs::create_dir_all(raiz.join("scripts")).unwrap();
    std::fs::write(
        raiz.join("scripts/deploy.sh"),
        "export STRIPE_SECRET=op://Cofre/Stripe/secret\nTOK=$(orq-chave GITHUB_TOKEN)\n",
    )
    .unwrap();
    // Link para o `.env`: nunca seguido (sem local `ligado.env`).
    std::os::unix::fs::symlink(raiz.join(".env"), raiz.join("ligado.env")).unwrap();

    let soltas = "/api/v1/areas/trabalho/chaves/soltas";
    let descoberta = "/api/v1/areas/trabalho/integracoes/descoberta";

    let r = pedir(p, "GET", soltas, &ler(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let t = texto(&r);
    for proibido in [
        "sk-SOLTO",
        "aws-SOLTO",
        "production",
        "NODE_ENV",
        "VITE_URL",
        "VAZIA",
        "COMENTADA",
        "MODELO_KEY",
        "ESCONDIDA_KEY",
        "ligado.env",
        "STRIPE_SECRET",
    ] {
        assert!(!t.contains(proibido), "{proibido} em {t}");
    }
    let v = r.json();
    let mut nomes = nomes_em(&v, "chaves", "nome_variavel");
    nomes.sort();
    assert_eq!(nomes, vec!["AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY"]);
    for item in v["chaves"].as_array().unwrap() {
        let mut chaves: Vec<&String> = item.as_object().unwrap().keys().collect();
        chaves.sort();
        assert_eq!(
            chaves,
            vec![
                "locais",
                "nome_variavel",
                "registrada",
                "servico_inferido",
                "tipo_sinal"
            ],
            "só nomes e locais"
        );
        assert_eq!(item["locais"][0]["caminho"], ".env");
        let registrada = item["nome_variavel"] == "OPENAI_API_KEY";
        assert_eq!(item["registrada"], registrada);
    }

    // Descoberta: referências e `orq-chave`, sem o que Bob já tem no cofre e sem o caminho
    // da referência.
    let r = pedir(p, "GET", descoberta, &ler(TOK_BOB), None).await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let t = texto(&r);
    assert!(!t.contains("Cofre/Stripe") && !t.contains("SOLTO"), "{t}");
    let v = r.json();
    let mut sinais: Vec<(String, String)> = v["sinais"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["nome_variavel"].as_str().unwrap().to_owned(),
                s["tipo_sinal"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    sinais.sort();
    assert_eq!(
        sinais,
        vec![
            ("AWS_SECRET_ACCESS_KEY".to_owned(), "env".to_owned()),
            ("GITHUB_TOKEN".to_owned(), "orq_chave".to_owned()),
            (
                "STRIPE_SECRET".to_owned(),
                "referencia_1password".to_owned()
            ),
        ]
    );
    // O administrador não tem a chave pessoal de Bob: para ele, OPENAI_API_KEY não está registrada.
    let r = pedir(p, "GET", descoberta, &ler(TOK_ADM), None).await;
    assert_eq!(r.status, 200);
    assert!(nomes_em(&r.json(), "sinais", "nome_variavel").contains(&"OPENAI_API_KEY".to_owned()));

    // Permissão: serviço, `so_apps` e área de que não é membro.
    for tok in [TOK_SVC, TOK_SO_APPS] {
        let r = pedir(p, "GET", soltas, &ler(tok), None).await;
        assert_eq!(r.status, 403, "{}", texto(&r));
    }
    let r = pedir(
        p,
        "GET",
        "/api/v1/areas/nao-existe/chaves/soltas",
        &ler(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 403, "{}", texto(&r));
    let r = pedir(p, "GET", soltas, &[], None).await;
    assert_eq!(r.status, 401);

    // INT-02 retorna resumo vivo de cofres, chaves e proxies.
    let r = pedir(
        p,
        "GET",
        "/api/v1/conexoes/integracoes/estado",
        &ler(TOK_BOB),
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let vj = r.json();
    assert_eq!(vj["ok"], true);
    assert!(vj["cofres_qtd"].is_u64());
    assert!(vj["chaves_qtd"].is_u64());
    assert!(vj["integracoes"].is_array());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn editar_cofre_e_marcar_preferido_no_servidor() {
    let env = subir().await;
    let p = env.porta;

    // Cria um cofre Proton Pass do time e um cofre pessoal do Bob.
    let pat_ini = "pst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    let pat_novo = "pst_0123456789abcdef0123456789abcdef::AbCdEfGhIjKlMnOpQrStUvWxYz_9999";
    let des_criar = n3_adm(
        &env,
        "conexoes.cofres.criar",
        &json!({
            "nome": "Proton Inicial",
            "provedor": "proton_pass",
            "escopo": "time",
            "lista_acesso": [],
        }),
    )
    .await;
    let r = pedir(
        p,
        "POST",
        "/api/v1/conexoes/cofres",
        &mutar_idem(TOK_ADM, "ed-criar-1"),
        Some(
            &json!({
                "nome": "Proton Inicial",
                "provedor": "proton_pass",
                "escopo": "time",
                "credencial": pat_ini,
                "cofres_visiveis": ["Agentes"],
                "lista_acesso": [],
                "desafio_id": des_criar,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let cofre_id = r.json()["cofre"]["id"].as_str().unwrap().to_owned();
    let etag1 = r.json()["cofre"]["etag"].as_str().unwrap().to_owned();

    // 1) Marcar preferido (sem precisar de Nível 3, só intenção humana X-Nucleo-Acao: 1).
    let r = pedir(
        p,
        "PUT",
        &format!("/api/v1/conexoes/cofres/{cofre_id}/preferido"),
        &mutar(TOK_ADM),
        Some(&json!({ "preferido": true }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert_eq!(r.json()["cofre_preferido_id"], cofre_id);

    // GET /conexoes/cofres devolve cofre_preferido_id para o admin, e null para Bob.
    let r = pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_ADM), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["cofre_preferido_id"], cofre_id);
    let r = pedir(p, "GET", "/api/v1/conexoes/cofres", &ler(TOK_BOB), None).await;
    assert_eq!(r.status, 200);
    assert!(r.json()["cofre_preferido_id"].is_null());

    // 2) PATCH editar cofre (nome + cofres_visiveis + nova credencial colada no bloco gigante do Proton Pass).
    let bloco_gigante = format!(
        "# How to use pass-cli\nPROTON_PASS_PERSONAL_ACCESS_TOKEN=\"\" pass-cli login\n- CRITICAL: Save the PAT token (`{pat_novo}`) in a safe place.\n"
    );
    let des_ed = n3_adm(
        &env,
        "conexoes.cofres.editar",
        &json!({
            "cofre_id": cofre_id,
            "nome": "Proton Editado",
            "cofres_visiveis": ["Agentes", "Muse"],
            "trocar_credencial": true,
        }),
    )
    .await;
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/conexoes/cofres/{cofre_id}"),
        &mutar_idem(TOK_ADM, "ed-patch-1"),
        Some(
            &json!({
                "nome": "Proton Editado",
                "cofres_visiveis": ["Agentes", "Muse"],
                "credencial": bloco_gigante,
                "etag_base": etag1,
                "desafio_id": des_ed,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let body_txt = texto(&r);
    assert!(!body_txt.contains(pat_novo) && !body_txt.contains("pass-cli"), "segredo nunca vaza");
    assert_eq!(r.json()["cofre"]["nome"], "Proton Editado");
    assert_eq!(r.json()["cofre"]["cofres_visiveis"], json!(["Agentes", "Muse"]));
    let etag2 = r.json()["cofre"]["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag2, etag1);

    // CAS: etag velho devolve 409 cofre.conflito_versao.
    let des_cas = n3_adm(
        &env,
        "conexoes.cofres.editar",
        &json!({
            "cofre_id": cofre_id,
            "nome": "Conflito",
            "cofres_visiveis": null,
            "trocar_credencial": false,
        }),
    )
    .await;
    let r = pedir(
        p,
        "PATCH",
        &format!("/api/v1/conexoes/cofres/{cofre_id}"),
        &mutar_idem(TOK_ADM, "ed-patch-cas"),
        Some(
            &json!({
                "nome": "Conflito",
                "etag_base": etag1,
                "desafio_id": des_cas,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 409, "{}", texto(&r));
    assert_eq!(r.codigo(), "cofre.conflito_versao");

    // 3) Desmarcar preferido limpa cofre_preferido_id.
    let r = pedir(
        p,
        "PUT",
        &format!("/api/v1/conexoes/cofres/{cofre_id}/preferido"),
        &mutar(TOK_ADM),
        Some(&json!({ "preferido": false }).to_string()),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    assert!(r.json()["cofre_preferido_id"].is_null());

    // Cofre inexistente devolve 404.
    let r = pedir(
        p,
        "PUT",
        "/api/v1/conexoes/cofres/cf_nao_existe/preferido",
        &mutar(TOK_ADM),
        Some(&json!({ "preferido": true }).to_string()),
    )
    .await;
    assert_eq!(r.status, 404, "{}", texto(&r));
}

#[tokio::test]
async fn campos_declarados_e_uma_passkey_em_criar_e_guardar_chave() {
    let env = subir().await;
    let p = env.porta;

    // Cria cofre pessoal do Bob.
    let des_cf = titular_bob(
        &env,
        "conexoes.cofres.criar",
        &json!({ "nome": "Pessoal Multi", "provedor": "local_hkdf", "escopo": "pessoal", "lista_acesso": [] }),
    )
    .await;
    let r = pedir(
        p,
        "POST",
        "/api/v1/conexoes/cofres",
        &mutar_idem(TOK_BOB, "cf-multi-1"),
        Some(
            &json!({
                "nome": "Pessoal Multi",
                "provedor": "local_hkdf",
                "escopo": "pessoal",
                "lista_acesso": [],
                "desafio_id": des_cf,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let cofre_id = r.json()["cofre"]["id"].as_str().unwrap().to_owned();

    // 1) POST /conexoes/chaves com campos + tipo=senha + alvos em 1 única passkey.
    let des_cr = titular_bob(
        &env,
        "conexoes.chaves.criar",
        &json!({
            "nome": "SITE_LOGIN_MULTI",
            "escopo": "pessoal",
            "cofre_id": cofre_id,
            "dono_ou_app_id": "bob",
            "tipo": "senha",
            "uso": "intermediado",
            "alvos": ["https://login.natura.net"],
        }),
    )
    .await;
    let r = pedir(
        p,
        "POST",
        "/api/v1/conexoes/chaves",
        &mutar_idem(TOK_BOB, "cr-multi-1"),
        Some(
            &json!({
                "nome": "SITE_LOGIN_MULTI",
                "escopo": "pessoal",
                "dono_ou_app_id": "bob",
                "cofre_id": cofre_id,
                "campos": {
                    "usuario": "bob.secreto@exemplo.com",
                    "senha": "SENHA_SECRETA_HTTP_123",
                    "totp": "TOTP_SECRETO_456"
                },
                "tipo": "senha",
                "uso": "intermediado",
                "alvos": ["https://login.natura.net"],
                "desafio_id": des_cr,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 201, "{}", texto(&r));
    let corpo_txt = texto(&r);
    assert!(!corpo_txt.contains("bob.secreto@exemplo.com"));
    assert!(!corpo_txt.contains("SENHA_SECRETA_HTTP_123"));
    assert!(!corpo_txt.contains("TOTP_SECRETO_456"));
    let j = r.json();
    assert_eq!(j["chave"]["tipo"], "senha");
    assert_eq!(j["chave"]["alvos"], json!(["https://login.natura.net"]));
    assert_eq!(j["chave"]["campos"].as_array().unwrap().len(), 3);

    // Recusa senha + processo antes da passkey (400).
    let r_bad = pedir(
        p,
        "POST",
        "/api/v1/conexoes/chaves",
        &mutar_idem(TOK_BOB, "cr-multi-bad"),
        Some(
            &json!({
                "nome": "SENHA_PROC_PROIBIDA",
                "escopo": "pessoal",
                "dono_ou_app_id": "bob",
                "cofre_id": cofre_id,
                "valor": "abc123456",
                "tipo": "senha",
                "uso": "processo",
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_bad.status, 400, "{}", texto(&r_bad));
    assert_eq!(r_bad.codigo(), "chave.senha_nao_vai_a_processo");

    // 2) Pedido com campos declarados + POST .../guardar atômico em 1 única passkey.
    let ped = semear_pedido_bob(&env, "PEDIDO_LOGIN_MULTI").await;
    let des_gd = titular_bob(
        &env,
        "conexoes.chaves.pedidos.guardar",
        &json!({
            "pedido_id": ped.id,
            "cofre_id": cofre_id,
            "tipo": "senha",
            "uso": "intermediado",
            "alvos": ["https://conta.exemplo.com"],
        }),
    )
    .await;
    let r = pedir(
        p,
        "POST",
        &format!("/api/v1/conexoes/chaves/pedidos/{}/guardar", ped.id),
        &mutar_idem(TOK_BOB, "gd-multi-1"),
        Some(
            &json!({
                "campos": {
                    "usuario": "login.pedido@exemplo.com",
                    "senha": "SENHA_PEDIDO_789"
                },
                "cofre_id": cofre_id,
                "tipo": "senha",
                "uso": "intermediado",
                "alvos": ["https://conta.exemplo.com"],
                "desafio_id": des_gd,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{}", texto(&r));
    let gd_txt = texto(&r);
    assert!(!gd_txt.contains("login.pedido@exemplo.com"));
    assert!(!gd_txt.contains("SENHA_PEDIDO_789"));
    assert_eq!(r.json()["chave"]["tipo"], "senha");
    assert_eq!(r.json()["chave"]["alvos"], json!(["https://conta.exemplo.com"]));
    assert_eq!(r.json()["chave"]["campos"].as_array().unwrap().len(), 2);

    // 3) Guardar pedido sem app em cofre de TIME (ex.: Proton Pass do time): exige Nível 3
    //    e conclui com 200 OK sem erro 403 CM-27.
    let (cofre_time, _) = semear_time_local(&env).await;
    let ped_adm = env
        .nucleo
        .c5
        .criar_pedido_chave(
            &PedidoCriarChaveSolicitacao {
                pessoa_alvo: "adm".to_owned(),
                sessao_id: "conversa:adm-time-1".to_owned(),
                agente: "bot".to_owned(),
                nome: "PEDIDO_COFRE_TIME".to_owned(),
                servico: "natura".to_owned(),
                pra: "guardar no cofre do time".to_owned(),
                onde: Some("https://login.natura.net".to_owned()),
                app_slug: None,
            },
            agora(),
        )
        .await
        .expect("criar pedido para adm");
    // Sem desafio: deve exigir admin_nivel3 (não titular_reauth!).
    let r_sem_n3 = pedir(
        p,
        "POST",
        &format!("/api/v1/conexoes/chaves/pedidos/{}/guardar", ped_adm.id),
        &mutar_idem(TOK_ADM, "gd-time-sem-n3"),
        Some(
            &json!({
                "valor": "segredo-time-9876",
                "cofre_id": cofre_time.id,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_sem_n3.status, 403, "{}", texto(&r_sem_n3));
    assert_eq!(r_sem_n3.codigo(), "auth.nivel3_obrigatorio");

    // Com Nível 3: grava com 200 OK no cofre de time (sem CM-27!).
    let des_n3 = n3_adm(
        &env,
        "conexoes.chaves.pedidos.guardar",
        &json!({
            "pedido_id": ped_adm.id,
            "cofre_id": cofre_time.id,
            "tipo": "senha",
            "uso": "intermediado",
            "alvos": ["https://login.natura.net"],
        }),
    )
    .await;
    let r_ok_time = pedir(
        p,
        "POST",
        &format!("/api/v1/conexoes/chaves/pedidos/{}/guardar", ped_adm.id),
        &mutar_idem(TOK_ADM, "gd-time-ok"),
        Some(
            &json!({
                "campos": {
                    "usuario": "consultora@exemplo.com",
                    "senha": "SENHA_TIME_OK_123"
                },
                "cofre_id": cofre_time.id,
                "tipo": "senha",
                "uso": "intermediado",
                "alvos": ["https://login.natura.net"],
                "desafio_id": des_n3,
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(r_ok_time.status, 200, "{}", texto(&r_ok_time));
    assert_eq!(r_ok_time.json()["chave"]["escopo"], "time");
    assert_eq!(r_ok_time.json()["chave"]["cofre_id"], cofre_time.id);
    assert!(!texto(&r_ok_time).contains("SENHA_TIME_OK_123"));
}
