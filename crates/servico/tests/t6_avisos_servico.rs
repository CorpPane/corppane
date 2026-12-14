//! T6 da virada: `POST /api/v1/avisos/emitir` por credencial de serviço (`c6_avisos.rs`,
//! `C6-14.3`).
//!
//! Cobre: token com o escopo `avisos:emitir` emite para a conta dona dele (`201`, e `200` na
//! repetição) só com `Authorization: Bearer`, com origem `rotina`/`script`, `origem_id` próprio
//! e o detalhe redigido; a `Idempotency-Key` vale entre as duas origens; token sem o escopo,
//! destinatário fora da lista (igual para conta que existe e que não existe), papel de
//! administrador do token, origem forjada e conta dona `so_apps`, suspensa ou ausente dão `403`;
//! o balde por minuto limita as recusas auditadas; o teto `60/h` do pipeline vale para o emissor
//! de serviço sem gastar o da pessoa; a auditoria registra recusas e avisos novos sem o texto
//! do aviso; e a rota de pessoa segue como era.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{
    Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, TOK_SVC, acao, bearer, origem, pedir, subir_com,
};
use serde_json::{Value, json};
use servico::config::{Papel, TipoAtor, Token};
use servico::nucleo::estado::sha256_hex;

const ROTA: &str = "/api/v1/avisos/emitir";
const SVC_ANA: &str = "tok-t6-svc-ana-0123456789abcdef";
const SVC_ANA_SEM_ESCOPO: &str = "tok-t6-svc-ana-sem-0123456789abcdef";
const SVC_ADM: &str = "tok-t6-svc-adm-0123456789abcdef";
const SVC_BOB: &str = "tok-t6-svc-bob-0123456789abcdef";
const SVC_SO_APPS: &str = "tok-t6-svc-soapps-0123456789abcdef";
const SVC_FANTASMA: &str = "tok-t6-svc-fantasma-0123456789abcdef";

/// Pedaço com forma de credencial posto no detalhe, para ver a redação do pipeline.
const BEARER_NO_DETALHE: &str = "abcdefgh12345678";

// ------------------------------------------------------------ ajudantes

fn token_de_servico(tok: &str, pessoa: &str, nome: &str, papel: Papel, escopos: &[&str]) -> Token {
    Token {
        resumo: format!("sha256:{}", sha256_hex(tok)),
        pessoa: pessoa.to_owned(),
        nome: nome.to_owned(),
        papel,
        tipo_ator: TipoAtor::Servico,
        escopos: escopos.iter().map(|e| (*e).to_owned()).collect(),
    }
}

/// O banco comum mais os tokens de serviço deste arquivo. `robo` (`TOK_SVC`) já vem do banco
/// comum: serviço sem escopo e sem conta.
async fn subir_t6() -> Ambiente {
    subir_com(|cfg| {
        cfg.token.extend([
            token_de_servico(
                SVC_ANA,
                "ana",
                "robo-da-ana",
                Papel::Usuario,
                &["avisos:emitir"],
            ),
            token_de_servico(
                SVC_ANA_SEM_ESCOPO,
                "ana",
                "robo-sem-escopo",
                Papel::Usuario,
                &["agentes:limites:ler"],
            ),
            token_de_servico(
                SVC_ADM,
                "adm",
                "robo-do-adm",
                Papel::Administrador,
                &["avisos:emitir"],
            ),
            token_de_servico(
                SVC_BOB,
                "bob",
                "robo-do-bob",
                Papel::Usuario,
                &["avisos:emitir"],
            ),
            token_de_servico(
                SVC_SO_APPS,
                "soapps",
                "robo-so-apps",
                Papel::Usuario,
                &["avisos:emitir"],
            ),
            token_de_servico(
                SVC_FANTASMA,
                "fantasma",
                "robo-fantasma",
                Papel::Usuario,
                &["avisos:emitir"],
            ),
        ]);
    })
    .await
}

/// Como o serviço chama: só `Authorization: Bearer`, sem `Origin` e sem `X-Nucleo-Acao`.
async fn emitir_svc(amb: &Ambiente, tok: &str, corpo: &Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(tok)],
        Some(&corpo.to_string()),
    )
    .await
}

/// Como a pessoa chama (sessão de teste por token): com `Origin` e `X-Nucleo-Acao`.
async fn emitir_pessoa(amb: &Ambiente, tok: &str, corpo: &Value) -> Resp {
    pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(tok), origem(), acao()],
        Some(&corpo.to_string()),
    )
    .await
}

async fn por_ti(amb: &Ambiente, tok: &str, consulta: &str) -> Vec<Value> {
    let r = pedir(
        amb.porta,
        "GET",
        &format!("/api/v1/por-ti/avisos{consulta}"),
        &[bearer(tok)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    r.json()["itens"].as_array().cloned().unwrap_or_default()
}

fn com_titulo<'a>(itens: &'a [Value], titulo: &str) -> &'a Value {
    itens
        .iter()
        .find(|i| i["titulo"] == titulo)
        .unwrap_or_else(|| panic!("sem aviso {titulo:?} em {itens:?}"))
}

/// Linhas da auditoria deste arquivo, pelo `tipo`.
fn auditoria(amb: &Ambiente, tipo: &str) -> Vec<Value> {
    amb.srv
        .banco
        .auditoria()
        .unwrap()
        .into_iter()
        .filter(|r| r["tipo"] == tipo)
        .collect()
}

fn recusas(amb: &Ambiente, pessoa: &str, motivo: &str) -> Vec<Value> {
    auditoria(amb, "aviso.servico_recusado")
        .into_iter()
        .filter(|r| r["pessoa"] == pessoa && r["motivo"] == motivo)
        .collect()
}

async fn avisos_gravados(amb: &Ambiente, destinatario: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM avisos_central WHERE destinatario = ?1")
        .bind(destinatario)
        .fetch_one(amb.srv.banco.pool_nucleo())
        .await
        .unwrap()
}

// ------------------------------------------------------------ 1. Emite para a conta dona

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_servico_com_escopo_emite_para_a_conta_dona() {
    let amb = subir_t6().await;

    // Só `Authorization: Bearer`, no formato que as rotinas mandam (categoria da CLI).
    let corpo = json!({
        "titulo": "Rotina vigia falhou",
        "detalhe": format!("saiu com Authorization: Bearer {BEARER_NO_DETALHE} no log"),
        "categoria": "rotina",
        "gravidade": "atencao",
        "chave_dedupe": "vigia:falhou",
    });
    let r1 = emitir_svc(&amb, SVC_ANA, &corpo).await;
    assert_eq!(r1.status, 201, "{:?}", r1.json());
    assert_eq!(r1.json()["ok"], true);
    assert_eq!(r1.json()["deduplicado"], false);
    assert_eq!(r1.json()["ocorrencias"], 1);
    let id1 = r1.json()["aviso_id"].as_str().unwrap().to_owned();

    // A repetição com a mesma chave não cria outro aviso.
    let r2 = emitir_svc(&amb, SVC_ANA, &corpo).await;
    assert_eq!(r2.status, 200, "{:?}", r2.json());
    assert_eq!(r2.json()["deduplicado"], true);
    assert_eq!(r2.json()["ocorrencias"], 2);
    assert_eq!(r2.json()["aviso_id"], id1.as_str());

    // `destinatario` igual à conta dona e sem categoria: origem `script`.
    let r3 = emitir_svc(
        &amb,
        SVC_ANA,
        &json!({ "destinatario": "ana", "titulo": "Script terminou" }),
    )
    .await;
    assert_eq!(r3.status, 201, "{:?}", r3.json());
    let id3 = r3.json()["aviso_id"].as_str().unwrap().to_owned();

    // Mandar `Origin` e `X-Nucleo-Acao` junto não muda nada.
    let r4 = emitir_pessoa(
        &amb,
        SVC_ANA,
        &json!({ "titulo": "Com cabeçalhos de navegador", "categoria": "script" }),
    )
    .await;
    assert_eq!(r4.status, 201, "{:?}", r4.json());

    // O que a dona vê: origem de rotina ou script, emissor de serviço, categoria de push
    // `aviso`, e o detalhe sem o pedaço com forma de credencial.
    let itens = por_ti(&amb, TOK_ANA, "?filtro=rotinas").await;
    assert_eq!(itens.len(), 3, "{itens:?}");
    let a1 = com_titulo(&itens, "Rotina vigia falhou");
    assert_eq!(a1["id"], id1.as_str());
    assert_eq!(a1["origem_tipo"], "rotina");
    assert_eq!(a1["origem_id"], "servico/ana");
    assert_eq!(a1["categoria"], "aviso");
    assert_eq!(a1["gravidade"], "atencao");
    assert_eq!(a1["ocorrencias"], 2);
    let detalhe = a1["detalhe"].as_str().unwrap();
    assert!(!detalhe.contains(BEARER_NO_DETALHE), "{detalhe}");
    assert!(detalhe.contains("[SEGREDO_REDIGIDO:"), "{detalhe}");
    let a3 = com_titulo(&itens, "Script terminou");
    assert_eq!(a3["origem_tipo"], "script");
    assert_eq!(a3["origem_id"], "servico/ana");
    assert_eq!(
        com_titulo(&itens, "Com cabeçalhos de navegador")["origem_tipo"],
        "script"
    );
    assert!(por_ti(&amb, TOK_ANA, "?filtro=pessoas").await.is_empty());
    // Ninguém mais recebeu.
    assert_eq!(avisos_gravados(&amb, "ana").await, 3);
    assert_eq!(avisos_gravados(&amb, "bob").await, 0);
    assert_eq!(avisos_gravados(&amb, "adm").await, 0);

    // Auditoria: uma linha por aviso novo (a repetição deduplicada não entra), com a conta
    // dona, o nome do token e o aviso, e sem o texto.
    let emitidos = auditoria(&amb, "aviso.servico_emitido");
    assert_eq!(emitidos.len(), 3, "{emitidos:?}");
    let e1 = emitidos
        .iter()
        .find(|e| e["aviso_id"] == id1.as_str())
        .unwrap();
    assert_eq!(e1["pessoa"], "ana");
    assert_eq!(e1["token"], "robo-da-ana");
    assert_eq!(e1["destinatario"], "ana");
    assert_eq!(e1["origem_tipo"], "rotina");
    let e3 = emitidos
        .iter()
        .find(|e| e["aviso_id"] == id3.as_str())
        .unwrap();
    assert_eq!(e3["origem_tipo"], "script");
    let tudo = serde_json::to_string(&emitidos).unwrap();
    for proibido in [
        "Rotina vigia falhou",
        "Script terminou",
        BEARER_NO_DETALHE,
        "vigia:falhou",
        SVC_ANA,
    ] {
        assert!(!tudo.contains(proibido), "{proibido} em {tudo}");
    }
    assert!(auditoria(&amb, "aviso.servico_recusado").is_empty());
}

// ------------------------------------------------------------ 2. Idempotency-Key

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_servico_idempotency_key_vale_entre_rotina_e_script() {
    let amb = subir_t6().await;
    let cab = [
        bearer(SVC_ANA),
        ("Idempotency-Key", "aviso-t6-idem-0001".to_owned()),
    ];
    let rotina = json!({ "titulo": "Fechamento", "categoria": "rotina" }).to_string();
    let a = pedir(amb.porta, "POST", ROTA, &cab, Some(&rotina)).await;
    assert_eq!(a.status, 201, "{:?}", a.json());
    let b = pedir(amb.porta, "POST", ROTA, &cab, Some(&rotina)).await;
    assert_eq!(b.status, 200, "{:?}", b.json());
    assert_eq!(b.json()["aviso_id"], a.json()["aviso_id"]);

    // A mesma chave com outro corpo é conflito, inclusive quando o que muda é a origem.
    for outro in [
        json!({ "titulo": "Fechamento", "categoria": "script" }),
        json!({ "titulo": "Fechamento" }),
        json!({ "titulo": "Fechamento de outro dia", "categoria": "rotina" }),
    ] {
        let c = pedir(amb.porta, "POST", ROTA, &cab, Some(&outro.to_string())).await;
        assert_eq!(c.status, 409, "{outro} → {:?}", c.json());
        assert_eq!(c.codigo(), "contrato.conflito_idempotencia");
    }
    assert_eq!(avisos_gravados(&amb, "ana").await, 1);

    // A chave da pessoa e a do serviço não se misturam: mesma chave, mesmo título, outro aviso.
    let cab_pessoa = [
        bearer(TOK_ANA),
        origem(),
        acao(),
        ("Idempotency-Key", "aviso-t6-idem-0001".to_owned()),
    ];
    let p = pedir(
        amb.porta,
        "POST",
        ROTA,
        &cab_pessoa,
        Some(&json!({ "titulo": "Fechamento" }).to_string()),
    )
    .await;
    assert_eq!(p.status, 201, "{:?}", p.json());
    assert_ne!(p.json()["aviso_id"], a.json()["aviso_id"]);
    assert_eq!(avisos_gravados(&amb, "ana").await, 2);
}

// ------------------------------------------------------------ 3. Recusas

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_servico_sem_escopo_ou_fora_da_lista_recusa_403() {
    let amb = subir_t6().await;
    let bom = json!({ "titulo": "Aviso do robô", "categoria": "rotina" });

    // Sem o escopo `avisos:emitir` (com outro escopo, ou sem nenhum): `403`, como antes.
    for tok in [SVC_ANA_SEM_ESCOPO, TOK_SVC] {
        let r = emitir_svc(&amb, tok, &bom).await;
        assert_eq!(r.status, 403, "{:?}", r.json());
        assert_eq!(r.codigo(), "acesso.proibido");
        // Com os cabeçalhos de navegador também não.
        let r = emitir_pessoa(&amb, tok, &bom).await;
        assert_eq!(r.status, 403, "{:?}", r.json());
    }
    // A recusa vem antes de olhar o corpo: corpo inválido dá o mesmo `403`.
    let r = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(SVC_ANA_SEM_ESCOPO)],
        Some("{não é json"),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // Destinatário fora da lista do token: `403` igual para conta que existe e que não existe.
    let para_bob = emitir_svc(
        &amb,
        SVC_ANA,
        &json!({ "destinatario": "bob", "titulo": "Para o Bob" }),
    )
    .await;
    let para_ninguem = emitir_svc(
        &amb,
        SVC_ANA,
        &json!({ "destinatario": "conta-que-nao-existe", "titulo": "Para ninguém" }),
    )
    .await;
    assert_eq!(para_bob.status, 403, "{:?}", para_bob.json());
    assert_eq!(para_bob.codigo(), "acesso.proibido");
    assert_eq!(para_ninguem.status, 403, "{:?}", para_ninguem.json());
    assert_eq!(para_bob.json()["erro"], para_ninguem.json()["erro"]);
    for torto in ["", " ana", "ana ", "Ana", "ana,bob", "*"] {
        let r = emitir_svc(
            &amb,
            SVC_ANA,
            &json!({ "destinatario": torto, "titulo": "Torto" }),
        )
        .await;
        assert_eq!(r.status, 403, "{torto:?} → {:?}", r.json());
    }

    // O papel de administrador do token não alarga: só a própria conta.
    let r = emitir_svc(
        &amb,
        SVC_ADM,
        &json!({ "destinatario": "bob", "titulo": "Do robô do adm" }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    let r = emitir_svc(&amb, SVC_ADM, &json!({ "titulo": "Para o próprio adm" })).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    // (A pessoa administradora continua emitindo para outra conta, pela sessão dela.)
    let r = emitir_pessoa(
        &amb,
        TOK_ADM,
        &json!({ "destinatario": "bob", "titulo": "Da pessoa adm" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());

    // Origem que não é de serviço: forja (`403`); fora do vocabulário: `400`.
    for forjada in ["sistema", "seguranca", "app"] {
        let r = emitir_svc(
            &amb,
            SVC_ANA,
            &json!({ "titulo": "Forjado", "categoria": forjada }),
        )
        .await;
        assert_eq!(r.status, 403, "{forjada} → {:?}", r.json());
        assert_eq!(r.codigo(), "acesso.proibido");
    }
    for corpo in [
        json!({ "titulo": "ok", "categoria": "aviso" }),
        json!({ "titulo": "ok", "categoria": "duvida" }),
        json!({ "titulo": "ok", "categoria": "pessoa" }),
        json!({ "titulo": "ok", "categoria": "Rotina" }),
        json!({ "titulo": "" }),
        json!({ "titulo": "x".repeat(141) }),
        json!({ "titulo": "ok", "detalhe": "y".repeat(301) }),
        json!({ "titulo": "ok", "campo_estranho": 1 }),
        json!({ "titulo": "ok", "area_id": "a b" }),
        json!({ "titulo": "ok", "rota_destino": "https://fora.invalid/" }),
        json!({ "titulo": "ok", "chave_dedupe": "supressao:x" }),
    ] {
        let r = emitir_svc(&amb, SVC_ANA, &corpo).await;
        assert_eq!(r.status, 400, "{corpo} → {:?}", r.json());
    }

    // Conta dona `so_apps`, ausente e suspensa.
    let r = emitir_svc(&amb, SVC_SO_APPS, &bom).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.somente_apps");
    let r = emitir_svc(&amb, SVC_FANTASMA, &bom).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");
    let r = emitir_svc(&amb, SVC_BOB, &bom).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    // 049: `(estado = 'suspensa') = (desativado_em IS NOT NULL)`, como a suspensão do C3 grava.
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = criado_em WHERE pessoa = 'bob'",
    )
    .execute(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let r = emitir_svc(&amb, SVC_BOB, &bom).await;
    assert_eq!(r.status, 403, "{:?}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");

    // Nada foi gravado além do que foi aceito: o do adm para si, o da pessoa adm para o Bob e
    // o do robô do Bob antes da suspensão.
    assert_eq!(avisos_gravados(&amb, "ana").await, 0);
    assert_eq!(avisos_gravados(&amb, "adm").await, 1);
    assert_eq!(avisos_gravados(&amb, "bob").await, 2);
    assert_eq!(avisos_gravados(&amb, "soapps").await, 0);

    // Auditoria das recusas: quem, com que token e por quê. Sem o texto do aviso.
    let sem_escopo = recusas(&amb, "ana", "sem_escopo");
    assert_eq!(sem_escopo.len(), 3, "{sem_escopo:?}");
    assert!(sem_escopo.iter().all(|r| r["token"] == "robo-sem-escopo"));
    assert_eq!(recusas(&amb, "robo", "sem_escopo").len(), 2);
    let fora = recusas(&amb, "ana", "destinatario_fora_da_lista");
    assert_eq!(fora.len(), 8, "{fora:?}");
    assert!(fora.iter().all(|r| r["token"] == "robo-da-ana"));
    assert!(fora.iter().any(|r| r["destinatario_pedido"] == "bob"));
    assert!(
        fora.iter()
            .any(|r| r["destinatario_pedido"] == "conta-que-nao-existe")
    );
    assert!(
        fora.iter()
            .any(|r| r["destinatario_pedido"] == "(inválido)")
    );
    let fora_adm = recusas(&amb, "adm", "destinatario_fora_da_lista");
    assert_eq!(fora_adm.len(), 1, "{fora_adm:?}");
    assert_eq!(fora_adm[0]["token"], "robo-do-adm");
    assert_eq!(recusas(&amb, "ana", "origem_forjada").len(), 3);
    assert_eq!(recusas(&amb, "soapps", "conta_dona_so_apps").len(), 1);
    assert_eq!(recusas(&amb, "fantasma", "conta_dona_inativa").len(), 1);
    assert_eq!(recusas(&amb, "bob", "conta_dona_inativa").len(), 1);
    let tudo = serde_json::to_string(&auditoria(&amb, "aviso.servico_recusado")).unwrap();
    for proibido in ["Aviso do robô", "Para o Bob", "Forjado", SVC_ANA, TOK_SVC] {
        assert!(!tudo.contains(proibido), "{proibido} em {tudo}");
    }
    // Pedido inválido (`400`) não é recusa de autorização: não vai para a auditoria.
    assert_eq!(auditoria(&amb, "aviso.servico_recusado").len(), 20);
}

// ------------------------------------------------------------ 4. Balde por minuto

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_servico_balde_por_minuto_limita_as_recusas_auditadas() {
    let amb = subir_t6().await;
    let corpo = json!({ "titulo": "Insistente" });

    // Trinta tentativas por minuto por conta dona; daí em diante `429`, sem auditar.
    for i in 0..30 {
        let r = emitir_svc(&amb, TOK_SVC, &corpo).await;
        assert_eq!(r.status, 403, "tentativa {i}: {:?}", r.json());
    }
    for _ in 0..3 {
        let r = emitir_svc(&amb, TOK_SVC, &corpo).await;
        assert_eq!(r.status, 429, "{:?}", r.json());
        assert_eq!(r.codigo(), "acesso.taxa_excedida");
        assert!(r.h("retry-after").is_some());
    }
    assert_eq!(recusas(&amb, "robo", "sem_escopo").len(), 30);

    // O balde é por conta dona: o robô da Ana segue emitindo, e a Ana pessoa também.
    let r = emitir_svc(&amb, SVC_ANA, &corpo).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let r = emitir_pessoa(&amb, TOK_ANA, &corpo).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
}

// ------------------------------------------------------------ 5. Teto de 60 por hora

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_servico_teto_de_60_por_hora_e_do_emissor_de_servico() {
    let amb = subir_t6().await;
    // Sessenta avisos do emissor de serviço da Ana na última hora, postos direto no banco (o
    // balde por minuto não deixaria chegar a tanto por HTTP dentro do teste).
    let agora = servico::util::agora_unix();
    for i in 0..60 {
        sqlx::query(
            "INSERT INTO avisos_central ( \
                id, ref_push, destinatario, origem_tipo, origem_id, categoria_push, gravidade, \
                chave_dedupe, titulo, detalhe, rota_destino, sinais_texto_json, ocorrencias, \
                criado_em, atualizado_em \
             ) VALUES (?1, ?2, 'ana', 'rotina', 'servico/ana', 'aviso', 'info', '', \
                'Semeado', '', '', '[]', 1, ?3, ?3)",
        )
        .bind(format!("aviso-t6-semeado-{i:03}"))
        .bind(format!("ref-t6-semeado-{i:03}-0123456789abcdef0123456789"))
        .bind(agora - 120)
        .execute(amb.srv.banco.pool_nucleo())
        .await
        .unwrap();
    }

    let r = emitir_svc(
        &amb,
        SVC_ANA,
        &json!({ "titulo": "O sexagésimo primeiro", "categoria": "rotina" }),
    )
    .await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    assert_eq!(r.codigo(), "aviso.limite_taxa");
    assert!(r.h("retry-after").is_some());
    // Nem com outra origem: o teto é do emissor, não da origem.
    let r = emitir_svc(&amb, SVC_ANA, &json!({ "titulo": "Como script" })).await;
    assert_eq!(r.status, 429, "{:?}", r.json());
    let titulos: Vec<String> = sqlx::query_scalar(
        "SELECT titulo FROM avisos_central WHERE destinatario = 'ana' AND origem_tipo != 'sistema'",
    )
    .fetch_all(amb.srv.banco.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(titulos.len(), 60, "{titulos:?}");
    assert!(titulos.iter().all(|t| t == "Semeado"));
    assert!(auditoria(&amb, "aviso.servico_emitido").is_empty());

    // O teto da pessoa é outro (`origem_id` dela): a Ana segue emitindo para si.
    let r = emitir_pessoa(&amb, TOK_ANA, &json!({ "titulo": "Da própria Ana" })).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    // E o robô de outra conta não é afetado.
    let r = emitir_svc(&amb, SVC_BOB, &json!({ "titulo": "Do robô do Bob" })).await;
    assert_eq!(r.status, 201, "{:?}", r.json());
}

// ------------------------------------------------------------ 6. A rota de pessoa segue igual

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_rota_de_pessoa_segue_igual() {
    let amb = subir_t6().await;

    // Pessoa: `X-Nucleo-Acao` continua obrigatório, e a categoria continua sendo a de push.
    let sem_acao = pedir(
        amb.porta,
        "POST",
        ROTA,
        &[bearer(TOK_ANA), origem()],
        Some(&json!({ "titulo": "Sem ação" }).to_string()),
    )
    .await;
    assert_eq!(sem_acao.status, 403, "{:?}", sem_acao.json());
    assert_eq!(sem_acao.codigo(), "acesso.cabecalho_acao_obrigatorio");
    let r = emitir_pessoa(
        &amb,
        TOK_ANA,
        &json!({ "titulo": "Categoria da CLI", "categoria": "rotina" }),
    )
    .await;
    assert_eq!(r.status, 400, "{:?}", r.json());
    let r = emitir_pessoa(
        &amb,
        TOK_ANA,
        &json!({ "titulo": "Da Ana", "categoria": "entrega", "chave_dedupe": "ana:1" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());
    let r = emitir_pessoa(
        &amb,
        TOK_ANA,
        &json!({ "titulo": "Da Ana", "categoria": "entrega", "chave_dedupe": "ana:1" }),
    )
    .await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["ocorrencias"], 2);
    let r = emitir_pessoa(
        &amb,
        TOK_ANA,
        &json!({ "destinatario": "bob", "titulo": "Para o Bob" }),
    )
    .await;
    assert_eq!(r.status, 403, "{:?}", r.json());

    // A mesma `chave_dedupe` no serviço é outro aviso: a origem separa os dois.
    let r = emitir_svc(
        &amb,
        SVC_ANA,
        &json!({ "titulo": "Do robô", "categoria": "rotina", "chave_dedupe": "ana:1" }),
    )
    .await;
    assert_eq!(r.status, 201, "{:?}", r.json());

    let itens = por_ti(&amb, TOK_ANA, "").await;
    assert_eq!(itens.len(), 2, "{itens:?}");
    let da_ana = com_titulo(&itens, "Da Ana");
    assert_eq!(da_ana["origem_tipo"], "pessoa");
    assert_eq!(da_ana["origem_id"], "ana");
    assert_eq!(da_ana["categoria"], "entrega");
    assert_eq!(com_titulo(&itens, "Do robô")["origem_id"], "servico/ana");
    assert!(por_ti(&amb, TOK_BOB, "").await.is_empty());
    // A emissão de pessoa não entra na auditoria do serviço.
    assert_eq!(auditoria(&amb, "aviso.servico_emitido").len(), 1);
}
