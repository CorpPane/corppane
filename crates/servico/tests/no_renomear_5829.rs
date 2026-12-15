//! Leo: nome de exibição da máquina, com o servidor real (`Srv`, banco de testes `i2_comum`).
//!
//! `PATCH /api/v1/nos/{no}` com `{"nome": "kvm-1"}`:
//! - o dono renomeia; a lista de nós devolve `nome` e mantém `maquina` (o hostname);
//! - outra pessoa recebe `403` e o nó não muda; o administrador pode;
//! - nome vazio só de espaço, com mais de 40 caracteres, com controle ou marca invisível (M-73),
//!   de tipo errado ou ausente é `400`;
//! - `null` ou texto vazio limpam (a tela volta ao hostname);
//! - cada troca vai para a auditoria como `no.renomeado`, com o nome de antes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use i2_comum::{Ambiente, Resp, TOK_ADM, TOK_ANA, TOK_BOB, acao, bearer, origem, pedir, subir};
use serde_json::{Value, json};
use servico::banco::{self, NOS};
use servico::canal::No;

fn no_de(dono: &str, id: &str) -> No {
    No {
        no: id.to_owned(),
        chave_publica: String::new(),
        impressao_digital: format!("impressao-{id}"),
        dono: dono.to_owned(),
        autorizados: Vec::new(),
        estado: "ativo".to_owned(),
        maquina: "srv800068".to_owned(),
        nome: None,
        usuario: "motor".to_owned(),
        motor: None,
        ultimo_seq: 0,
        epoca: None,
        versao_incompativel: false,
        ultimo_no_estado: None,
        sinal_de_vida: None,
        criado_em: servico::util::agora(),
    }
}

fn gravar_no(amb: &Ambiente, n: &No) {
    let n = n.clone();
    amb.srv
        .banco
        .transacao(move |tx| banco::gravar(tx, NOS, &n.no.clone(), &n))
        .unwrap();
}

fn ler_no(amb: &Ambiente, id: &str) -> No {
    amb.srv.banco.ler::<No>(NOS, id).unwrap().unwrap()
}

async fn renomear(amb: &Ambiente, tok: &str, no: &str, corpo: &Value) -> Resp {
    let corpo = corpo.to_string();
    pedir(
        amb.porta,
        "PATCH",
        &format!("/api/v1/nos/{no}"),
        &[bearer(tok), origem(), acao()],
        Some(&corpo),
    )
    .await
}

async fn item_da_lista(amb: &Ambiente, tok: &str, no: &str) -> Value {
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/nos",
        &[bearer(tok), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    r.json()["nos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["no"] == no)
        .cloned()
        .unwrap_or(Value::Null)
}

fn renomeados(amb: &Ambiente, no: &str) -> Vec<Value> {
    amb.srv
        .banco
        .auditoria()
        .unwrap()
        .into_iter()
        .filter(|r| r["tipo"] == "no.renomeado" && r["no"] == no)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dono_renomeia_e_a_lista_mostra_nome_e_hostname() {
    let amb = subir().await;
    gravar_no(&amb, &no_de("ana", "no-ana"));

    let r = renomear(&amb, TOK_ANA, "no-ana", &json!({"nome": "  kvm-1 "})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["nome"], "kvm-1");
    assert_eq!(r.json()["maquina"], "srv800068");
    assert_eq!(ler_no(&amb, "no-ana").nome.as_deref(), Some("kvm-1"));

    let item = item_da_lista(&amb, TOK_ANA, "no-ana").await;
    assert_eq!(item["nome"], "kvm-1");
    assert_eq!(
        item["maquina"], "srv800068",
        "o hostname segue como detalhe"
    );

    let aud = renomeados(&amb, "no-ana");
    assert_eq!(aud.len(), 1, "{aud:?}");
    assert_eq!(aud[0]["por"], "ana");
    assert_eq!(aud[0]["antes"], Value::Null);
    assert_eq!(aud[0]["nome"], "kvm-1");

    // `null` limpa; texto vazio também. A lista volta a mandar `nome: null`.
    let r = renomear(&amb, TOK_ANA, "no-ana", &json!({"nome": null})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(ler_no(&amb, "no-ana").nome, None);
    assert_eq!(
        item_da_lista(&amb, TOK_ANA, "no-ana").await["nome"],
        Value::Null
    );
    let aud = renomeados(&amb, "no-ana");
    assert_eq!(aud.len(), 2, "{aud:?}");
    assert_eq!(aud[1]["antes"], "kvm-1");
    assert_eq!(aud[1]["nome"], Value::Null);

    let r = renomear(&amb, TOK_ANA, "no-ana", &json!({"nome": "vps"})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let r = renomear(&amb, TOK_ANA, "no-ana", &json!({"nome": "   "})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(ler_no(&amb, "no-ana").nome, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn so_dono_ou_administrador_renomeiam() {
    let amb = subir().await;
    gravar_no(&amb, &no_de("ana", "no-ana"));

    let r = renomear(&amb, TOK_BOB, "no-ana", &json!({"nome": "do-bob"})).await;
    assert_eq!(r.status, 403, "{}", r.json());
    assert_eq!(r.codigo(), "acesso.proibido");
    assert_eq!(ler_no(&amb, "no-ana").nome, None);

    // Autorizado no nó não é dono: segue sem poder renomear.
    let mut n = ler_no(&amb, "no-ana");
    n.autorizados = vec!["bob".to_owned()];
    gravar_no(&amb, &n);
    let r = renomear(&amb, TOK_BOB, "no-ana", &json!({"nome": "do-bob"})).await;
    assert_eq!(r.status, 403, "{}", r.json());
    assert_eq!(ler_no(&amb, "no-ana").nome, None);
    assert!(renomeados(&amb, "no-ana").is_empty());

    let r = renomear(&amb, TOK_ADM, "no-ana", &json!({"nome": "kvm-1"})).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(ler_no(&amb, "no-ana").nome.as_deref(), Some("kvm-1"));
    assert_eq!(renomeados(&amb, "no-ana")[0]["por"], "adm");

    let r = renomear(&amb, TOK_ANA, "no-que-nao-existe", &json!({"nome": "x"})).await;
    assert_eq!(r.status, 404, "{}", r.json());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nome_invalido_e_400_e_nada_muda() {
    let amb = subir().await;
    gravar_no(&amb, &no_de("ana", "no-ana"));
    let quarenta = "k".repeat(40);
    let r = renomear(&amb, TOK_ANA, "no-ana", &json!({ "nome": quarenta })).await;
    assert_eq!(r.status, 200, "40 caracteres valem: {}", r.json());
    // Acento conta como um caractere, não pelos bytes.
    let r = renomear(&amb, TOK_ANA, "no-ana", &json!({ "nome": "á".repeat(40) })).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let antes = ler_no(&amb, "no-ana").nome;

    for corpo in [
        json!({ "nome": "k".repeat(41) }),
        json!({"nome": "kvm\n1"}),
        json!({"nome": "kvm\u{0007}1"}),
        json!({"nome": "kvm\u{202E}1"}),
        json!({"nome": "kvm\u{200B}1"}),
        json!({"nome": 7}),
        json!({"nome": ["kvm-1"]}),
        json!({}),
    ] {
        let r = renomear(&amb, TOK_ANA, "no-ana", &corpo).await;
        assert_eq!(r.status, 400, "{corpo}: {}", r.json());
        assert_eq!(r.codigo(), "pedido.invalido", "{corpo}");
    }
    assert_eq!(ler_no(&amb, "no-ana").nome, antes);
    assert_eq!(renomeados(&amb, "no-ana").len(), 2);
}
