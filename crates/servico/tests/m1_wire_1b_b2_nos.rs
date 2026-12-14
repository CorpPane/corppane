//! M1-WIRE-1b-b2, bloco A7 / `CM-4` (`CTM-20`): o nó que reconecta declarando outro usuário do
//! sistema operacional é recusado na conexão (`conexao.identidade_recusada`, assinada) e o fixado no
//! pareamento não muda; declarando o mesmo (ou sem declarar) conecta normalmente.
//!
//! Escrito sem rodar (regra).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod banco;

use banco::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_que_reconecta_com_outro_usuario_so_e_recusado() {
    let m = Mesa::nova("m1w1bb2-nos", "").await;
    // `parear_bruto` declara `usuario = "teste"` no pareamento: é o fixado.
    let n = m.parear_no_de_teste("ana").await;

    let outro = n
        .conectar_declarando(&m.aut.ca, m.srv.porta_nos, &[1], Some("intruso"))
        .await;
    assert_eq!(
        outro.aceito["erro"]["codigo"], "conexao.identidade_recusada",
        "{}",
        outro.aceito
    );
    assert!(n.recusa_assinada(&outro, &outro.aceito, &outro.desafio));

    // Vazio também é outro usuário (não é o fixado).
    let mut c_tipo = n
        .conectar_declarando(&m.aut.ca, m.srv.porta_nos, &[1], Some(""))
        .await;
    assert_eq!(
        c_tipo.aceito["erro"]["codigo"], "conexao.identidade_recusada",
        "{}",
        c_tipo.aceito
    );
    let _ = c_tipo.ws.close(None).await;

    // O mesmo usuário (com espaço nas pontas) passa; sem o campo também.
    let mut certo = n
        .conectar_declarando(&m.aut.ca, m.srv.porta_nos, &[1], Some(" teste "))
        .await;
    assert_eq!(certo.aceito["tipo"], "aceito", "{}", certo.aceito);
    let _ = certo.ws.close(None).await;
    let mut sem = n.conectar(&m.aut.ca, m.srv.porta_nos).await;
    assert_eq!(sem.aceito["tipo"], "aceito", "{}", sem.aceito);
    let _ = sem.ws.close(None).await;

    // O fixado não mudou com a tentativa.
    let (st, r) = m.http("GET", "/v1/nos", Some("ana"), None).await;
    assert_eq!(st, 200, "{r}");
    let lista = r["nos"].as_array().cloned().unwrap_or_default();
    let meu = lista
        .iter()
        .find(|x| x["no"] == n.no.as_str())
        .expect("nó na lista");
    assert_eq!(meu["usuario"], "teste", "{meu}");
}
