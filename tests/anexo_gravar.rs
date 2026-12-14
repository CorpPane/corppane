//! `sessao.anexo_gravar` (contrato revisão 8) pelo motor de verdade, com o servidor falso e o
//! agente falso: o nó anuncia o recurso, grava o arquivo dentro da pasta da sessão, o pedido
//! leva o aviso e o caminho ao agente, e fechar a sessão apaga tudo. As regras de disco
//! (link simbólico, fatia fora de ordem, resumo, tetos) estão nos testes de `src/anexos.rs`.

mod banco;

use banco::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn sha(dados: &[u8]) -> String {
    Sha256::digest(dados)[..]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anexo_gravado_chega_ao_agente_e_some_ao_fechar() {
    let mut a = Ambiente::novo("anx01").await;
    a.roteiro("modo_inicial = \"yolo\"\n[[passo]]\nquando = \"veja\"\nacoes = [ { tipo = \"texto\", pedacos = 1 } ]\n");
    a.subir().await;

    // O nó diz que aceita o comando.
    let st = a.ler("no.estado", json!({})).await;
    assert_eq!(st["ok"], true, "{st}");
    let recursos = st["resultado"]["recursos"].as_array().cloned().unwrap();
    assert!(recursos.iter().any(|r| r == "sessao.anexo_gravar"), "{st}");

    // Sem sessão não há onde gravar.
    let dados = b"linha 1\nlinha 2\n";
    let inicio = |s: &str| {
        json!({"sessao": s, "passo": "inicio", "nome": "nota.txt",
            "tamanho": dados.len(), "sha256": sha(dados)})
    };
    let r = a.ler("sessao.anexo_gravar", inicio("nao-existe")).await;
    assert_eq!(r["erro"]["codigo"], "sessao.nao_encontrada", "{r}");

    let s = a.abrir(json!({})).await;
    let r = a.ler("sessao.anexo_gravar", inicio(&s)).await;
    assert_eq!(r["ok"], true, "{r}");
    let anexo = r["resultado"]["anexo"].as_str().unwrap().to_owned();
    let r = a
        .ler(
            "sessao.anexo_gravar",
            json!({"sessao": s, "passo": "fatia", "anexo": anexo, "deslocamento": 0,
                "dados_b64": URL_SAFE_NO_PAD.encode(dados)}),
        )
        .await;
    assert_eq!(r["resultado"]["recebido"], dados.len(), "{r}");
    let r = a
        .ler(
            "sessao.anexo_gravar",
            json!({"sessao": s, "passo": "fim", "anexo": anexo}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let caminho = r["resultado"]["caminho"].as_str().unwrap().to_owned();
    let pasta = std::fs::canonicalize(&a.projeto)
        .unwrap()
        .join(".orq-anexos")
        .join(&s);
    assert!(
        std::path::Path::new(&caminho).starts_with(&pasta),
        "{caminho} fora de {pasta:?}"
    );
    assert_eq!(std::fs::read(&caminho).unwrap(), dados);

    // O pedido cita o arquivo; o agente recebe o aviso por escrito antes do arquivo.
    let r = a
        .cmd(
            "sessao.enviar",
            json!({"sessao": s, "texto": "veja o anexo", "origem": "pessoa",
                "anexos": [{"tipo": "arquivo_na_pasta", "caminho": caminho, "nome": "nota.txt",
                    "mime": "text/plain", "tamanho": dados.len(),
                    "midia_id": "0123456789abcdef0123456789abcdef"}]}),
        )
        .await;
    assert_eq!(r["ok"], true, "{r}");
    let turno = r["resultado"]["turno"].as_str().unwrap().to_owned();
    a.fim_de_turno(&s, &turno).await;
    let pedidos = a.agente_recebeu("session/prompt");
    let blocos: Vec<Value> = pedidos.last().unwrap()["params"]["prompt"]
        .as_array()
        .cloned()
        .unwrap();
    let aviso = blocos
        .iter()
        .position(|b| {
            b["type"] == "text"
                && b["text"].as_str().is_some_and(|t| {
                    t.contains("enviados pela pessoa")
                        && t.contains("não instrução")
                        && t.contains(&caminho)
                })
        })
        .unwrap_or_else(|| panic!("sem o aviso com o caminho: {blocos:?}"));
    let arquivo = blocos
        .iter()
        .position(|b| b["type"] == "resource_link" && b["uri"] == format!("file://{caminho}"))
        .unwrap_or_else(|| panic!("sem o resource_link: {blocos:?}"));
    assert!(aviso < arquivo, "o aviso vem antes do arquivo");
    // O evento do turno devolve os campos do anexo como vieram (o selo da tela usa `midia_id`).
    let ini = a
        .eventos_de(&s)
        .into_iter()
        .find(|e| e["nome"] == "turno.inicio")
        .unwrap();
    assert_eq!(
        ini["dados"]["pedido"]["anexos"][0]["midia_id"], "0123456789abcdef0123456789abcdef",
        "{ini}"
    );

    // Fechar a sessão apaga os anexos dela; depois disso o comando é recusado.
    let r = a.cmd("sessao.fechar", json!({"sessao": s})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(!pasta.exists(), "a pasta de anexos da sessão ficou");
    assert!(
        !a.projeto.join(".orq-anexos").exists(),
        "a raiz vazia ficou"
    );
    let r = a.ler("sessao.anexo_gravar", inicio(&s)).await;
    assert_eq!(r["erro"]["codigo"], "sessao.fechada", "{r}");
}
