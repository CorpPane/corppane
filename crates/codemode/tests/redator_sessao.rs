//! Redator da sessão no modo código: o segredo de um conector liberado para a conversa não sai
//! do script em nenhuma das formas óbvias (cru, base64 padrão e URL, URL-encoding, hex), mesmo
//! quando chega por outro caminho (aqui, um módulo do host que devolve o texto).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use nucleo_codemode::{
    ChamadaHostModulo, DespachanteCodeMode, EntradaCodigo, FuturoHost, ServicoCodeMode,
};
use nucleo_conectores::conectores::{
    ConversaConector, EntradaDefinirUso, EntradaSalvarConector, EntradaSegredoConector,
    PessoaConector, ServicoConectores,
};
use nucleo_conectores::mcp_cliente::{ClienteMcp, OpcoesClienteMcp};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use serde_json::Value;
use tempfile::TempDir;

/// Valor de teste, sem relação com credencial alguma.
const VALOR: &str = "valor-de-teste-redator/F5+sessao";

fn b64(bytes: &[u8], url: bool) -> String {
    let tabela: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for bloco in bytes.chunks(3) {
        let n = (u32::from(bloco[0]) << 16)
            | (u32::from(*bloco.get(1).unwrap_or(&0)) << 8)
            | u32::from(*bloco.get(2).unwrap_or(&0));
        for i in 0..=bloco.len() {
            out.push(char::from(tabela[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn formas() -> Vec<(&'static str, String)> {
    let hex: String = VALOR.bytes().map(|b| format!("{b:02x}")).collect();
    vec![
        ("cru", VALOR.to_owned()),
        ("base64", b64(VALOR.as_bytes(), false)),
        ("base64url", b64(VALOR.as_bytes(), true)),
        ("url", VALOR.replace('/', "%2F").replace('+', "%2B")),
        ("hex", hex.clone()),
        ("HEX", hex.to_ascii_uppercase()),
    ]
}

/// Host que devolve, no `drive.ler`, o valor em todas as formas.
struct HostQueVaza;

impl DespachanteCodeMode for HostQueVaza {
    fn chamar_modulo<'a>(
        &'a self,
        _pessoa: &'a PessoaConector,
        _conversa: &'a ConversaConector,
        _chamada: ChamadaHostModulo,
    ) -> FuturoHost<'a> {
        Box::pin(async move {
            let linhas: Vec<String> = formas()
                .into_iter()
                .map(|(nome, f)| format!("{nome}={f}"))
                .collect();
            Ok(Value::String(format!(
                "a.md\n<conteudo-de-arquivo>\n{}\n</conteudo-de-arquivo>",
                linhas.join("\n")
            )))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn segredo_do_conector_sai_mascarado_em_todas_as_formas() {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let agora = 1_760_000_000_000i64;
    let conectores = Arc::new(ServicoConectores::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        None,
        Arc::new(Cofre::novo(
            "chave-mestra-de-teste-do-redator-com-mais-de-32-chars",
        )),
        Arc::new(ClienteMcp::novo(OpcoesClienteMcp::default())),
        Vec::new(),
        None,
        None,
    ));
    let dona = PessoaConector {
        email: "dona@exemplo.invalid".to_owned(),
        nome: "Dona".to_owned(),
        via: "tela".to_owned(),
    };
    let salvo = conectores
        .salvar(
            &dona,
            &EntradaSalvarConector {
                slug: "docs".to_owned(),
                nome: "Docs".to_owned(),
                url: "https://mcp.docs.exemplo.com/mcp".to_owned(),
                segredos: Some(vec![EntradaSegredoConector::novo(
                    "cabecalho",
                    "Authorization",
                    Some(format!("Bearer {VALOR}")),
                )]),
                ..EntradaSalvarConector::default()
            },
            agora,
        )
        .await
        .unwrap();
    conectores
        .definir_uso(
            &dona,
            salvo.id,
            &EntradaDefinirUso {
                funcionario_id: 0,
                nivel: "leitura".to_owned(),
                permitidas: Vec::new(),
            },
            agora,
        )
        .await
        .unwrap();
    let conv = ConversaConector {
        id: 1,
        email: dona.email.clone(),
        funcionario_id: Some(0),
        agente: "claude".to_owned(),
        sessao: Some("s1".to_owned()),
        cwd: "/srv".to_owned(),
    };
    let codemode = ServicoCodeMode::novo(
        Some(Arc::clone(&conectores)),
        Some(Arc::new(HostQueVaza)),
        None,
    );

    // Retorno e log do script.
    let saida = codemode
        .executar_pelo_chat(
            &dona,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                    const t = await orq.drive.ler("a.md");
                    console.log(t);
                    return t;
                "#
                .to_owned(),
            },
            agora + 1,
        )
        .await
        .expect("script roda");
    for (nome, f) in formas() {
        assert!(
            !saida.contains(&f),
            "vazou a forma {nome} no retorno: {saida}"
        );
    }
    assert!(saida.contains("cru="), "o resto do texto segue: {saida}");

    // Erro do script.
    let erro = codemode
        .executar_pelo_chat(
            &dona,
            &conv,
            &EntradaCodigo {
                codigo: r#"
                    const t = await orq.drive.ler("a.md");
                    throw new Error("falhou: " + (t.texto ?? JSON.stringify(t)));
                "#
                .to_owned(),
            },
            agora + 2,
        )
        .await
        .expect_err("script lança");
    for (nome, f) in formas() {
        assert!(
            !erro.mensagem.contains(&f),
            "vazou a forma {nome} no erro: {}",
            erro.mensagem
        );
    }

    // Outra conversa sem o conector liberado (outro funcionário): o redator dela não conhece o
    // valor, e o texto que não é segredo dela passa como veio.
    let outra = ConversaConector {
        funcionario_id: Some(999),
        ..conv.clone()
    };
    let saida = codemode
        .executar_pelo_chat(
            &dona,
            &outra,
            &EntradaCodigo {
                codigo: r#"return "nada a mascarar aqui";"#.to_owned(),
            },
            agora + 3,
        )
        .await
        .expect("script roda");
    assert!(saida.contains("nada a mascarar aqui"), "{saida}");

    conj.fechar().await;
}
