//! Onda das ações, fatia C0: cliente do ajudante no `servico` (`ajudante_cliente.rs`) e a rota
//! `GET /api/v1/config/ajudante/estado`, contra um ajudante falso num soquete em pasta temporária
//! (o processo de teste no papel de root: `uid_ajudante = getuid()`).
//!
//! - estado: ligado (versão e operações), ausente, prazo, par errado, resposta fora do esquema e
//!   resposta grande demais, sempre `200` para administrador e `403` para quem não é;
//! - trilha: `pendente` antes e desfecho depois em `ajudante_operacoes`; `id_operacao` repetido
//!   não é reenviado; `coleta_rede` não grava; recusa local (origem incompatível) não grava nem
//!   manda; `falhou` do ajudante fica com o código.
//!
//! O binário de verdade é provado em `crates/ajudante/tests/servidor.rs` e, de ponta a ponta com
//! `nft`, em `scripts/ajudante-prova-conteiner.sh`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use i2_comum::*;
use nucleo_equipe::c3::ajudante::{
    AcaoAjudante, ContextoValidacaoAjudante, EscopoRedeLer, ModoIsolamento,
    OrigemAutorizacaoAjudante, RequisicaoAjudante,
};
use nucleo_equipe::c3::ajudante_fio::RespostaAjudante;
use serde_json::{Value, json};
use servico::ajudante_cliente::{
    CODIGO_NAO_IMPLEMENTADA, ClienteAjudante, ConfigAjudanteCliente, ErroClienteAjudante,
    ErroPedidoAjudante, pedir_com_trilha,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Responder = dyn Fn(&Value) -> Option<Vec<u8>> + Send + Sync;

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Ajudante falso: lê um quadro até o `\n` e responde o que `f` mandar (`None` = fica calado).
/// Devolve o caminho do soquete e o contador de conexões.
fn ajudante_falso(pasta: &Path, f: Arc<Responder>) -> (PathBuf, Arc<AtomicUsize>) {
    let sock = pasta.join("f.sock");
    let ouvinte = tokio::net::UnixListener::bind(&sock).unwrap();
    let conexoes = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&conexoes);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ouvinte.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            let f = Arc::clone(&f);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    let n = s.read(&mut b).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&b[..n]);
                    if buf.ends_with(b"\n") {
                        break;
                    }
                }
                let v: Value = serde_json::from_slice(&buf[..buf.len().saturating_sub(1)])
                    .unwrap_or(Value::Null);
                match f(&v) {
                    Some(r) => {
                        let _ = s.write_all(&r).await;
                    }
                    None => tokio::time::sleep(Duration::from_secs(30)).await,
                }
            });
        }
    });
    (sock, conexoes)
}

fn linha(v: Value) -> Vec<u8> {
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(b'\n');
    b
}

fn estado_certo() -> Arc<Responder> {
    Arc::new(|v: &Value| {
        assert_eq!(v, &json!({"v": 1, "consulta": "estado"}));
        Some(linha(json!({
            "resultado": "estado", "v": 1, "versao": "0.1.0",
            "operacoes": [
                {"verbo": "rede_ler", "modos": ["contadores", "estado", "conexoes", "exposicao"]},
                {"verbo": "isolamento_conferir", "modos": ["verificar"]}
            ]
        })))
    })
}

fn cfg_cliente(sock: &Path, uid_ajudante: u32, prazo_ms: u64) -> ConfigAjudanteCliente {
    ConfigAjudanteCliente {
        soquete: Some(sock.to_path_buf()),
        uid_ajudante,
        prazo_ms: Some(prazo_ms),
    }
}

async fn estado_com(cfg: ConfigAjudanteCliente) -> (Value, Ambiente) {
    let a = subir_com(move |c| c.cadernos.c3_admin.ajudante = cfg).await;
    let r = pedir(
        a.porta,
        "GET",
        "/api/v1/config/ajudante/estado",
        &[bearer(TOK_ADM), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.corpo));
    assert_eq!(r.h("cache-control"), Some("no-store"));
    (r.json(), a)
}

// ------------------------------------------------------------ rota de estado

#[tokio::test]
async fn estado_ligado() {
    let tmp = tempfile::tempdir().unwrap();
    let (sock, _) = ajudante_falso(tmp.path(), estado_certo());
    let (v, a) = estado_com(cfg_cliente(&sock, uid(), 2_000)).await;
    assert_eq!(v["ligado"], true);
    assert_eq!(v["motivo"], Value::Null);
    assert_eq!(v["versao"], "0.1.0");
    assert_eq!(v["protocolo"], 1);
    assert_eq!(v["operacoes"][0]["verbo"], "rede_ler");
    assert_eq!(v["operacoes"][1]["modos"], json!(["verificar"]));
    let texto = v.to_string();
    assert!(!texto.contains("f.sock"), "sem caminho do soquete");

    let r = pedir(
        a.porta,
        "GET",
        "/api/v1/config/ajudante/estado",
        &[bearer(TOK_ANA), origem()],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn estado_ausente_par_errado_e_prazo() {
    let tmp = tempfile::tempdir().unwrap();
    let (v, _a) = estado_com(cfg_cliente(&tmp.path().join("nao-existe.sock"), 0, 500)).await;
    assert_eq!(v["ligado"], false);
    assert_eq!(v["motivo"], "ausente");
    assert_eq!(v["operacoes"], json!([]));

    let (sock, conexoes) = ajudante_falso(tmp.path(), estado_certo());
    let (v, _a) = estado_com(cfg_cliente(&sock, uid().saturating_add(1), 2_000)).await;
    assert_eq!(v["motivo"], "par_nao_confere");
    // O cliente conectou, conferiu o par e desistiu (o falso só viu a conexão).
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(conexoes.load(Ordering::SeqCst), 1);

    let tmp2 = tempfile::tempdir().unwrap();
    let (calado, _) = ajudante_falso(tmp2.path(), Arc::new(|_: &Value| None));
    let t0 = Instant::now();
    let (v, _a) = estado_com(cfg_cliente(&calado, uid(), 200)).await;
    assert_eq!(v["motivo"], "prazo");
    assert!(t0.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn resposta_fora_do_esquema_ou_grande_demais() {
    let tmp = tempfile::tempdir().unwrap();
    let (sock, _) = ajudante_falso(
        tmp.path(),
        Arc::new(|_: &Value| {
            Some(linha(json!({
                "resultado": "estado", "v": 1, "versao": "0.1.0", "operacoes": [],
                "saida_do_nft": "texto cru"
            })))
        }),
    );
    let (v, _a) = estado_com(cfg_cliente(&sock, uid(), 2_000)).await;
    assert_eq!(v["motivo"], "resposta_invalida");

    let tmp2 = tempfile::tempdir().unwrap();
    let (grande, _) = ajudante_falso(
        tmp2.path(),
        Arc::new(|_: &Value| Some(vec![b' '; 2 * 1024 * 1024])),
    );
    let cliente = ClienteAjudante::de_config(&cfg_cliente(&grande, uid(), 5_000)).unwrap();
    assert_eq!(
        cliente.consultar_estado().await,
        Err(ErroClienteAjudante::RespostaGrandeDemais)
    );
}

// ------------------------------------------------------------ trilha

fn ctx() -> ContextoValidacaoAjudante {
    ContextoValidacaoAjudante {
        uid_servico_autorizado: uid(),
        allowlist_pacotes: vec![],
        apps_autorizados_pasta: vec![],
        versao_nucleo_atual: "0.1.0".to_owned(),
        versoes_mantidas_rollback: vec![],
        agora_s: 1_000,
        ultimo_warp_reinicio_em: None,
        ultimo_warp_recadastro_em: None,
        alteracao_rede_aberta_n3: false,
        bloqueios_auto_na_hora: 0,
        total_bloqueios_ativos: 0,
    }
}

fn req(id: &str, origem: OrigemAutorizacaoAjudante, acao: AcaoAjudante) -> RequisicaoAjudante {
    let pessoa = (origem != OrigemAutorizacaoAjudante::ColetaRede).then(|| "adm".to_owned());
    RequisicaoAjudante {
        v: 1,
        id_operacao: id.to_owned(),
        origem_autorizacao: origem,
        convite_id: None,
        solicitante_pessoa: pessoa,
        desafio_n3_hash: None,
        acao,
    }
}

/// Responde `concluida` (exposição vazia) ao `rede_ler`, `falhou` ao resto.
fn ajudante_de_leitura() -> Arc<Responder> {
    Arc::new(|v: &Value| {
        let id = v["id_operacao"].as_str().unwrap_or_default().to_owned();
        if v["acao"]["tipo"] == "rede_ler" {
            Some(linha(json!({
                "resultado": "concluida", "v": 1, "id_operacao": id, "duracao_ms": 4,
                "dados": {"tipo": "rede_exposicao", "valor": {"itens": [], "truncado": false}}
            })))
        } else {
            Some(linha(json!({
                "resultado": "falhou", "v": 1, "id_operacao": id, "duracao_ms": 1,
                "codigo": "rede.nft_indisponivel"
            })))
        }
    })
}

async fn linha_trilha(a: &Ambiente, id: &str) -> Option<(String, String, Option<String>, String)> {
    sqlx::query_as::<_, (String, String, Option<String>, String)>(
        "SELECT acao, estado, codigo_erro, parametros_sanitizados_json \
           FROM ajudante_operacoes WHERE id_operacao = ?1",
    )
    .bind(id)
    .fetch_optional(a.srv.banco.pool_nucleo())
    .await
    .unwrap()
}

#[tokio::test]
async fn trilha_pendente_desfecho_e_repeticao() {
    let tmp = tempfile::tempdir().unwrap();
    let (sock, conexoes) = ajudante_falso(tmp.path(), ajudante_de_leitura());
    let a = subir().await;
    let cliente = ClienteAjudante::de_config(&cfg_cliente(&sock, uid(), 2_000)).unwrap();
    let c3 = &a.nucleo.c3;

    let ler = req(
        "op_c0_trilha_000001",
        OrigemAutorizacaoAjudante::AdminSessao,
        AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Exposicao,
        },
    );
    let r = pedir_com_trilha(&cliente, c3, &ler, &ctx(), None, 1_000).await;
    assert!(matches!(r, Ok(RespostaAjudante::Concluida { .. })), "{r:?}");
    let (acao, estado, codigo, params) = linha_trilha(&a, "op_c0_trilha_000001").await.unwrap();
    assert_eq!(acao, "rede_ler");
    assert_eq!(estado, "concluida");
    assert_eq!(codigo, None);
    assert_eq!(params, r#"{"escopo":"exposicao"}"#);

    // Repetido: não reenvia.
    let antes = conexoes.load(Ordering::SeqCst);
    let r = pedir_com_trilha(&cliente, c3, &ler, &ctx(), None, 1_001).await;
    assert_eq!(r, Err(ErroPedidoAjudante::Repetido));
    assert_eq!(conexoes.load(Ordering::SeqCst), antes);

    // `coleta_rede` vai ao ajudante e não grava linha (`C3-31.3`).
    let coleta = req(
        "op_c0_trilha_000002",
        OrigemAutorizacaoAjudante::ColetaRede,
        AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Contadores,
        },
    );
    // O falso responde exposição a qualquer `rede_ler`; aqui só importa a trilha.
    let _ = pedir_com_trilha(&cliente, c3, &coleta, &ctx(), None, 1_002).await;
    assert!(linha_trilha(&a, "op_c0_trilha_000002").await.is_none());

    // Recusa local: nem grava nem manda.
    let antes = conexoes.load(Ordering::SeqCst);
    let errada = req(
        "op_c0_trilha_000003",
        OrigemAutorizacaoAjudante::AdminSessao,
        AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::Verificar,
        },
    );
    let r = pedir_com_trilha(&cliente, c3, &errada, &ctx(), None, 1_003).await;
    assert!(
        matches!(r, Err(ErroPedidoAjudante::Recusado { .. })),
        "{r:?}"
    );
    assert!(linha_trilha(&a, "op_c0_trilha_000003").await.is_none());
    assert_eq!(conexoes.load(Ordering::SeqCst), antes);
}

#[tokio::test]
async fn trilha_guarda_falha_e_ajudante_ausente() {
    let tmp = tempfile::tempdir().unwrap();
    let (sock, _) = ajudante_falso(tmp.path(), ajudante_de_leitura());
    let a = subir().await;
    let c3 = &a.nucleo.c3;
    let hash = "ab".repeat(32);

    let cliente = ClienteAjudante::de_config(&cfg_cliente(&sock, uid(), 2_000)).unwrap();
    let mut verificar = req(
        "op_c0_trilha_000010",
        OrigemAutorizacaoAjudante::Nivel3Direto,
        AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::Verificar,
        },
    );
    verificar.desafio_n3_hash = Some(hash);
    let r = pedir_com_trilha(&cliente, c3, &verificar, &ctx(), None, 2_000).await;
    assert!(matches!(r, Ok(RespostaAjudante::Falhou { .. })), "{r:?}");
    let (acao, estado, codigo, _) = linha_trilha(&a, "op_c0_trilha_000010").await.unwrap();
    assert_eq!(acao, "isolamento_conferir");
    assert_eq!(estado, "falhou");
    assert_eq!(codigo.as_deref(), Some("rede.nft_indisponivel"));

    let ausente = ClienteAjudante::de_config(&cfg_cliente(
        &tmp.path().join("nao-existe.sock"),
        uid(),
        500,
    ))
    .unwrap();
    let ler = req(
        "op_c0_trilha_000011",
        OrigemAutorizacaoAjudante::AdminSessao,
        AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Estado,
        },
    );
    let r = pedir_com_trilha(&ausente, c3, &ler, &ctx(), None, 2_001).await;
    assert_eq!(
        r,
        Err(ErroPedidoAjudante::Cliente(ErroClienteAjudante::Ausente))
    );
    let (_, estado, codigo, _) = linha_trilha(&a, "op_c0_trilha_000011").await.unwrap();
    assert_eq!(estado, "falhou");
    assert_eq!(codigo.as_deref(), Some("ajudante.ausente"));
}

#[tokio::test]
async fn trilha_nao_implementada_tem_codigo_proprio() {
    let tmp = tempfile::tempdir().unwrap();
    let f: Arc<Responder> = Arc::new(|v: &Value| {
        let id = v["id_operacao"].as_str().unwrap_or_default().to_owned();
        Some(linha(json!({
            "resultado": "nao_implementada", "v": 1, "id_operacao": id, "verbo": "rede_ler"
        })))
    });
    let (sock, _) = ajudante_falso(tmp.path(), f);
    let a = subir().await;
    let cliente = ClienteAjudante::de_config(&cfg_cliente(&sock, uid(), 2_000)).unwrap();
    let ler = req(
        "op_c0_trilha_000020",
        OrigemAutorizacaoAjudante::AdminSessao,
        AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Estado,
        },
    );
    let r = pedir_com_trilha(&cliente, &a.nucleo.c3, &ler, &ctx(), None, 4_000).await;
    assert!(
        matches!(r, Ok(RespostaAjudante::NaoImplementada { .. })),
        "{r:?}"
    );
    let (_, estado, codigo, _) = linha_trilha(&a, "op_c0_trilha_000020").await.unwrap();
    // O CHECK da 049 não tem `nao_implementada`: `recusada` + código próprio.
    assert_eq!(estado, "recusada");
    assert_eq!(codigo.as_deref(), Some(CODIGO_NAO_IMPLEMENTADA));
}

#[tokio::test]
async fn desfecho_nao_gravado_vira_erro_tipado_sem_repetir() {
    let tmp = tempfile::tempdir().unwrap();
    let (sock, conexoes) = ajudante_falso(tmp.path(), ajudante_de_leitura());
    let a = subir().await;
    let c3 = &a.nucleo.c3;
    let cliente = ClienteAjudante::de_config(&cfg_cliente(&sock, uid(), 2_000)).unwrap();
    // Só no teste: o UPDATE do desfecho passa a falhar; o INSERT do `pendente` não.
    sqlx::query(
        "CREATE TRIGGER teste_desfecho_falha BEFORE UPDATE ON ajudante_operacoes \
         BEGIN SELECT RAISE(ABORT, 'teste'); END",
    )
    .execute(a.srv.banco.pool_nucleo())
    .await
    .unwrap();
    let ler = req(
        "op_c0_trilha_000030",
        OrigemAutorizacaoAjudante::AdminSessao,
        AcaoAjudante::RedeLer {
            escopo: EscopoRedeLer::Exposicao,
        },
    );
    let r = pedir_com_trilha(&cliente, c3, &ler, &ctx(), None, 5_000).await;
    assert_eq!(
        r,
        Err(ErroPedidoAjudante::DesfechoNaoGravado {
            estado: "concluida"
        })
    );
    assert_eq!(
        r.err().map(|e| e.codigo().to_owned()).as_deref(),
        Some("ajudante.desfecho_nao_gravado")
    );
    assert_eq!(conexoes.load(Ordering::SeqCst), 1, "mandou uma vez só");
    let (_, estado, codigo, _) = linha_trilha(&a, "op_c0_trilha_000030").await.unwrap();
    assert_eq!(estado, "pendente");
    assert_eq!(codigo, None);
    // Quem tentasse de novo com o mesmo id não chega ao ajudante.
    let r = pedir_com_trilha(&cliente, c3, &ler, &ctx(), None, 5_001).await;
    assert_eq!(r, Err(ErroPedidoAjudante::Repetido));
    assert_eq!(conexoes.load(Ordering::SeqCst), 1);
}

// ------------------------------------------------------------ ponta a ponta (contêiner)

/// Só pelo `scripts/ajudante-prova-conteiner.sh`: `AJUDANTE_SOQUETE` aponta para o
/// `nucleo-ajudante` de verdade, rodando como root com `nft`; este teste roda como o `uid` do
/// servico configurado nele. Prova a rota de estado, os quatro escopos de `rede_ler` e
/// `isolamento_conferir { verificar }` com a trilha gravada.
#[tokio::test]
#[ignore = "roda dentro de scripts/ajudante-prova-conteiner.sh"]
async fn ponta_a_ponta_com_ajudante_real() {
    let sock = std::env::var("AJUDANTE_SOQUETE").expect("AJUDANTE_SOQUETE");
    let cfg = ConfigAjudanteCliente {
        soquete: Some(PathBuf::from(sock)),
        uid_ajudante: 0,
        prazo_ms: Some(5_000),
    };
    let (v, a) = estado_com(cfg.clone()).await;
    assert_eq!(v["ligado"], true, "{v}");
    println!("estado: {v}");
    let cliente = ClienteAjudante::de_config(&cfg).unwrap();
    let c3 = &a.nucleo.c3;
    let escopos = [
        EscopoRedeLer::Estado,
        EscopoRedeLer::Contadores,
        EscopoRedeLer::Conexoes,
        EscopoRedeLer::Exposicao,
    ];
    for (i, escopo) in escopos.into_iter().enumerate() {
        let id = format!("op_c0_real_0000{i}");
        let r = req(
            &id,
            OrigemAutorizacaoAjudante::AdminSessao,
            AcaoAjudante::RedeLer { escopo },
        );
        let resp = pedir_com_trilha(&cliente, c3, &r, &ctx(), None, 3_000)
            .await
            .unwrap();
        assert!(
            matches!(resp, RespostaAjudante::Concluida { .. }),
            "{escopo:?}: {resp:?}"
        );
        println!("{}", serde_json::to_string(&resp).unwrap());
        let (_, estado, _, _) = linha_trilha(&a, &id).await.unwrap();
        assert_eq!(estado, "concluida");
    }
    let mut verificar = req(
        "op_c0_real_00010",
        OrigemAutorizacaoAjudante::Nivel3Direto,
        AcaoAjudante::IsolamentoConferir {
            modo: ModoIsolamento::Verificar,
        },
    );
    verificar.desafio_n3_hash = Some("cd".repeat(32));
    let resp = pedir_com_trilha(&cliente, c3, &verificar, &ctx(), None, 3_001)
        .await
        .unwrap();
    assert!(
        matches!(resp, RespostaAjudante::Concluida { .. }),
        "{resp:?}"
    );
    println!("{}", serde_json::to_string(&resp).unwrap());
}
