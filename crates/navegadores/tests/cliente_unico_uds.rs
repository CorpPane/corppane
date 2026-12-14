#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Cliente único do daemon UDS (R1 do navegador em contêiner): registro, recusa de terceiros,
//! reinício do daemon e tomada na janela do reinício. Tudo sequencial, sem relógio nem Chrome
//! (o lançador é o `LancadorChromePendente`; o comando usado para provar que a conexão passou
//! do aperto de mão é um método CDP cru, que o daemon recusa com 403 depois da autenticação).

use std::path::Path;
use std::sync::Arc;

use nucleo_navegadores::c7::ERRO_CDP_CRU_PROIBIDO;
use nucleo_navegadores::cdp_pipe::{
    ConfigMotorCdp, GerenciadorCdpPipe, LancadorChromePendente, LancadorChromePipe,
};
use nucleo_navegadores::cliente_unico::{
    ERRO_AUTENTICACAO_UDS, ERRO_CLIENTE_TOMADO, EventoClienteUnico, SegredoClienteUds,
};
use nucleo_navegadores::daemon::{
    ClienteDaemonNavegador, ConfigDaemonNavegador, ServidorDaemonNavegador,
};
use serde_json::json;
use tempfile::TempDir;

async fn subir(dir: &Path, sock: &Path, cliente_unico: bool) -> ServidorDaemonNavegador {
    let ger = GerenciadorCdpPipe::novo(
        ConfigMotorCdp::padrao(dir.join("perfis")),
        Arc::new(LancadorChromePendente) as Arc<dyn LancadorChromePipe>,
    );
    ServidorDaemonNavegador::iniciar(
        ConfigDaemonNavegador::novo(sock.to_path_buf()).com_cliente_unico(cliente_unico),
        ger,
    )
    .await
    .expect("daemon sobe")
}

/// `true` quando a conexão passou do aperto de mão: o comando chega ao validador e leva 403.
async fn passou(cli: &ClienteDaemonNavegador) -> bool {
    match cli
        .enviar_comando_bruto("Network.getAllCookies", json!({}))
        .await
    {
        Ok(r) => r.erro.is_some_and(|e| e.codigo == ERRO_CDP_CRU_PROIBIDO),
        Err(_) => false,
    }
}

#[tokio::test]
async fn so_o_primeiro_segredo_e_atendido_e_terceiros_sao_recusados() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("daemon.sock");
    let daemon = subir(tmp.path(), &sock, true).await;
    let inst = daemon.instancia_cliente_unico().unwrap().to_owned();
    assert!(!daemon.cliente_unico_tem_dono());

    let servico = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([7; 32]));
    servico.conferir_registro().await.expect("registra no boot");
    assert!(daemon.cliente_unico_tem_dono());
    assert_eq!(
        servico.drenar_eventos_registro(),
        vec![EventoClienteUnico::Registrado {
            instancia: inst.clone()
        }]
    );
    assert!(passou(&servico).await, "o dono passa do aperto de mão");
    assert!(passou(&servico).await, "e continua passando (autenticar)");
    assert!(servico.drenar_eventos_registro().is_empty());

    // Sem segredo (o agente ou o terminal abrindo o socket direto): recusado no aperto de mão.
    let sem = ClienteDaemonNavegador::novo(sock.clone());
    let r = sem
        .enviar_comando_bruto("Network.getAllCookies", json!({}))
        .await
        .expect("daemon responde a recusa antes de fechar");
    assert!(!r.ok);
    assert_eq!(r.erro.unwrap().codigo, ERRO_AUTENTICACAO_UDS);
    assert!(!passou(&sem).await);

    // Com outro segredo: tenta registrar, leva "já registrado", fica marcado como tomado.
    let intruso = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([9; 32]));
    let e = intruso.conferir_registro().await.unwrap_err();
    assert_eq!(e.codigo, ERRO_CLIENTE_TOMADO);
    assert!(intruso.tomado());
    assert!(!passou(&intruso).await);

    // O dono não foi afetado.
    assert!(!servico.tomado());
    assert!(passou(&servico).await);
    daemon.encerrar().await;
}

#[tokio::test]
async fn reinicio_do_daemon_registra_de_novo_e_avisa() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("daemon.sock");
    let d1 = subir(tmp.path(), &sock, true).await;
    let i1 = d1.instancia_cliente_unico().unwrap().to_owned();
    let servico = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([3; 32]));
    servico.conferir_registro().await.unwrap();
    let _ = servico.drenar_eventos_registro();
    d1.encerrar().await;

    let d2 = subir(tmp.path(), &sock, true).await;
    let i2 = d2.instancia_cliente_unico().unwrap().to_owned();
    assert_ne!(i1, i2, "instância nova a cada partida");
    assert!(!d2.cliente_unico_tem_dono());

    servico
        .conferir_registro()
        .await
        .expect("registra de novo sozinho");
    assert!(d2.cliente_unico_tem_dono());
    assert_eq!(
        servico.drenar_eventos_registro(),
        vec![EventoClienteUnico::DaemonReiniciado {
            anterior: i1,
            instancia: i2.clone()
        }]
    );
    assert_eq!(servico.instancia_daemon().as_deref(), Some(i2.as_str()));
    assert!(passou(&servico).await);
    d2.encerrar().await;
}

#[tokio::test]
async fn tomada_na_janela_do_reinicio_e_detectada_e_desliga_o_cliente() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("daemon.sock");
    let d1 = subir(tmp.path(), &sock, true).await;
    let i1 = d1.instancia_cliente_unico().unwrap().to_owned();
    let servico = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([4; 32]));
    servico.conferir_registro().await.unwrap();
    let _ = servico.drenar_eventos_registro();
    d1.encerrar().await;

    // O daemon volta sem dono e um processo do mesmo grupo registra antes do servico.
    let d2 = subir(tmp.path(), &sock, true).await;
    let intruso = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([5; 32]));
    intruso.conferir_registro().await.unwrap();
    assert!(passou(&intruso).await, "o intruso ganhou esta instância");

    let e = servico.conferir_registro().await.unwrap_err();
    assert_eq!(e.codigo, ERRO_CLIENTE_TOMADO);
    assert!(servico.tomado());
    assert_eq!(
        servico.drenar_eventos_registro(),
        vec![EventoClienteUnico::Tomado {
            instancia: Some(i1)
        }]
    );
    // Daqui em diante o servico nem conecta: todo comando falha fechado.
    let e = servico
        .enviar_comando_bruto("listar_abas", json!({"perfil_id": "p"}))
        .await
        .unwrap_err();
    assert_eq!(e.codigo, ERRO_CLIENTE_TOMADO);
    assert!(
        servico.drenar_eventos_registro().is_empty(),
        "avisa uma vez só"
    );
    d2.encerrar().await;
}

#[tokio::test]
async fn sem_cliente_unico_nada_muda_e_cliente_com_segredo_falha_claro() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("daemon.sock");
    let daemon = subir(tmp.path(), &sock, false).await;
    assert!(daemon.instancia_cliente_unico().is_none());
    let antigo = ClienteDaemonNavegador::novo(sock.clone());
    assert!(passou(&antigo).await, "daemon sem a flag atende como antes");

    // Servico com cliente único contra daemon sem a flag: o aperto de mão não é entendido.
    let novo = ClienteDaemonNavegador::novo(sock.clone())
        .com_segredo(SegredoClienteUds::de_bytes([6; 32]));
    assert!(novo.conferir_registro().await.is_err());
    assert!(!novo.tomado());
    daemon.encerrar().await;
}
