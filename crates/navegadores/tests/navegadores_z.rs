#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Fatia Z5 (fechamento da I-2): funções novas do crate `navegadores`, sobre as migrações
//! oficiais (`abrir_conjunto_bancos`).
//!
//! - R1 `ServicoChrome::concluir_pareamento_por_dono`: pareia sem código intermediário, reusa a
//!   sessão do `sessao_id`, substitui o long-poll anterior, recusa sessão revogada e respeita o
//!   teto de pareamento por IP;
//! - R2 `ServicoChrome::mudar_modo_sessao`: grava `modo`, recusa modo inválido, outro dono,
//!   pessoa fora da tela e sessão revogada;
//! - R3 auditoria do C7: host `chr-xxxx-xxxx.…` é redigido, não aborta a gravação.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_navegadores::c7::repositorio::{
    EntradaAuditoriaNavegador, RepositorioC7, ResultadoAuditoriaC7, SubsistemaAuditoriaC7,
};
use nucleo_navegadores::chrome::{
    ConfigChrome, HostChromeNulo, MAX_FALHAS_PAREAR_IP_MIN, PulsoExtensao, ServicoChrome,
};
use tempfile::TempDir;

fn pessoa(email: &str, via: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: via.to_owned(),
        eh_ponte: false,
    }
}

async fn servico(dir: &TempDir) -> (Arc<ServicoChrome>, sqlx::SqlitePool) {
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let uploads = dir.path().join("uploads");
    fs::create_dir_all(&uploads).unwrap();
    let srv = Arc::new(ServicoChrome::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        ConfigChrome::novo(uploads, None),
        Arc::new(HostChromeNulo),
    ));
    (srv, bancos.nucleo.pool.clone())
}

async fn contar_pareamentos(pool: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM chrome_pareamentos")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn z5_r1_parear_por_dono_sem_codigo_reusa_sessao_e_substitui_poll() {
    let dir = TempDir::new().unwrap();
    let (srv, pool) = servico(&dir).await;

    // Sessão nova: nome vazio vira "Meu Chrome"; nada em `chrome_pareamentos`.
    let p1 = srv
        .concluir_pareamento_por_dono(
            "203.0.113.40",
            "ana@example.com",
            None,
            None,
            Some("0.3.0"),
            Some("Chrome"),
        )
        .await
        .unwrap();
    assert!(!p1.reutilizou);
    assert_eq!(p1.sessao.email, "ana@example.com");
    assert_eq!(p1.sessao.slug, "meu-chrome");
    assert_eq!(p1.sessao.estado, "ativo");
    assert_eq!(p1.sessao.versao, "0.3.0");
    assert_eq!(contar_pareamentos(&pool).await, 0);
    let ok = srv.autenticar_extensao(&p1.token).await.unwrap();
    assert_eq!(ok.id, p1.sessao.id);

    // Long-poll aberto com o token 1 é substituído pelo re-pareamento com `sessao_id`.
    let srv_poll = Arc::clone(&srv);
    let tok1 = p1.token.to_string();
    let h_poll = tokio::spawn(async move {
        srv_poll
            .esperar_long_poll(
                &tok1,
                PulsoExtensao {
                    espera_ms: Some(3_000),
                    ..Default::default()
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let p2 = srv
        .concluir_pareamento_por_dono(
            "203.0.113.40",
            "ana@example.com",
            Some("Notebook"),
            Some(p1.sessao.id),
            Some("0.3.1"),
            None,
        )
        .await
        .unwrap();
    assert!(p2.reutilizou);
    assert_eq!(p2.sessao.id, p1.sessao.id);
    assert_eq!(p2.sessao.nome, "Notebook");
    assert_ne!(p2.token.as_str(), p1.token.as_str());
    let antigo = h_poll.await.unwrap().unwrap();
    assert!(antigo.substituido);
    // Token antigo deixou de valer.
    assert_eq!(
        srv.autenticar_extensao(&p1.token).await.unwrap_err().status,
        401
    );
    assert_eq!(contar_pareamentos(&pool).await, 0);

    // `sessao_id` de outra pessoa não é reaproveitado: cria sessão nova da dona certa.
    let p_bia = srv
        .concluir_pareamento_por_dono(
            "203.0.113.41",
            "bia@example.com",
            Some("Notebook"),
            Some(p1.sessao.id),
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!p_bia.reutilizou);
    assert_ne!(p_bia.sessao.id, p1.sessao.id);
    assert_eq!(p_bia.sessao.email, "bia@example.com");

    // Sessão revogada: 409, sem reanimar.
    let ana = pessoa("ana@example.com", "tela");
    srv.mudar_estado_sessao(&ana, p1.sessao.id, "revogado")
        .await
        .unwrap();
    let e = srv
        .concluir_pareamento_por_dono(
            "203.0.113.40",
            "ana@example.com",
            None,
            Some(p1.sessao.id),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(e.status, 409);

    // Dono vazio: recusa antes do banco.
    let e_vazio = srv
        .concluir_pareamento_por_dono("203.0.113.40", "  ", None, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(e_vazio.status, 401);
}

#[tokio::test]
async fn z5_r1_parear_por_dono_respeita_teto_por_ip() {
    let dir = TempDir::new().unwrap();
    let (srv, _pool) = servico(&dir).await;
    let ip = "198.51.100.7";
    for _ in 0..MAX_FALHAS_PAREAR_IP_MIN {
        let e = srv
            .concluir_pareamento(ip, "CHR-0000-0000", None, None, None)
            .await
            .unwrap_err();
        assert_eq!(e.status, 401);
    }
    let e = srv
        .concluir_pareamento_por_dono(ip, "ana@example.com", None, None, None, None)
        .await
        .unwrap_err();
    assert_eq!(e.status, 429);
    // Outro IP segue livre.
    srv.concluir_pareamento_por_dono("198.51.100.8", "ana@example.com", None, None, None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn z5_r2_mudar_modo_sessao_grava_e_recusa_o_que_deve() {
    let dir = TempDir::new().unwrap();
    let (srv, pool) = servico(&dir).await;
    let ana = pessoa("ana@example.com", "tela");
    let par = srv
        .concluir_pareamento_por_dono("203.0.113.50", &ana.email, None, None, None, None)
        .await
        .unwrap();
    let id = par.sessao.id;
    assert_eq!(par.sessao.modo, "todas");

    let s = srv.mudar_modo_sessao(&ana, id, "aprovar").await.unwrap();
    assert_eq!(s.modo, "aprovar");
    let gravado: String = sqlx::query_scalar("SELECT modo FROM chrome_sessoes WHERE id = ?")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(gravado, "aprovar");
    // Mesmo modo: devolve sem erro.
    assert_eq!(
        srv.mudar_modo_sessao(&ana, id, " aprovar ")
            .await
            .unwrap()
            .modo,
        "aprovar"
    );
    let s = srv.mudar_modo_sessao(&ana, id, "grupo").await.unwrap();
    assert_eq!(s.modo, "grupo");

    // Entrada inválida.
    assert_eq!(
        srv.mudar_modo_sessao(&ana, id, "tudo")
            .await
            .unwrap_err()
            .status,
        400
    );
    // Fora da tela (chat).
    let ana_chat = pessoa("ana@example.com", "chat");
    assert_eq!(
        srv.mudar_modo_sessao(&ana_chat, id, "todas")
            .await
            .unwrap_err()
            .status,
        403
    );
    // Outro dono.
    let bia = pessoa("bia@example.com", "tela");
    assert_eq!(
        srv.mudar_modo_sessao(&bia, id, "todas")
            .await
            .unwrap_err()
            .status,
        403
    );
    // Inexistente.
    assert_eq!(
        srv.mudar_modo_sessao(&ana, id + 999, "todas")
            .await
            .unwrap_err()
            .status,
        404
    );
    // Revogada: 409.
    srv.mudar_estado_sessao(&ana, id, "revogado").await.unwrap();
    assert_eq!(
        srv.mudar_modo_sessao(&ana, id, "todas")
            .await
            .unwrap_err()
            .status,
        409
    );
}

#[tokio::test]
async fn z5_r3_host_com_padrao_chr_e_redigido_na_auditoria() {
    let dir = TempDir::new().unwrap();
    let bancos = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let repo = RepositorioC7::abrir_sobre_esquema_oficial(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
    )
    .await
    .unwrap();

    for (i, host) in [
        "chr-ab12-cd34.exemplo.com.br",
        "https://CHR-AB12-CD34.exemplo.com/caminho?q=1",
    ]
    .into_iter()
    .enumerate()
    {
        let id = repo
            .registrar_auditoria_navegador(&EntradaAuditoriaNavegador {
                pessoa: "ana@example.com".to_owned(),
                subsistema: SubsistemaAuditoriaC7::ExtensaoV3,
                acao: "visita".to_owned(),
                alvo_id: "sessao:1".to_owned(),
                host_alvo: host.to_owned(),
                resultado: ResultadoAuditoriaC7::Ok,
                detalhe: "ok".to_owned(),
                em: 5_000 + i as i64,
            })
            .await
            .unwrap();
        let gravado: String =
            sqlx::query_scalar("SELECT host_alvo FROM navegador_auditoria_ext WHERE id = ?")
                .bind(id)
                .fetch_one(repo.pool_eventos())
                .await
                .unwrap();
        assert!(
            !gravado.to_ascii_uppercase().contains("CHR-AB12-CD34"),
            "host não redigido: {gravado}"
        );
        assert!(gravado.ends_with(".exemplo.com.br") || gravado.ends_with(".exemplo.com"));
        assert!(gravado.contains("[redigido]"));
    }

    // Host comum continua igual (minúsculo).
    let id = repo
        .registrar_auditoria_navegador(&EntradaAuditoriaNavegador {
            pessoa: "ana@example.com".to_owned(),
            subsistema: SubsistemaAuditoriaC7::ExtensaoV3,
            acao: "visita".to_owned(),
            alvo_id: "sessao:1".to_owned(),
            host_alvo: "Exemplo.com".to_owned(),
            resultado: ResultadoAuditoriaC7::Ok,
            detalhe: "ok".to_owned(),
            em: 5_010,
        })
        .await
        .unwrap();
    let gravado: String =
        sqlx::query_scalar("SELECT host_alvo FROM navegador_auditoria_ext WHERE id = ?")
            .bind(id)
            .fetch_one(repo.pool_eventos())
            .await
            .unwrap();
    assert_eq!(gravado, "exemplo.com");
}
