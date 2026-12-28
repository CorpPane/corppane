//! #106110: a linha de auditoria de uma ação já gravada não vira erro da ação.
//!
//! `ServicoRegras` grava a ação em `nucleo.db` e depois a linha de auditoria em
//! `eventos.db::registro`. Com `eventos.db` ocupado além do `busy_timeout`, `responder_duvida`
//! devolvia erro interno (HTTP 500 em `POST /api/orq/duvidas/{id}/responder`) para uma resposta
//! que já estava gravada e ia ser entregue, e a linha `resposta` se perdia (o leitor de
//! `registro` nunca emitia o evento dela). Agora a linha vai para
//! `nucleo.db::servico_auditoria_outbox`, a fila que o dreno do serviço copia para `registro`.
//!
//! Só banco ocupado desvia para a fila, e nunca a linha que a guarda de segredo de `registro`
//! recusaria: essa seria recusada de novo na cópia e travaria o dreno da fila inteira.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos, guarda_do_registro_recusa};
use nucleo_regras::c11::repositorio::RepositorioC11;
use nucleo_regras::regras::{
    AreaDefinicao, ConfigRegras, EntradaMudarConversa, EntradaResponderDuvida, ServicoRegras,
};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

const T0: i64 = 1_800_000_000_000;
const ANA: &str = "ana@exemplo.com";
const SESSAO: &str = "aaaa0001-1111-4111-8111-111111111111";

/// `(email, via, acao, alvo, detalhe, em)` de uma linha de `registro` ou da fila de auditoria.
type Linha = (String, String, String, String, String, i64);

fn ana(via: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: ANA.to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: via.to_owned(),
        eh_ponte: false,
    }
}

fn cfg_teste() -> ConfigRegras {
    ConfigRegras {
        area_casa: "trabalho".to_owned(),
        areas: vec![AreaDefinicao {
            id: "trabalho".to_owned(),
            nome: "Trabalho".to_owned(),
            caminho: "/tmp/trabalho".to_owned(),
            membros: vec!["ana".to_owned()],
        }],
        pasta_agente: PathBuf::from("/tmp/orq-regras-fila-auditoria"),
        opcoes_conta_json: None,
    }
}

/// Outro pool sobre o mesmo `eventos.db`, que desiste da trava de escrita em 200 ms (o de
/// produção espera 15 s): o teste segura a trava sem precisar esperar tudo isso.
async fn pool_eventos_impaciente(dir: &Path) -> SqlitePool {
    let opcoes = SqliteConnectOptions::new()
        .filename(dir.join("eventos.db"))
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_millis(200))
        .foreign_keys(true)
        .pragma("recursive_triggers", "ON");
    SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(opcoes)
        .await
        .unwrap()
}

struct Mesa {
    _tmp: tempfile::TempDir,
    bancos: ConjuntoBancos,
    svc: ServicoRegras,
    conversa: i64,
    duvida: i64,
}

/// Serviço de regras gravando a auditoria pelo pool impaciente, com uma dúvida aberta da Ana.
async fn mesa() -> Mesa {
    let tmp = tempfile::tempdir().unwrap();
    let bancos = abrir_conjunto_bancos(tmp.path()).await.unwrap();
    let svc = ServicoRegras::novo(
        bancos.nucleo.pool.clone(),
        pool_eventos_impaciente(tmp.path()).await,
        cfg_teste(),
        None,
    );
    svc.tocar_pessoa(&ana("tela"), T0).await.unwrap();
    let conversa = sqlx::query(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, situacao, ultima_atividade, criado_em, atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Conversa da Ana', 'geral', 'trabalho', 'ativa', 1, \
         'trabalhando', ?3, ?3, ?3)",
    )
    .bind(ANA)
    .bind(SESSAO)
    .bind(T0)
    .execute(&bancos.nucleo.pool)
    .await
    .unwrap()
    .last_insert_rowid();
    let duvida = svc
        .perguntar_pelo_chat(
            &ana("chat"),
            SESSAO,
            "Confirma a margem?",
            &[],
            None,
            T0 + 1_000,
        )
        .await
        .unwrap();
    Mesa {
        _tmp: tmp,
        bancos,
        svc,
        conversa,
        duvida,
    }
}

fn sim() -> EntradaResponderDuvida {
    EntradaResponderDuvida {
        resposta: "sim".to_owned(),
        ..Default::default()
    }
}

async fn duvida_no_banco(m: &Mesa) -> (String, String) {
    sqlx::query_as("SELECT estado, resposta FROM duvidas WHERE id = ?1")
        .bind(m.duvida)
        .fetch_one(&m.bancos.nucleo.pool)
        .await
        .unwrap()
}

/// As linhas `resposta` de `registro`, lidas pelo pool de produção do conjunto.
async fn respostas_no_registro(m: &Mesa) -> Vec<Linha> {
    sqlx::query_as(
        "SELECT email, via, acao, alvo, detalhe, em FROM registro \
         WHERE acao = 'resposta' ORDER BY id",
    )
    .fetch_all(&m.bancos.eventos.pool)
    .await
    .unwrap()
}

async fn fila_de_auditoria(m: &Mesa) -> Vec<Linha> {
    sqlx::query_as(
        "SELECT email, via, acao, alvo, detalhe, em FROM servico_auditoria_outbox \
         WHERE copiado_em IS NULL ORDER BY id",
    )
    .fetch_all(&m.bancos.nucleo.pool)
    .await
    .unwrap()
}

/// Um código de pareamento, que a guarda de `registro` recusa em `alvo` e em `detalhe`.
const CODIGO: &str = "ORQ-AB12-CD34";

/// Mudança de conversa cujo detalhe de auditoria (o JSON do pedido) leva [`CODIGO`].
fn mudanca_com_codigo() -> EntradaMudarConversa {
    EntradaMudarConversa {
        area: Some(CODIGO.to_owned()),
        ..Default::default()
    }
}

fn linha_da_resposta(m: &Mesa, em: i64) -> Linha {
    (
        ANA.to_owned(),
        "tela".to_owned(),
        "resposta".to_owned(),
        m.duvida.to_string(),
        String::new(),
        em,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resposta_com_eventos_ocupado_fica_gravada_e_a_auditoria_vai_para_a_fila() {
    let m = mesa().await;
    let t = T0 + 5_000;

    // Outra conexão segura a escrita de `eventos.db` (em produção, a limpeza de eventos).
    let trava = m
        .bancos
        .eventos
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .unwrap();
    let r = m
        .svc
        .responder_duvida(&ana("tela"), m.duvida, &sim(), t)
        .await
        .expect("a resposta gravada não pode voltar como erro");
    assert!(r.ok);
    assert_eq!(r.respondida_em, Some(t));
    assert_eq!(
        duvida_no_banco(&m).await,
        ("respondida".to_owned(), "sim".to_owned())
    );
    assert_eq!(fila_de_auditoria(&m).await, [linha_da_resposta(&m, t)]);
    assert!(respostas_no_registro(&m).await.is_empty());
    trava.rollback().await.unwrap();

    // Com `eventos.db` livre, o dreno leva a linha da fila para `registro`, uma vez só.
    let dreno = RepositorioC11::novo(m.bancos.nucleo.pool.clone(), m.bancos.eventos.pool.clone());
    assert_eq!(dreno.drenar_auditoria_outbox(100).await.unwrap(), 1);
    assert_eq!(dreno.drenar_auditoria_outbox(100).await.unwrap(), 0);
    assert_eq!(respostas_no_registro(&m).await, [linha_da_resposta(&m, t)]);
    assert!(fila_de_auditoria(&m).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn com_eventos_livre_a_auditoria_vai_direto_ao_registro() {
    let m = mesa().await;
    let t = T0 + 5_000;

    let r = m
        .svc
        .responder_duvida(&ana("tela"), m.duvida, &sim(), t)
        .await
        .unwrap();
    assert!(r.ok);
    assert_eq!(respostas_no_registro(&m).await, [linha_da_resposta(&m, t)]);
    assert!(
        fila_de_auditoria(&m).await.is_empty(),
        "a fila é só para quando o registro recusa"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_registro_e_sem_fila_o_erro_aparece() {
    let m = mesa().await;
    let t = T0 + 5_000;
    sqlx::query(
        "CREATE TRIGGER teste_fila_fora BEFORE INSERT ON servico_auditoria_outbox \
         BEGIN SELECT RAISE(ABORT, 'fila fora'); END",
    )
    .execute(&m.bancos.nucleo.pool)
    .await
    .unwrap();

    let trava = m
        .bancos
        .eventos
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .unwrap();
    let e = m
        .svc
        .responder_duvida(&ana("tela"), m.duvida, &sim(), t)
        .await
        .expect_err("sem ter onde gravar a auditoria, o erro não pode sumir");
    trava.rollback().await.unwrap();

    assert_eq!(e.status, 500, "{e:?}");
    assert!(
        e.mensagem.contains("Falha ao registrar ação 'resposta'"),
        "{e:?}"
    );
    assert!(e.mensagem.contains("fila de auditoria"), "{e:?}");
    assert!(respostas_no_registro(&m).await.is_empty());
    assert!(fila_de_auditoria(&m).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linha_que_a_guarda_de_registro_recusa_nao_entra_na_fila() {
    let m = mesa().await;
    let t = T0 + 5_000;

    // Com `eventos.db` ocupado o `INSERT` nem chega à guarda. A linha recusável não pode ir para
    // a fila: o dreno a levaria ao `registro`, a guarda abortaria a cópia e a fila pararia nela.
    let trava = m
        .bancos
        .eventos
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .unwrap();
    let ocupado = m
        .svc
        .mudar_conversa(&ana("tela"), m.conversa, &mudanca_com_codigo(), t)
        .await
        .expect_err("a guarda recusaria a linha: ela não pode ir para a fila");
    trava.rollback().await.unwrap();
    assert_eq!(ocupado.status, 500, "{ocupado:?}");
    assert!(
        ocupado
            .mensagem
            .contains("Falha ao registrar ação 'conversa'"),
        "{ocupado:?}"
    );
    assert!(fila_de_auditoria(&m).await.is_empty());

    // Com `eventos.db` livre quem recusa é a guarda. Não é banco ocupado: também não desvia.
    let livre = m
        .svc
        .mudar_conversa(&ana("tela"), m.conversa, &mudanca_com_codigo(), t + 1)
        .await
        .expect_err("a guarda de registro recusa o código");
    assert!(
        livre.mensagem.contains("auditoria.segredo_chrome_proibido"),
        "{livre:?}"
    );
    assert!(fila_de_auditoria(&m).await.is_empty());

    let no_registro: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registro WHERE acao = 'conversa'")
            .fetch_one(&m.bancos.eventos.pool)
            .await
            .unwrap();
    assert_eq!(no_registro, 0);
}

/// `anotar` decide pelo espelho em Rust (`guarda_do_registro_recusa`) o que a guarda recusaria.
/// Se o gatilho mudar e o espelho não, uma linha recusada chega à fila e trava o dreno.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn espelho_da_guarda_concorda_com_o_gatilho_de_registro() {
    const AMOSTRAS: [&str; 18] = [
        "",
        "conversa 12",
        "orqchrome:abc123",
        "Bearer ORQCHROME:abc",
        "CHR-AB12-CD34",
        "chr-ab12-cd34",
        "xCHR-0000-ZZZZy",
        "CHR-AB1-CD34",
        "CHR-AB12_CD34",
        "ORQ-AB12-CD34",
        "orq-ab12-cd34",
        "ORQ-ILOU-0000",
        "ORQ-AB12-CD3",
        "{\"area\":\"ORQ-AB12-CD34\",\"fora\":null}",
        "pedido ORQ-0000-0000 da área",
        "ação ORQ-AB12-CD34 é",
        "ORQ-AB12-CDÉ4",
        "ORQ-AB12-cd34",
    ];
    let m = mesa().await;
    let mut recusadas = 0;
    for texto in AMOSTRAS {
        for (alvo, detalhe) in [(texto, ""), ("", texto)] {
            let gatilho_recusou = sqlx::query(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                 VALUES ('ana@exemplo.com', 'tela', 'amostra', ?1, ?2, 1)",
            )
            .bind(alvo)
            .bind(detalhe)
            .execute(&m.bancos.eventos.pool)
            .await
            .is_err();
            assert_eq!(
                gatilho_recusou,
                guarda_do_registro_recusa(texto),
                "alvo {alvo:?}, detalhe {detalhe:?}"
            );
            recusadas += usize::from(gatilho_recusou);
        }
    }
    // 9 das 18 amostras são recusadas, cada uma nas duas colunas.
    assert_eq!(recusadas, 18);
}
