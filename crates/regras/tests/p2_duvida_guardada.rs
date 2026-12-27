//! P-2 do motor nas regras: o envio que o motor só guardou numa fila parada de propósito.
//!
//! - A resposta de dúvida fica `guardada`: sai da fila de entrega (não é mandada de novo), não
//!   diz `entregue` e não mexe na conversa. Quando a fila é solta passa a `entregue`, com
//!   `entregue_em`, e a conversa volta a `trabalhando` e `rodando`; com o item da fila, só a
//!   dúvida que guardou aquele item.
//! - A resposta que vai rodar marca `rodando` na hora, sem prender a marca quando o turno já
//!   começou e acabou.
//! - O pedido da Caixa que só ficou guardado não põe a conversa em `trabalhando`.
//! - A fila que guardava a resposta foi solta por um caminho que não avisa: a reconciliação
//!   do passo fecha a dúvida em `entregue`, só depois da idade mínima em `guardada` e sem
//!   mexer na conversa.
//! - A dúvida diz em que sessão a resposta ficou guardada: se a conversa trocar de sessão, a
//!   fila solta na sessão nova não fecha a dúvida que ficou na fila da antiga.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_regras::regras::{
    AVISO_FILA_PARADA, AreaDefinicao, ConfigRegras, DuvidaGuardada, IDADE_MINIMA_GUARDADA_MS,
    ServicoRegras, aviso_eh_fila_parada, aviso_fila_parada,
};
use sqlx::SqlitePool;

const T: i64 = 1_800_000_000_000;
const ANA: &str = "ana@exemplo.com";

struct Amb {
    svc: ServicoRegras,
    nucleo: SqlitePool,
    eventos: SqlitePool,
    ana: PessoaAgenda,
    _tmp: tempfile::TempDir,
}

async fn subir() -> Amb {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bancos = abrir_conjunto_bancos(tmp.path())
        .await
        .expect("abrir conjunto bancos");
    let nucleo = bancos.nucleo.pool.clone();
    let eventos = bancos.eventos.pool.clone();
    let svc = ServicoRegras::novo(
        nucleo.clone(),
        eventos.clone(),
        ConfigRegras {
            area_casa: "trabalho".to_owned(),
            areas: vec![AreaDefinicao {
                id: "trabalho".to_owned(),
                nome: "Trabalho".to_owned(),
                caminho: "/tmp/trabalho".to_owned(),
                membros: vec!["ana".to_owned()],
            }],
            pasta_agente: PathBuf::from("/tmp/orq-regras-p2-fila-parada"),
            opcoes_conta_json: None,
        },
        None,
    );
    let ana = PessoaAgenda {
        email: ANA.to_owned(),
        nome: "Ana".to_owned(),
        usuario: "ana".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    };
    svc.tocar_pessoa(&ana, T).await.expect("tocar_pessoa");
    Amb {
        svc,
        nucleo,
        eventos,
        ana,
        _tmp: tmp,
    }
}

/// Conversa com sessão, esperando resposta de dúvida.
async fn conversa(a: &Amb, sessao: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO conversas (email, titulo, area_trabalho, estado, agente, sessao, cwd, \
         orquestrada, situacao, espera, criado_em, atualizado_em) \
         VALUES (?1, 'Conversa P-2', 'trabalho', 'ativa', 'claude', ?2, '/tmp', 1, 'esperando', \
         'dúvida', ?3, ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(sessao)
    .bind(T)
    .fetch_one(&a.nucleo)
    .await
    .expect("conversa")
}

/// Dúvida que a pessoa já respondeu na tela, esperando a entrega.
async fn respondida(a: &Amb, conv: i64, resposta: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, estado, resposta, resposta_via, \
         respondida_em, criado_em) \
         VALUES (?1, ?2, 'Pode seguir?', 'respondida', ?3, 'tela', ?4, ?4) RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(resposta)
    .bind(T + 1_000)
    .fetch_one(&a.nucleo)
    .await
    .expect("dúvida")
}

/// `(estado, entregue_em, mandando_em, resultado)` da dúvida.
async fn duvida(a: &Amb, id: i64) -> (String, Option<i64>, Option<i64>, String) {
    sqlx::query_as("SELECT estado, entregue_em, mandando_em, resultado FROM duvidas WHERE id = ?1")
        .bind(id)
        .fetch_one(&a.nucleo)
        .await
        .expect("ler dúvida")
}

/// `(situacao, rodando, rodando_desde)` da conversa.
async fn situacao(a: &Amb, id: i64) -> (String, i64, Option<i64>) {
    sqlx::query_as("SELECT situacao, rodando, rodando_desde FROM conversas WHERE id = ?1")
        .bind(id)
        .fetch_one(&a.nucleo)
        .await
        .expect("ler conversa")
}

async fn trilha(a: &Amb, acao: &str, alvo: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT detalhe FROM registro WHERE acao = ?1 AND alvo = ?2 ORDER BY id")
        .bind(acao)
        .bind(alvo.to_string())
        .fetch_all(&a.eventos)
        .await
        .expect("ler trilha")
}

/// A resposta reservada para entrega e que o motor só guardou, na fila da sessão em que a
/// conversa está (a da ordem de entrega, como no passo do serviço).
async fn guardar(a: &Amb, duv: i64, item: &str, t: i64) {
    let ordem = a
        .svc
        .entregar_duvida(&a.ana, duv, false, t)
        .await
        .expect("reserva da entrega");
    a.svc
        .duvida_guardada(
            &a.ana,
            duv,
            &aviso_fila_parada(Some(item)),
            &ordem.sessao,
            t,
        )
        .await
        .expect("guardada");
}

/// A conversa passa a outra sessão (a troca no limite): a fila da antiga fica para trás.
async fn trocar_de_sessao(a: &Amb, conv: i64, nova: &str) {
    sqlx::query("UPDATE conversas SET sessao = ?1 WHERE id = ?2")
        .bind(nova)
        .bind(conv)
        .execute(&a.nucleo)
        .await
        .expect("troca de sessão");
}

#[test]
fn p2_aviso_de_fila_parada_leva_o_item_e_se_reconhece() {
    assert_eq!(aviso_fila_parada(None), AVISO_FILA_PARADA);
    assert_eq!(aviso_fila_parada(Some("  ")), AVISO_FILA_PARADA);
    assert_eq!(
        aviso_fila_parada(Some("i-7")),
        "guardada: fila parada · item i-7"
    );
    assert!(aviso_eh_fila_parada("guardada: fila parada"));
    assert!(aviso_eh_fila_parada("  guardada: fila parada · item i-7"));
    // A espera por limite, vaga ou disco não é fila parada.
    assert!(!aviso_eh_fila_parada("na fila: limite"));
    assert!(!aviso_eh_fila_parada(""));
}

/// `respondida → guardada`: uma vez, sem `entregue_em`, com `mandando_em` dizendo desde quando,
/// sem mexer na conversa; não é mandada de novo e não se descarta (a resposta já está na fila
/// da sessão).
#[tokio::test]
async fn p2_resposta_guardada_sai_da_fila_de_entrega_sem_dizer_entregue() {
    let a = subir().await;
    let conv = conversa(&a, "s-p2-a").await;
    let duv = respondida(&a, conv, "Pode").await;
    guardar(&a, duv, "i-7", T + 2_000).await;

    let (estado, entregue_em, mandando_em, resultado) = duvida(&a, duv).await;
    assert_eq!(estado, "guardada");
    assert_eq!(entregue_em, None, "guardada não é entregue");
    assert_eq!(
        mandando_em,
        Some(T + 2_000),
        "desde quando a resposta está guardada"
    );
    assert_eq!(
        resultado, "guardada: fila parada · item i-7 · sessão s-p2-a",
        "o aviso, o item e a sessão dona da fila"
    );
    assert_eq!(
        situacao(&a, conv).await,
        ("esperando".to_owned(), 0, None),
        "ninguém está trabalhando na conversa"
    );
    let anotado = trilha(&a, "duvida-guardada", duv).await;
    assert_eq!(anotado.len(), 1, "{anotado:?}");
    assert!(anotado[0].contains(AVISO_FILA_PARADA), "{anotado:?}");

    // Repetir não muda nada nem anota de novo.
    a.svc
        .duvida_guardada(
            &a.ana,
            duv,
            &aviso_fila_parada(Some("i-9")),
            "s-p2-outra",
            T + 3_000,
        )
        .await
        .expect("repetida");
    let (_, _, mandando_em, resultado) = duvida(&a, duv).await;
    assert_eq!(
        resultado,
        "guardada: fila parada · item i-7 · sessão s-p2-a"
    );
    assert_eq!(mandando_em, Some(T + 2_000), "repetir não renova a idade");
    assert_eq!(trilha(&a, "duvida-guardada", duv).await.len(), 1);

    // Passada a reserva de 2 min, a entrega não a pega de novo.
    let e = a
        .svc
        .entregar_duvida(&a.ana, duv, false, T + 10 * 60_000)
        .await
        .expect_err("guardada não volta para a fila de entrega");
    assert_eq!(e.status, 409, "{}", e.mensagem);
    // E não se fecha como entregue por fora da volta da fila.
    let e = a
        .svc
        .duvida_entregue(&a.ana, duv, T + 10 * 60_000)
        .await
        .expect_err("guardada só vira entregue quando a fila é solta");
    assert_eq!(e.status, 409, "{}", e.mensagem);
    let e = a
        .svc
        .descartar_duvida(&a.ana, duv, T + 10 * 60_000)
        .await
        .expect_err("guardada não se descarta");
    assert_eq!(e.status, 409, "{}", e.mensagem);
    assert_eq!(duvida(&a, duv).await.0, "guardada");

    // Só quem tem resposta esperando entrega pode ser guardada.
    let aberta: i64 = sqlx::query_scalar(
        "INSERT INTO duvidas (email, conversa_id, pergunta, criado_em) \
         VALUES (?1, ?2, 'Outra?', ?3) RETURNING id",
    )
    .bind(ANA)
    .bind(conv)
    .bind(T)
    .fetch_one(&a.nucleo)
    .await
    .unwrap();
    let e = a
        .svc
        .duvida_guardada(&a.ana, aberta, AVISO_FILA_PARADA, "s-p2-a", T + 4_000)
        .await
        .expect_err("dúvida aberta não tem resposta para guardar");
    assert_eq!(e.status, 409, "{}", e.mensagem);
}

/// A fila foi solta: as guardadas da sessão passam a `entregue`, com `entregue_em`, e a
/// conversa volta a `trabalhando` e `rodando`. As de outra sessão ficam como estão.
#[tokio::test]
async fn p2_fila_solta_passa_as_guardadas_da_sessao_a_entregue() {
    let a = subir().await;
    let conv = conversa(&a, "s-p2-a").await;
    let outra_conv = conversa(&a, "s-p2-b").await;
    let d1 = respondida(&a, conv, "Um").await;
    let d2 = respondida(&a, conv, "Dois").await;
    let de_fora = respondida(&a, outra_conv, "Três").await;
    guardar(&a, d1, "i-1", T + 2_000).await;
    guardar(&a, d2, "i-2", T + 2_000).await;
    guardar(&a, de_fora, "i-1", T + 2_000).await;

    let t_solta = T + 60_000;
    let fechadas = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-a", None, "servidor", t_solta)
        .await
        .expect("volta");
    assert_eq!(fechadas, vec![d1, d2]);
    for d in [d1, d2] {
        let (estado, entregue_em, _, resultado) = duvida(&a, d).await;
        assert_eq!(estado, "entregue", "dúvida {d}");
        assert_eq!(entregue_em, Some(t_solta), "dúvida {d}");
        assert_eq!(resultado, "", "dúvida {d}: o aviso de guardada sai");
        let anotado = trilha(&a, "duvida-entregue", d).await;
        assert_eq!(anotado.len(), 1, "{anotado:?}");
        assert!(anotado[0].contains("estava guardada"), "{anotado:?}");
    }
    assert_eq!(
        situacao(&a, conv).await,
        ("trabalhando".to_owned(), 1, Some(t_solta))
    );
    assert_eq!(duvida(&a, de_fora).await.0, "guardada");
    assert_eq!(situacao(&a, outra_conv).await.0, "esperando");

    // Soltar de novo não acha nada, e sessão vazia não casa com conversa sem sessão.
    let de_novo = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-a", None, "servidor", t_solta + 1_000)
        .await
        .expect("volta repetida");
    assert!(de_novo.is_empty(), "{de_novo:?}");
    let vazia = a
        .svc
        .duvidas_guardadas_seguiram("  ", None, "servidor", t_solta + 1_000)
        .await
        .expect("sessão vazia");
    assert!(vazia.is_empty(), "{vazia:?}");
    assert_eq!(duvida(&a, d1).await.1, Some(t_solta));
}

/// Com o item da fila (o `fila.promover` que só injeta o item no turno em curso), só a dúvida
/// que guardou aquele item passa a `entregue`.
#[tokio::test]
async fn p2_com_o_item_so_a_duvida_dele_segue() {
    let a = subir().await;
    let conv = conversa(&a, "s-p2-a").await;
    let d1 = respondida(&a, conv, "Um").await;
    let d2 = respondida(&a, conv, "Dois").await;
    // Guardada sem o item (o motor não o disse): nunca casa com um item pedido.
    let sem_item = respondida(&a, conv, "Três").await;
    guardar(&a, d1, "i-1", T + 2_000).await;
    guardar(&a, d2, "i-2", T + 2_000).await;
    a.svc
        .entregar_duvida(&a.ana, sem_item, false, T + 2_000)
        .await
        .unwrap();
    a.svc
        .duvida_guardada(&a.ana, sem_item, AVISO_FILA_PARADA, "s-p2-a", T + 2_000)
        .await
        .unwrap();
    assert_eq!(
        duvida(&a, sem_item).await.3,
        "guardada: fila parada · sessão s-p2-a"
    );

    let fechadas = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-a", Some("i-2"), "servidor", T + 60_000)
        .await
        .expect("volta do item");
    assert_eq!(fechadas, vec![d2]);
    assert_eq!(duvida(&a, d1).await.0, "guardada");
    assert_eq!(duvida(&a, d2).await.0, "entregue");
    assert_eq!(duvida(&a, sem_item).await.0, "guardada");
    // Item que não guarda dúvida nenhuma: nada muda.
    let nada = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-a", Some("i-99"), "servidor", T + 61_000)
        .await
        .expect("item sem dúvida");
    assert!(nada.is_empty(), "{nada:?}");
    // A fila inteira solta: as duas que faltavam seguem.
    let resto = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-a", None, "servidor", T + 62_000)
        .await
        .expect("volta do resto");
    assert_eq!(resto, vec![d1, sem_item]);
}

/// A fila que guardava a resposta foi solta por um caminho que não chama
/// `duvidas_guardadas_seguiram` (a volta do limite, a troca de conta, a reserva de modelo, a
/// soltura cuja resposta não chegou a tempo). A reconciliação do passo fecha a dúvida: só a
/// que está `guardada` há `IDADE_MINIMA_GUARDADA_MS` (a cópia da sessão chega atrasada), e
/// só a dúvida muda (a conversa não vira `trabalhando` nem `rodando`).
#[tokio::test]
async fn p2_guardada_com_a_fila_solta_por_fora_fecha_so_a_duvida_e_so_depois_da_idade() {
    let a = subir().await;
    let conv = conversa(&a, "s-p2-a").await;
    let outra_conv = conversa(&a, "s-p2-b").await;
    let sem_sessao = conversa(&a, "").await;
    let d1 = respondida(&a, conv, "Um").await;
    let d2 = respondida(&a, outra_conv, "Dois").await;
    let d3 = respondida(&a, sem_sessao, "Três").await;
    let esperando = respondida(&a, conv, "Quatro").await;
    let t_guardada = T + 2_000;
    guardar(&a, d1, "i-1", t_guardada).await;
    guardar(&a, d2, "i-1", t_guardada + 30_000).await;
    // Conversa sem sessão não tem cópia para provar nada: fica fora da lista.
    sqlx::query("UPDATE duvidas SET estado = 'guardada', mandando_em = ?1 WHERE id = ?2")
        .bind(t_guardada)
        .bind(d3)
        .execute(&a.nucleo)
        .await
        .unwrap();
    // Fora da lista também: a guardada na fila de uma sessão que a conversa já deixou (a
    // cópia da sessão nova não diz nada da fila antiga) e a que não diz em que sessão ficou.
    let trocou = conversa(&a, "s-p2-velha").await;
    let d4 = respondida(&a, trocou, "Cinco").await;
    guardar(&a, d4, "i-4", t_guardada).await;
    trocar_de_sessao(&a, trocou, "s-p2-nova").await;
    let sem_marca = conversa(&a, "s-p2-c").await;
    let d5 = respondida(&a, sem_marca, "Seis").await;
    a.svc
        .entregar_duvida(&a.ana, d5, false, t_guardada)
        .await
        .unwrap();
    a.svc
        .duvida_guardada(&a.ana, d5, AVISO_FILA_PARADA, " ", t_guardada)
        .await
        .unwrap();
    assert_eq!(duvida(&a, d5).await.3, AVISO_FILA_PARADA);

    // A lista traz só as `guardada` na fila da sessão em que a conversa segue, da mais nova
    // para a mais antiga.
    let guardadas = a.svc.duvidas_guardadas().await.expect("lista");
    let g = |id: i64, conversa_id: i64, sessao: &str| DuvidaGuardada {
        id,
        email: ANA.to_owned(),
        conversa_id,
        sessao: sessao.to_owned(),
    };
    assert_eq!(
        guardadas,
        vec![g(d2, outra_conv, "s-p2-b"), g(d1, conv, "s-p2-a")]
    );
    let (g1, g2) = (g(d1, conv, "s-p2-a"), g(d2, outra_conv, "s-p2-b"));

    // Guardada há menos que a idade mínima: não fecha, por mais que a cópia diga fila solta.
    let cedo = t_guardada + IDADE_MINIMA_GUARDADA_MS - 1;
    let fechou = a
        .svc
        .duvida_guardada_seguiu_por_fora(&g1, "servidor", cedo)
        .await
        .expect("cedo");
    assert!(!fechou, "fechou uma dúvida guardada há menos de 2 min");
    assert_eq!(duvida(&a, d1).await.0, "guardada");
    assert!(trilha(&a, "duvida-entregue", d1).await.is_empty());

    // Na idade mínima, fecha: `entregue`, com `entregue_em`, sem a marca e sem o aviso.
    let na_hora = t_guardada + IDADE_MINIMA_GUARDADA_MS;
    let fechou = a
        .svc
        .duvida_guardada_seguiu_por_fora(&g1, "servidor", na_hora)
        .await
        .expect("na hora");
    assert!(fechou);
    assert_eq!(
        duvida(&a, d1).await,
        ("entregue".to_owned(), Some(na_hora), None, String::new())
    );
    let anotado = trilha(&a, "duvida-entregue", d1).await;
    assert_eq!(anotado.len(), 1, "{anotado:?}");
    assert!(
        anotado[0].contains("estava guardada") && anotado[0].contains("outro caminho"),
        "{anotado:?}"
    );
    // Só a dúvida muda: a conversa segue como estava, sem `trabalhando` nem `rodando`.
    assert_eq!(
        situacao(&a, conv).await,
        ("esperando".to_owned(), 0, None),
        "a reconciliação mexeu na conversa"
    );
    // A outra, guardada 30 s depois, ainda não tem a idade nessa hora.
    let fechou = a
        .svc
        .duvida_guardada_seguiu_por_fora(&g2, "servidor", na_hora)
        .await
        .expect("a outra");
    assert!(!fechou);
    assert_eq!(duvida(&a, d2).await.0, "guardada");

    // Repetir não fecha de novo nem anota; quem não está `guardada` não fecha por aqui.
    let de_novo = a
        .svc
        .duvida_guardada_seguiu_por_fora(&g1, "servidor", na_hora + 60_000)
        .await
        .expect("de novo");
    assert!(!de_novo);
    assert_eq!(duvida(&a, d1).await.1, Some(na_hora));
    assert_eq!(trilha(&a, "duvida-entregue", d1).await.len(), 1);
    let respondida_so = a
        .svc
        .duvida_guardada_seguiu_por_fora(&g(esperando, conv, "s-p2-a"), "servidor", na_hora)
        .await
        .expect("respondida");
    assert!(!respondida_so);
    assert_eq!(duvida(&a, esperando).await.0, "respondida");
    // A lista não traz mais a que fechou.
    assert_eq!(a.svc.duvidas_guardadas().await.expect("lista"), vec![g2]);
    // As que ficaram fora da lista seguem como estavam.
    for d in [d3, d4, d5] {
        assert_eq!(duvida(&a, d).await.0, "guardada", "dúvida {d}");
    }
}

/// A conversa trocou de sessão com a resposta guardada na fila da antiga. Soltar a fila da
/// sessão nova fecha só o que foi guardado nela: a resposta que ficou na fila antiga não
/// seguiu para ninguém. A dúvida que não diz em que sessão ficou segue com a fila da conversa.
#[tokio::test]
async fn p2_guardada_na_fila_de_outra_sessao_nao_segue_com_a_sessao_nova() {
    let a = subir().await;
    let conv = conversa(&a, "s-p2-velha").await;
    let da_velha = respondida(&a, conv, "Um").await;
    guardar(&a, da_velha, "i-1", T + 2_000).await;
    trocar_de_sessao(&a, conv, "s-p2-nova").await;
    let da_nova = respondida(&a, conv, "Dois").await;
    guardar(&a, da_nova, "i-2", T + 3_000).await;
    let sem_marca = respondida(&a, conv, "Três").await;
    a.svc
        .entregar_duvida(&a.ana, sem_marca, false, T + 3_000)
        .await
        .unwrap();
    a.svc
        .duvida_guardada(&a.ana, sem_marca, AVISO_FILA_PARADA, "", T + 3_000)
        .await
        .unwrap();
    assert_eq!(
        duvida(&a, da_velha).await.3,
        "guardada: fila parada · item i-1 · sessão s-p2-velha"
    );
    assert_eq!(
        duvida(&a, da_nova).await.3,
        "guardada: fila parada · item i-2 · sessão s-p2-nova"
    );

    // O item da fila antiga não casa na sessão nova, nem com a fila inteira solta.
    let do_item = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-nova", Some("i-1"), "servidor", T + 60_000)
        .await
        .expect("item da fila antiga");
    assert!(do_item.is_empty(), "{do_item:?}");
    let fechadas = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-nova", None, "servidor", T + 61_000)
        .await
        .expect("fila da sessão nova solta");
    assert_eq!(fechadas, vec![da_nova, sem_marca]);
    assert_eq!(duvida(&a, da_velha).await.0, "guardada");
    assert_eq!(duvida(&a, da_velha).await.1, None);
    // A sessão antiga já não é a da conversa: soltar a fila dela não acha a dúvida.
    let da_antiga = a
        .svc
        .duvidas_guardadas_seguiram("s-p2-velha", None, "servidor", T + 62_000)
        .await
        .expect("fila da sessão antiga");
    assert!(da_antiga.is_empty(), "{da_antiga:?}");
    assert_eq!(duvida(&a, da_velha).await.0, "guardada");
}

/// A resposta que vai rodar marca `rodando` na hora da entrega (a retomada automática não vê
/// a conversa "trabalhando e parada"); a entrega comum não marca; e se o turno da resposta já
/// começou e acabou antes da marca (`rodando_desde` de `t` em diante), a marca não volta.
#[tokio::test]
async fn p2_resposta_que_vai_rodar_marca_rodando_sem_prender_a_marca() {
    let a = subir().await;

    // Vai rodar: `rodando` desde a entrega.
    let conv = conversa(&a, "s-p2-a").await;
    let duv = respondida(&a, conv, "Pode").await;
    a.svc
        .entregar_duvida(&a.ana, duv, false, T + 2_000)
        .await
        .unwrap();
    a.svc
        .duvida_entregue_vai_rodar(&a.ana, duv, T + 3_000)
        .await
        .expect("entregue");
    assert_eq!(duvida(&a, duv).await.0, "entregue");
    assert_eq!(
        situacao(&a, conv).await,
        ("trabalhando".to_owned(), 1, Some(T + 3_000))
    );

    // Entrega comum (a resposta espera por limite, vaga ou disco): sem `rodando`.
    let conv_b = conversa(&a, "s-p2-b").await;
    let duv_b = respondida(&a, conv_b, "Pode").await;
    a.svc
        .entregar_duvida(&a.ana, duv_b, false, T + 2_000)
        .await
        .unwrap();
    a.svc
        .duvida_entregue(&a.ana, duv_b, T + 3_000)
        .await
        .expect("entregue");
    assert_eq!(
        situacao(&a, conv_b).await,
        ("trabalhando".to_owned(), 0, None)
    );

    // O turno já começou e acabou (o `turno.inicio` gravou `rodando_desde` depois de `t`).
    let conv_c = conversa(&a, "s-p2-c").await;
    let duv_c = respondida(&a, conv_c, "Pode").await;
    sqlx::query("UPDATE conversas SET rodando = 0, rodando_desde = ?1 WHERE id = ?2")
        .bind(T + 3_500)
        .bind(conv_c)
        .execute(&a.nucleo)
        .await
        .unwrap();
    a.svc
        .entregar_duvida(&a.ana, duv_c, false, T + 2_000)
        .await
        .unwrap();
    a.svc
        .duvida_entregue_vai_rodar(&a.ana, duv_c, T + 3_000)
        .await
        .expect("entregue");
    assert_eq!(
        situacao(&a, conv_c).await,
        ("trabalhando".to_owned(), 0, Some(T + 3_500)),
        "a marca voltou depois do turno"
    );

    // Quem já está em turno não perde o início dele.
    let conv_d = conversa(&a, "s-p2-d").await;
    let duv_d = respondida(&a, conv_d, "Pode").await;
    sqlx::query("UPDATE conversas SET rodando = 1, rodando_desde = ?1 WHERE id = ?2")
        .bind(T + 500)
        .bind(conv_d)
        .execute(&a.nucleo)
        .await
        .unwrap();
    a.svc
        .entregar_duvida(&a.ana, duv_d, false, T + 2_000)
        .await
        .unwrap();
    a.svc
        .duvida_entregue_vai_rodar(&a.ana, duv_d, T + 3_000)
        .await
        .expect("entregue");
    assert_eq!(
        situacao(&a, conv_d).await,
        ("trabalhando".to_owned(), 1, Some(T + 500))
    );
}

/// Pedido da Caixa em entrega para uma conversa que já existe.
async fn item_entregando(a: &Amb, conv: i64, texto: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO itens (email, texto, area_trabalho, estado, origem, autoridade, \
         conversa_id, criado_em) \
         VALUES (?1, ?2, 'trabalho', 'entregando', 'manual', 'pessoa', ?3, ?4) RETURNING id",
    )
    .bind(ANA)
    .bind(texto)
    .bind(conv)
    .bind(T)
    .fetch_one(&a.nucleo)
    .await
    .expect("item")
}

/// O pedido que o motor só guardou numa fila parada fica `entregue` com o aviso e não põe a
/// conversa em `trabalhando`; o que roda, ou espera por outro motivo, põe como sempre.
#[tokio::test]
async fn p2_pedido_guardado_nao_poe_a_conversa_em_trabalhando() {
    let a = subir().await;
    let parada = conversa(&a, "s-p2-a").await;
    sqlx::query(
        "UPDATE conversas SET situacao = 'parou', espera = 'Turno cancelado.' WHERE id = ?1",
    )
    .bind(parada)
    .execute(&a.nucleo)
    .await
    .unwrap();
    let item = item_entregando(&a, parada, "Pedido à fila parada").await;
    let aviso = aviso_fila_parada(Some("i-4"));
    assert!(
        a.svc
            .marcar_entregue(&a.ana, item, Some(&aviso), T + 5_000)
            .await
            .expect("entregue")
    );
    let (estado, erro): (String, String) =
        sqlx::query_as("SELECT estado, erro FROM itens WHERE id = ?1")
            .bind(item)
            .fetch_one(&a.nucleo)
            .await
            .unwrap();
    assert_eq!(
        (estado.as_str(), erro.as_str()),
        ("entregue", aviso.as_str())
    );
    let (sit, espera): (String, String) =
        sqlx::query_as("SELECT situacao, espera FROM conversas WHERE id = ?1")
            .bind(parada)
            .fetch_one(&a.nucleo)
            .await
            .unwrap();
    assert_eq!(
        (sit.as_str(), espera.as_str()),
        ("parou", "Turno cancelado."),
        "o pedido guardado mexeu na conversa"
    );

    for (sessao, aviso) in [("s-p2-b", None), ("s-p2-c", Some("na fila: limite"))] {
        let conv = conversa(&a, sessao).await;
        let item = item_entregando(&a, conv, "Pedido que entra").await;
        assert!(
            a.svc
                .marcar_entregue(&a.ana, item, aviso, T + 5_000)
                .await
                .expect("entregue")
        );
        assert_eq!(situacao(&a, conv).await.0, "trabalhando", "aviso {aviso:?}");
    }
}
