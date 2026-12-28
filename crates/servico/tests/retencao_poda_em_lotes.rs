//! #106110: a poda de eventos da retenção (S-38) não segura a escrita de `eventos.db`.
//!
//! A limpeza de hora em hora varria, dentro de um `BEGIN IMMEDIATE`, os eventos de todas as
//! sessões elegíveis (mesmo sem nada a apagar) e depois emendava uma transação por sessão. Em
//! produção isso passava dos 15 s do `busy_timeout`: o registro de auditoria falhava com
//! `database is locked` e `POST /api/orq/duvidas/{id}/responder` devolvia 500 para uma
//! resposta que já estava gravada. Estes testes prendem `Banco::descartar_eventos`:
//!
//! - sem candidato, a poda nem pede a trava de escrita (passa com outra conexão segurando-a);
//! - o que sai, sai em lotes de `LOTE_PODA_EVENTOS`, com folga depois de cada um, e outra
//!   gravação em `eventos.db` entra no meio;
//! - a folga é da poda, não sobra de outro trabalho: mesmo sem nada a apagar em `nucleo.db`
//!   entre um lote e o seguinte, quem grava em `eventos.db` sem esperar pela trava entra nos
//!   vãos entre os lotes;
//! - sessão, nome e idade continuam decidindo o que sai, e o `servico_eventos_dedup` dos
//!   eventos apagados sai junto.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use servico::banco::{Banco, FOLGA_ENTRE_LOTES_PODA, LOTE_PODA_EVENTOS};
use servico::retencao::NOMES_DE_VOLUME;
use sqlx::SqlitePool;

/// `criado_em` dos eventos velhos, do corte da poda por idade e dos eventos novos.
const ANTIGO: i64 = 100;
const CORTE: i64 = 500;
const NOVO: i64 = 900;

/// Quanto a poda pode levar quando não depende da trava de escrita. Com a trava segurada por
/// outra conexão, quem a pedisse ficaria os 15 s do `busy_timeout` e falharia.
const PRAZO: Duration = Duration::from_secs(5);

/// `(seq_global, evento_id, sessao, nome, tamanho_bytes, criado_em)`.
type Ev = (i64, Option<i64>, &'static str, &'static str, i64, i64);

fn ev(seq: i64, sessao: &'static str, nome: &'static str, tamanho: i64, criado_em: i64) -> Ev {
    (seq, Some(seq), sessao, nome, tamanho, criado_em)
}

fn abrir() -> (tempfile::TempDir, Arc<Banco>) {
    let dir = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let banco = Banco::abrir(dir.path()).unwrap();
    (dir, Arc::new(banco))
}

/// Grava os eventos em `eventos_consumo` (como o dreno do outbox) e, para os que têm
/// `evento_id`, a entrada de `servico_eventos_dedup` que a ingestão deixa em `nucleo.db`.
async fn semear(banco: &Banco, eventos: &[Ev]) {
    let mut tx = banco.pool_eventos().begin().await.unwrap();
    for &(seq, evento_id, sessao, nome, tamanho, criado_em) in eventos {
        sqlx::query(
            "INSERT INTO eventos_consumo (seq_global, evento_id, sessao_id, no_id, area_id, \
             pessoa, nome, hora, envelope_json, tamanho_bytes, criado_em) \
             VALUES (?1, ?2, ?3, 'no-teste', 'trabalho', 'ana@exemplo.com', ?4, \
             '2026-12-28T05:48:00Z', ?5, ?6, ?7)",
        )
        .bind(seq)
        .bind(evento_id)
        .bind(sessao)
        .bind(nome)
        .bind(format!("{{\"nome\":\"{nome}\"}}"))
        .bind(tamanho)
        .bind(criado_em)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    let mut tx = banco.pool_nucleo().begin().await.unwrap();
    for &(seq, evento_id, sessao, _, _, criado_em) in eventos {
        let Some(id) = evento_id else { continue };
        sqlx::query(
            "INSERT INTO servico_eventos_dedup \
             (no_id, epoca, seq, evento_id, seq_global, sessao_id, criado_em) \
             VALUES ('no-teste', 'ep-1', ?1, ?2, ?1, ?3, ?4)",
        )
        .bind(seq)
        .bind(id)
        .bind(sessao)
        .bind(criado_em)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

/// A poda como a limpeza a chama: no fio de bloqueio e com os nomes de volume.
async fn podar_sem_prazo(
    banco: &Arc<Banco>,
    sessoes: &[&str],
    antes_de: Option<i64>,
) -> (u64, u64) {
    let b = banco.clone();
    let lista: Vec<String> = sessoes.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || b.descartar_eventos(&lista, &NOMES_DE_VOLUME, antes_de))
        .await
        .expect("tarefa da poda")
        .expect("poda")
}

/// A mesma poda, com prazo: quem ficasse esperando a trava de escrita estouraria `PRAZO`.
async fn podar(banco: &Arc<Banco>, sessoes: &[&str], antes_de: Option<i64>) -> (u64, u64) {
    tokio::time::timeout(PRAZO, podar_sem_prazo(banco, sessoes, antes_de))
        .await
        .expect("a poda ficou esperando a trava de escrita de eventos.db")
}

/// Outra conexão tenta gravar em `registro` (o que `anotar` faz) a cada `intervalo`, sem
/// esperar nada pela trava de escrita, até `parar`. Devolve o `total_linhas` de
/// `eventos_consumo` lido logo depois de cada gravação que entrou: com a poda numa transação
/// só, quem está de fora vê o banco inteiro ou já podado, nunca um valor do meio.
fn gravar_sem_esperar(
    pool: SqlitePool,
    parar: Arc<AtomicBool>,
    intervalo: Duration,
) -> tokio::task::JoinHandle<Vec<i64>> {
    tokio::spawn(async move {
        let mut c = pool.acquire().await.unwrap();
        sqlx::query("PRAGMA busy_timeout = 0")
            .execute(&mut *c)
            .await
            .unwrap();
        let mut vistos: Vec<i64> = Vec::new();
        let mut i = 0i64;
        while !parar.load(Ordering::Relaxed) {
            i += 1;
            let gravou = sqlx::query(
                "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                 VALUES ('ana@exemplo.com', 'tela', 'resposta', ?1, '', ?2)",
            )
            .bind(i.to_string())
            .bind(i)
            .execute(&mut *c)
            .await
            .is_ok();
            if gravou {
                let linhas: Result<i64, _> = sqlx::query_scalar(
                    "SELECT total_linhas FROM eventos_consumo_meta WHERE id = 1",
                )
                .fetch_one(&mut *c)
                .await;
                if let Ok(n) = linhas {
                    vistos.push(n);
                }
            }
            tokio::time::sleep(intervalo).await;
        }
        // A conexão volta ao pool com a espera que tinha.
        sqlx::query("PRAGMA busy_timeout = 15000")
            .execute(&mut *c)
            .await
            .unwrap();
        vistos
    })
}

async fn seqs(pool: &SqlitePool, sessao: &str) -> Vec<i64> {
    sqlx::query_scalar(
        "SELECT seq_global FROM eventos_consumo WHERE sessao_id = ?1 ORDER BY seq_global",
    )
    .bind(sessao)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// `(total_linhas, total_bytes)` do contador mantido pelos gatilhos de `eventos_consumo`.
async fn meta(pool: &SqlitePool) -> (i64, i64) {
    sqlx::query_as("SELECT total_linhas, total_bytes FROM eventos_consumo_meta WHERE id = 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn ids_no_dedup(pool: &SqlitePool) -> Vec<i64> {
    sqlx::query_scalar("SELECT evento_id FROM servico_eventos_dedup ORDER BY evento_id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sem_candidato_a_poda_nao_pede_a_trava_de_escrita() {
    let (_dir, banco) = abrir();
    let pool_e = banco.pool_eventos().clone();
    semear(
        &banco,
        &[
            ev(1, "s-a", "sessao.estado", 60, ANTIGO),
            ev(2, "s-a", "ferramenta", 50, NOVO),
            ev(3, "s-a", "mensagem.pedaco", 40, NOVO),
            ev(4, "s-b", "sessao.estado", 30, ANTIGO),
            ev(5, "s-b", "turno.fim", 20, NOVO),
        ],
    )
    .await;

    // Outra conexão segura a escrita de `eventos.db`, como uma gravação de auditoria em curso.
    let trava = pool_e.begin_with("BEGIN IMMEDIATE").await.unwrap();

    // Nada no banco é mais antigo que o corte: a poda por idade nem lê as sessões.
    assert_eq!(podar(&banco, &["s-a", "s-b"], Some(ANTIGO)).await, (0, 0));
    // Há evento antigo, mas é de estado; os de volume são todos mais novos que o corte.
    assert_eq!(podar(&banco, &["s-a", "s-b"], Some(CORTE)).await, (0, 0));
    // Poda do teto numa sessão que só tem eventos de estado.
    assert_eq!(podar(&banco, &["s-b"], None).await, (0, 0));

    trava.rollback().await.unwrap();
    assert_eq!(meta(&pool_e).await, (5, 200), "nada saiu até aqui");

    // Com candidato a poda precisa da trava, que agora está livre.
    assert_eq!(podar(&banco, &["s-a"], None).await, (2, 90));
    assert_eq!(seqs(&pool_e, "s-a").await, [1]);
    assert_eq!(seqs(&pool_e, "s-b").await, [4, 5]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poda_grande_sai_em_lotes_e_outra_gravacao_entra_no_meio() {
    let (_dir, banco) = abrir();
    let pool_e = banco.pool_eventos().clone();
    let de_volume = LOTE_PODA_EVENTOS * 5 + 7;
    let lotes = de_volume.div_ceil(LOTE_PODA_EVENTOS);
    let tamanho = 11i64;

    let mut eventos: Vec<Ev> = vec![
        ev(1, "s-fechada", "sessao.estado", 3, ANTIGO),
        ev(2, "s-fechada", "turno.fim", 4, ANTIGO),
    ];
    for i in 0..de_volume {
        let nome = NOMES_DE_VOLUME[i % NOMES_DE_VOLUME.len()];
        eventos.push(ev(10 + i as i64, "s-fechada", nome, tamanho, ANTIGO));
    }
    semear(&banco, &eventos).await;
    let no_inicio = (de_volume + 2) as i64;
    assert_eq!(meta(&pool_e).await.0, no_inicio);

    // Enquanto a poda roda, outra conexão grava em `registro` sem esperar nada pela trava.
    let parar = Arc::new(AtomicBool::new(false));
    let escritor = gravar_sem_esperar(pool_e.clone(), parar.clone(), Duration::from_millis(1));

    let inicio = Instant::now();
    let (apagados, bytes) = podar(&banco, &["s-fechada"], None).await;
    let levou = inicio.elapsed();
    parar.store(true, Ordering::Relaxed);
    let vistos = escritor.await.unwrap();

    assert_eq!(apagados as usize, de_volume);
    assert_eq!(bytes as i64, de_volume as i64 * tamanho);
    assert_eq!(
        seqs(&pool_e, "s-fechada").await,
        [1, 2],
        "só os de estado ficam"
    );
    assert_eq!(meta(&pool_e).await, (2, 7));
    assert_eq!(ids_no_dedup(banco.pool_nucleo()).await, [1, 2]);
    assert!(
        levou >= FOLGA_ENTRE_LOTES_PODA * lotes as u32,
        "{lotes} lotes pedem {lotes} folgas de {FOLGA_ENTRE_LOTES_PODA:?}; a poda levou {levou:?}"
    );
    // Alguma gravação entrou com a poda pela metade.
    assert!(
        vistos.iter().any(|&n| n > 2 && n < no_inicio),
        "nenhuma gravação entrou entre os lotes: a poda segurou a escrita do começo ao fim"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folga_entre_lotes_deixa_entrar_quem_nao_espera() {
    let (_dir, banco) = abrir();
    let pool_e = banco.pool_eventos().clone();
    let lotes = 13usize;
    let de_volume = LOTE_PODA_EVENTOS * (lotes - 1) + 7;
    let tamanho = 11i64;

    // Eventos sem `evento_id` não têm linha de dedup: entre um lote e o seguinte a poda não tem
    // o que apagar em `nucleo.db`, e a escrita de `eventos.db` só fica solta durante a folga.
    let mut eventos: Vec<Ev> = vec![ev(1, "s-fechada", "sessao.estado", 3, ANTIGO)];
    for i in 0..de_volume {
        let nome = NOMES_DE_VOLUME[i % NOMES_DE_VOLUME.len()];
        eventos.push((10 + i as i64, None, "s-fechada", nome, tamanho, ANTIGO));
    }
    semear(&banco, &eventos).await;
    let no_fim = 1i64;
    let no_inicio = de_volume as i64 + no_fim;
    assert_eq!(meta(&pool_e).await.0, no_inicio);

    // Quem grava tenta cinco vezes por folga: entra em todas, e é raro acertar o instante em
    // que a poda larga a trava para pedir de novo quando a folga não existe.
    let parar = Arc::new(AtomicBool::new(false));
    let escritor = gravar_sem_esperar(pool_e.clone(), parar.clone(), FOLGA_ENTRE_LOTES_PODA / 5);
    let (apagados, bytes) = podar_sem_prazo(&banco, &["s-fechada"], None).await;
    parar.store(true, Ordering::Relaxed);
    let vistos = escritor.await.unwrap();

    assert_eq!(apagados as usize, de_volume);
    assert_eq!(bytes as i64, de_volume as i64 * tamanho);
    assert_eq!(seqs(&pool_e, "s-fechada").await, [1]);
    assert_eq!(meta(&pool_e).await, (no_fim, 3));
    assert_eq!(ids_no_dedup(banco.pool_nucleo()).await, [1]);

    // Cada vão entre dois lotes tem o seu `total_linhas`. Com a folga, quem tenta sem esperar
    // entra em todos; sem ela, em um ou outro. O mínimo de dois terços deixa margem para uma
    // máquina carregada atrasar quem grava.
    let vaos = lotes - 1;
    let com_gravacao: BTreeSet<i64> = vistos
        .iter()
        .copied()
        .filter(|&n| n > no_fim && n < no_inicio)
        .collect();
    let minimo = vaos * 2 / 3;
    assert!(
        com_gravacao.len() >= minimo,
        "a gravação que não espera entrou em {} dos {vaos} vãos entre lotes (o mínimo é \
         {minimo}): a poda não deu a folga de {FOLGA_ENTRE_LOTES_PODA:?} depois de cada lote",
        com_gravacao.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poda_respeita_sessao_nome_e_idade_e_limpa_o_dedup() {
    let (_dir, banco) = abrir();
    let pool_e = banco.pool_eventos().clone();
    let pool_n = banco.pool_nucleo().clone();
    semear(
        &banco,
        &[
            ev(1, "s-a", "ferramenta", 10, ANTIGO),
            ev(2, "s-a", "mensagem.pedaco", 20, ANTIGO),
            ev(3, "s-a", "uso", 30, ANTIGO),
            ev(4, "s-a", "plano", 40, ANTIGO),
            ev(5, "s-a", "ferramenta", 50, NOVO),
            ev(6, "s-a", "sessao.estado", 60, ANTIGO),
            ev(7, "s-a", "turno.fim", 70, ANTIGO),
            // Evento de volume sem `evento_id`: sai igual e não tem linha de dedup.
            (8, None, "s-a", "ferramenta", 80, ANTIGO),
            ev(9, "s-b", "ferramenta", 90, ANTIGO),
        ],
    )
    .await;
    assert_eq!(meta(&pool_e).await, (9, 450));

    // Por idade: só os de volume da sessão pedida gravados antes do corte.
    assert_eq!(podar(&banco, &["s-a"], Some(CORTE)).await, (5, 180));
    assert_eq!(seqs(&pool_e, "s-a").await, [5, 6, 7]);
    assert_eq!(
        seqs(&pool_e, "s-b").await,
        [9],
        "sessão fora da lista não é tocada"
    );
    assert_eq!(ids_no_dedup(&pool_n).await, [5, 6, 7, 9]);
    assert_eq!(meta(&pool_e).await, (4, 270));

    // Sem corte (a poda do teto): todos os de volume da sessão, e só eles.
    assert_eq!(podar(&banco, &["s-a"], None).await, (1, 50));
    assert_eq!(seqs(&pool_e, "s-a").await, [6, 7]);
    assert_eq!(ids_no_dedup(&pool_n).await, [6, 7, 9]);
    assert_eq!(
        podar(&banco, &["s-a"], None).await,
        (0, 0),
        "nada sobrou para sair"
    );

    // Sem sessão ou sem nome não há o que apagar.
    assert_eq!(
        banco.descartar_eventos(&[], &NOMES_DE_VOLUME, None),
        Ok((0, 0))
    );
    assert_eq!(
        banco.descartar_eventos(&["s-b".to_owned()], &[], None),
        Ok((0, 0))
    );
    assert_eq!(seqs(&pool_e, "s-b").await, [9]);

    // Quem decide o que é apagável é a lista de nomes recebida.
    assert_eq!(
        banco.descartar_eventos(&["s-a".to_owned()], &["turno.fim"], None),
        Ok((1, 70))
    );
    assert_eq!(seqs(&pool_e, "s-a").await, [6]);
    assert_eq!(ids_no_dedup(&pool_n).await, [6, 9]);
    assert_eq!(meta(&pool_e).await, (2, 150));
}

/// Ensaio de escala: a limpeza num banco do tamanho do de produção.
///
/// Um milhão de eventos de 1 KB em mil sessões (produção tinha 1,1 milhão de linhas e 1,2 GB
/// quando o defeito apareceu). Roda as duas passadas da limpeza como `retencao::limpar`: por
/// idade sobre todas as sessões (50 têm eventos mais velhos que o corte) e pelo teto em 100
/// sessões, uma chamada por sessão. Enquanto isso outra tarefa grava uma linha em `registro` a
/// cada 5 ms, com a espera de produção, e mede quanto cada gravação esperou.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "ensaio de escala: 1 milhão de eventos, cerca de 3 GB de disco; rodar com --ignored --nocapture"]
async fn limpeza_de_um_milhao_de_eventos_deixa_o_registro_gravar() {
    const SESSOES: i64 = 1_000;
    const POR_SESSAO: i64 = 1_000;
    // De cada 10 eventos de uma sessão, 8 são de volume.
    const VOLUME_POR_SESSAO: i64 = 800;
    const SESSOES_ANTIGAS: i64 = 50;
    const SESSOES_NO_TETO: i64 = 100;
    const CARGA: i64 = 1_000;
    // A gravação de auditoria desiste em 15 s (`busy_timeout`). Um lote da poda segura a escrita
    // por milissegundos; 2 s já é sinal de transação longa.
    const ESPERA_ACEITA: Duration = Duration::from_secs(2);

    let (_dir, banco) = abrir();
    let pool_e = banco.pool_eventos().clone();
    let total = SESSOES * POR_SESSAO;

    // Os eventos das sessões se intercalam, como em produção. `i % SESSOES` é a sessão e
    // `i / SESSOES` a posição do evento dentro dela, que decide o nome.
    let semeando = Instant::now();
    let fatia = 100_000;
    let mut de = 0i64;
    while de < total {
        sqlx::query(
            "INSERT INTO eventos_consumo (seq_global, evento_id, sessao_id, no_id, area_id, \
             pessoa, nome, hora, envelope_json, tamanho_bytes, criado_em) \
             WITH RECURSIVE n(i) AS (SELECT ?1 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?2) \
             SELECT i + 1, i + 1, printf('s-%04d', i % ?3), 'no-teste', 'trabalho', \
             'ana@exemplo.com', \
             CASE (i / ?3) % 10 WHEN 0 THEN 'sessao.estado' WHEN 1 THEN 'agenda.execucao' \
             WHEN 2 THEN 'uso' WHEN 3 THEN 'mensagem.pedaco' WHEN 4 THEN 'mensagem.pedaco' \
             WHEN 5 THEN 'mensagem.pedaco' ELSE 'ferramenta' END, \
             '2026-12-28T05:48:00Z', '{\"carga\":\"' || hex(zeroblob(?4 / 2)) || '\"}', ?4, \
             CASE WHEN i % ?3 < ?5 THEN ?6 ELSE ?7 END FROM n",
        )
        .bind(de)
        .bind((de + fatia).min(total))
        .bind(SESSOES)
        .bind(CARGA)
        .bind(SESSOES_ANTIGAS)
        .bind(ANTIGO)
        .bind(NOVO)
        .execute(&pool_e)
        .await
        .unwrap();
        de += fatia;
    }
    let semeou = semeando.elapsed();
    assert_eq!(meta(&pool_e).await, (total, total * CARGA));

    let parar = Arc::new(AtomicBool::new(false));
    let escritor = tokio::spawn({
        let (pool, parar) = (pool_e.clone(), parar.clone());
        async move {
            let mut esperas: Vec<Duration> = Vec::new();
            let mut falhas = 0u64;
            let mut i = 0i64;
            while !parar.load(Ordering::Relaxed) {
                i += 1;
                let inicio = Instant::now();
                let gravou = sqlx::query(
                    "INSERT INTO registro (email, via, acao, alvo, detalhe, em) \
                     VALUES ('ana@exemplo.com', 'tela', 'resposta', ?1, '', ?2)",
                )
                .bind(i.to_string())
                .bind(i)
                .execute(&pool)
                .await;
                match gravou {
                    Ok(_) => esperas.push(inicio.elapsed()),
                    Err(_) => falhas += 1,
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            (esperas, falhas)
        }
    });

    let limpando = Instant::now();
    let b = banco.clone();
    let (por_idade, por_teto) = tokio::task::spawn_blocking(move || {
        let todas: Vec<String> = (0..SESSOES).map(|s| format!("s-{s:04}")).collect();
        let (por_idade, _) = b.descartar_eventos(&todas, &NOMES_DE_VOLUME, Some(CORTE))?;
        let mut por_teto = 0u64;
        for s in SESSOES_ANTIGAS..SESSOES_ANTIGAS + SESSOES_NO_TETO {
            let (n, _) = b.descartar_eventos(&[format!("s-{s:04}")], &NOMES_DE_VOLUME, None)?;
            por_teto += n;
        }
        Ok::<_, String>((por_idade, por_teto))
    })
    .await
    .unwrap()
    .unwrap();
    let levou = limpando.elapsed();
    parar.store(true, Ordering::Relaxed);
    let (mut esperas, falhas) = escritor.await.unwrap();

    esperas.sort();
    let maior = esperas.last().copied().unwrap_or_default();
    let p99 = esperas
        .get(esperas.len() * 99 / 100)
        .copied()
        .unwrap_or_default();
    println!(
        "ensaio de escala: semear {semeou:?}; limpeza {levou:?} ({por_idade} por idade, \
         {por_teto} pelo teto); {} gravações em registro, {falhas} falhas, espera p99 {p99:?}, \
         maior {maior:?}",
        esperas.len()
    );

    assert_eq!(por_idade as i64, SESSOES_ANTIGAS * VOLUME_POR_SESSAO);
    assert_eq!(por_teto as i64, SESSOES_NO_TETO * VOLUME_POR_SESSAO);
    let sobrou = total - (SESSOES_ANTIGAS + SESSOES_NO_TETO) * VOLUME_POR_SESSAO;
    assert_eq!(meta(&pool_e).await, (sobrou, sobrou * CARGA));
    assert_eq!(falhas, 0, "gravação em `registro` falhou durante a limpeza");
    assert!(
        esperas.len() >= 100,
        "poucas gravações para medir: {}",
        esperas.len()
    );
    assert!(
        maior <= ESPERA_ACEITA,
        "uma gravação em `registro` esperou {maior:?} pela limpeza"
    );
}
