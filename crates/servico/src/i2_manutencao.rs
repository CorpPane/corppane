//! I-2·0: laço de manutenção dos cadernos ligados na I-2 (PLANO-I2 §3.2, item 3).
//!
//! Na primeira volta chama o `ao_subir` de cada módulo (os 14 da I-2 e `terminal`); depois, a
//! cada [`INTERVALO`], o `manutencao` de cada um. Cada chamada roda numa tarefa própria com prazo
//! [`PRAZO_POR_MODULO`]: erro, pânico ou prazo vencido num módulo vira registro e o laço segue
//! com os outros. Para no `parar`. Por isso o futuro de cada `ao_subir`/`manutencao` tem que ser
//! `Send` (nunca segurar trava `std::sync` através de `.await`).
//!
//! O laço **não** chama `drenar_auditoria_outbox` do C7 nem do C11: o dreno do `servico`
//! (`banco.rs`) já leva essas linhas (memória "drenos compartilhados do outbox de auditoria").
//!
//! # Dreno central do `eventos_outbox` (Z3, PLANO-Z §1.3 D1/D2)
//!
//! Antes dos módulos, em cada volta, e também quando alguém chama [`cutucar_dreno`] (no máximo
//! a cada [`INTERVALO_MIN_DRENO`]), roda **um** dreno: `nucleo.c4.drenar_eventos_outbox`, o que
//! tem trava própria e laço até esvaziar. `[cadernos.c4_apps] sem_dreno_outbox` o desliga (a
//! cópia segue com os outros drenos; o cutucão abaixo continua).
//!
//! O fluxo SSE (`api.rs`, `fluxo_com`) só acorda com mensagem de `ao_vivo` ou de `avisos`; um
//! evento de caderno (C3..C6) copiado para `eventos_consumo` sem broadcast nenhum ficava parado
//! até o próximo evento qualquer. Sempre que o maior `seq_global` de `eventos_consumo` passa da
//! marca do último cutucão, o dreno:
//! 1. **queima** um `seq_global` B no `eventos_outbox` (insere e apaga a linha
//!    [`NOME_CUTUCAO`], já com `copiado_em`, numa tx `BEGIN IMMEDIATE`; o `AUTOINCREMENT` não
//!    reaproveita B, então nenhum evento jamais terá esse número);
//! 2. drena de novo e confere que não sobrou pendência com `seq_global < B`;
//! 3. publica em `Srv::avisos` o `Aviso { seq_global: Some(B), publico: DetalheDoNo("") }`.
//!
//! No laço do SSE (`api.rs:2819-2856` no f36f1d2) esse aviso cai em `Err(Ok(av))`: como
//! `B > cursor_drenado`, chama `drenar_lacuna(B)`, que entrega do banco tudo `< B` (inclusive o
//! evento do caderno); depois `aviso_visivel` dá falso (`DetalheDoNo("")` não acha nó nenhum) e o
//! cursor vai a B, que é um número queimado: nada se perde e nada visível é entregue.
//! Precisa ser número queimado: qualquer mensagem que leva `seq_global = s` faz o cursor
//! saltar para `s`, e um `s` que ainda pudesse ser de evento real faria esse evento sumir.
//!
//! Falha do dreno (erro do C4, do banco, prazo vencido ou pendência abaixo de B) não espera o
//! pulso: rearma novas tentativas em 1 s, 2 s, 4 s e 8 s ([`recuo_dreno`]), e depois volta ao
//! pulso. Registro só na primeira falha da série e no fim dela (recuperou ou desistiu).
//!
//! ## Limitações conhecidas (até a onda 2)
//!
//! - **Latência dos cadernos sem cutucão.** O dreno central chama só o dreno do repositório C4.
//!   Esse dreno lê o `eventos_outbox` inteiro (`WHERE copiado_em IS NULL`, sem filtro de
//!   caderno), então copia também o que C3, C5 e C6 gravaram. O que manda é *quando* ele roda:
//!   enquanto as rotas do C5/C6 não chamarem [`cutucar_dreno`] (Z8/Z9), o evento delas espera o
//!   pulso de [`INTERVALO`], ou o dreno de módulo do próprio caderno, que também roda a cada 30 s.
//!   Com `sem_dreno_outbox = true` o central não copia nada: a cópia fica com os drenos de
//!   módulo e o do `banco.rs`, sempre na cadência deles.
//! - **Lacunas na sequência.** Cada cutucão consome um número de `seq_global` que nenhum evento
//!   terá. Lacunas são esperadas, e `drenar_lacuna` já lida com elas (o cursor vai a `alvo - 1`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo
)]

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use nucleo_fundacao::Recusa;
use serde_json::Value;
use sqlx::SqlitePool;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::nucleo::NucleoDominio;
use crate::{Aviso, Publico, Srv, util};

/// Intervalo entre duas voltas de manutenção.
pub const INTERVALO: Duration = Duration::from_secs(30);
/// Prazo de cada `ao_subir`/`manutencao` de um módulo (e do dreno central).
pub const PRAZO_POR_MODULO: Duration = Duration::from_secs(10);
/// Menor intervalo entre dois drenos centrais acordados por [`cutucar_dreno`].
pub const INTERVALO_MIN_DRENO: Duration = Duration::from_millis(250);
/// `nome` da linha que queima o `seq_global` do cutucão e do aviso que o leva ao SSE.
pub const NOME_CUTUCAO: &str = "dreno.cutucao";
/// Quantas novas tentativas curtas o dreno central faz depois de falhar, antes do pulso.
pub const TENTATIVAS_DRENO: u32 = 4;

/// Espera antes da nova tentativa número `falhas` (1 s, 2 s, 4 s, 8 s); `None` quando a série
/// acabou (ou `falhas == 0`) e vale de novo o pulso de [`INTERVALO`].
fn recuo_dreno(falhas: u32) -> Option<Duration> {
    if falhas == 0 || falhas > TENTATIVAS_DRENO {
        return None;
    }
    Some(Duration::from_secs(1u64 << (falhas - 1)))
}

/// Aplica o resultado de um dreno central: anda a marca ou conta a falha. Devolve quando
/// tentar de novo (`None`: só no pulso ou no próximo cutucão). Registra só a primeira falha da
/// série e o fim dela.
fn apos_dreno(r: Result<u64, String>, marca: &mut u64, falhas: &mut u32) -> Option<Instant> {
    match r {
        Ok(nova) => {
            if *falhas > 0 {
                util::registrar(&format!(
                    "manutenção I-2: dreno central voltou depois de {} falha(s)",
                    *falhas
                ));
            }
            *marca = nova;
            *falhas = 0;
            None
        }
        Err(e) => {
            *falhas = falhas.saturating_add(1);
            match recuo_dreno(*falhas) {
                Some(espera) => {
                    if *falhas == 1 {
                        util::registrar(&format!(
                            "manutenção I-2: dreno central falhou ({e}); novas tentativas a partir de {} s",
                            espera.as_secs()
                        ));
                    }
                    Some(Instant::now() + espera)
                }
                None => {
                    util::registrar(&format!(
                        "manutenção I-2: dreno central falhou {} vezes seguidas ({e}); volta ao pulso de {} s",
                        *falhas,
                        INTERVALO.as_secs()
                    ));
                    *falhas = 0;
                    None
                }
            }
        }
    }
}

/// Um `Notify` por `Srv`, pela chave `Arc::as_ptr`. A trava só guarda o mapa: o `Arc<Notify>` sai
/// clonado e a trava cai antes de qualquer `.await`.
static CUTUCOES: OnceLock<Mutex<HashMap<usize, Arc<Notify>>>> = OnceLock::new();

fn chave_srv(srv: &Srv) -> usize {
    // O mesmo endereço de `Arc::as_ptr` do `Arc<Srv>` que o laço recebeu.
    std::ptr::from_ref(srv).addr()
}

fn sinal_do_dreno(srv: &Srv) -> Arc<Notify> {
    let mapa = CUTUCOES.get_or_init(Mutex::default);
    let mut m = crate::travar(mapa);
    Arc::clone(
        m.entry(chave_srv(srv))
            .or_insert_with(|| Arc::new(Notify::new())),
    )
}

fn esquecer_sinal(chave: usize) {
    if let Some(mapa) = CUTUCOES.get() {
        crate::travar(mapa).remove(&chave);
    }
}

/// Acorda o dreno central de `srv` (contrato da onda 2: a rota chama depois de gravar evento no
/// `eventos_outbox`). Nunca bloqueia nem falha; várias chamadas seguidas viram um dreno só, no
/// máximo a cada [`INTERVALO_MIN_DRENO`]. Sem chamada, vale o pulso de [`INTERVALO`].
pub fn cutucar_dreno(srv: &Srv) {
    sinal_do_dreno(srv).notify_one();
}

/// Sobe o laço. Sem domínio do núcleo (`srv.nucleo()` vazio), registra e sai.
pub fn iniciar(srv: Arc<Srv>, mut parar: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(nucleo) = srv.nucleo().cloned() else {
            util::registrar("manutenção I-2: domínio do núcleo ausente; o laço não sobe");
            return;
        };
        if *parar.borrow() {
            return;
        }
        let sinal = sinal_do_dreno(&srv);
        let chave = chave_srv(&srv);
        subir_todos(&srv, &nucleo).await;
        let mut marca = 0u64;
        let mut falhas = 0u32;
        let r = drenar_com_prazo(&srv, &nucleo, marca).await;
        let mut tentar_em = apos_dreno(r, &mut marca, &mut falhas);
        let mut ultimo_dreno = Instant::now();
        let mut proxima_volta = ultimo_dreno + INTERVALO;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(proxima_volta) => {
                    let r = drenar_com_prazo(&srv, &nucleo, marca).await;
                    tentar_em = apos_dreno(r, &mut marca, &mut falhas);
                    ultimo_dreno = Instant::now();
                    uma_volta(&srv, &nucleo, crate::nucleo::agora_ms()).await;
                    util::devolver_memoria_sistema();
                    proxima_volta = Instant::now() + INTERVALO;
                }
                // Nova tentativa curta depois de falha; desligado (`if`) quando não há série.
                _ = tokio::time::sleep_until(tentar_em.unwrap_or(proxima_volta)), if tentar_em.is_some() => {
                    let r = drenar_com_prazo(&srv, &nucleo, marca).await;
                    tentar_em = apos_dreno(r, &mut marca, &mut falhas);
                    ultimo_dreno = Instant::now();
                }
                _ = sinal.notified() => {
                    // Cutucões em rajada viram um dreno a cada `INTERVALO_MIN_DRENO`; o que
                    // chegar durante a espera ou o dreno fica guardado no `Notify` (uma licença).
                    tokio::time::sleep_until(ultimo_dreno + INTERVALO_MIN_DRENO).await;
                    let r = drenar_com_prazo(&srv, &nucleo, marca).await;
                    tentar_em = apos_dreno(r, &mut marca, &mut falhas);
                    ultimo_dreno = Instant::now();
                }
                _ = parar.changed() => break,
            }
        }
        esquecer_sinal(chave);
    })
}

/// [`dreno_central`] numa tarefa própria com [`PRAZO_POR_MODULO`]. Pânico ou prazo vencido
/// (`com_prazo` já registra) contam como falha.
async fn drenar_com_prazo(
    srv: &Arc<Srv>,
    nucleo: &Arc<NucleoDominio>,
    marca: u64,
) -> Result<u64, String> {
    let s = Arc::clone(srv);
    let n = Arc::clone(nucleo);
    com_prazo("dreno central do outbox".to_owned(), async move {
        dreno_central(&s, &n, marca).await
    })
    .await
    .unwrap_or_else(|| Err("interrompido (pânico ou prazo)".to_owned()))
}

/// D1 + D2. `Ok`: a nova marca (o `seq_global` queimado do último cutucão publicado, ou a
/// mesma se não havia o que cutucar). `Err`: o motivo, para [`apos_dreno`] registrar e rearmar.
async fn dreno_central(srv: &Srv, nucleo: &NucleoDominio, marca: u64) -> Result<u64, String> {
    let com_c4 = !srv.cfg.cadernos.c4_apps.sem_dreno_outbox;
    if com_c4 {
        drenar_c4(nucleo).await?;
    }
    let pool_n = srv.banco.pool_nucleo();
    let pool_e = srv.banco.pool_eventos();
    let maior = maior_seq_consumo(pool_e)
        .await
        .map_err(|e| format!("ler eventos_consumo: {e}"))?;
    if maior <= marca {
        return Ok(marca);
    }
    let alvo = queimar_seq_cutucao(pool_n, util::agora_unix())
        .await
        .map_err(|e| format!("queimar seq: {e}"))?;
    // Tudo `< alvo` já está gravado no outbox (o AUTOINCREMENT só deu `alvo` depois de todo
    // escritor anterior fechar a tx); falta garantir que está copiado.
    if com_c4 {
        drenar_c4(nucleo).await?;
    }
    let n = pendentes_antes(pool_n, alvo)
        .await
        .map_err(|e| format!("conferir pendências: {e}"))?;
    if n > 0 {
        return Err(format!("{n} pendência(s) antes do cutucão"));
    }
    // M1-WIRE-2a: o que acabou de chegar ao `eventos_consumo` pode virar push neutro.
    crate::m1_push::cutucar_despacho(srv);
    // Sem nenhum fluxo inscrito o `send` falha; a marca anda do mesmo jeito (fluxo novo relê o
    // banco na partida).
    let _ = srv.avisos.send(Aviso {
        seq_global: Some(alvo),
        nome: NOME_CUTUCAO.to_owned(),
        dados: Value::Null,
        publico: Publico::DetalheDoNo(String::new()),
    });
    Ok(alvo)
}

async fn drenar_c4(nucleo: &NucleoDominio) -> Result<(), String> {
    nucleo
        .c4
        .drenar_eventos_outbox(util::agora_unix())
        .await
        .map(|_| ())
        .map_err(|e| format!("dreno do C4 ({})", e.codigo))
}

async fn maior_seq_consumo(pool_e: &SqlitePool) -> Result<u64, sqlx::Error> {
    let v: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(seq_global), 0) FROM eventos_consumo")
        .fetch_one(pool_e)
        .await?;
    Ok(u64::try_from(v).unwrap_or(0))
}

/// Reserva um `seq_global` que nenhum evento terá: insere a linha [`NOME_CUTUCAO`] já copiada
/// (nenhum dreno a lê) e a apaga na mesma tx; `sqlite_sequence` guarda o número.
async fn queimar_seq_cutucao(pool_n: &SqlitePool, agora_s: i64) -> Result<u64, sqlx::Error> {
    let mut tx = pool_n.begin_with("BEGIN IMMEDIATE").await?;
    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO eventos_outbox (nome, envelope_json, criado_em, copiado_em) \
         VALUES (?1, '{}', ?2, ?2) RETURNING seq_global",
    )
    .bind(NOME_CUTUCAO)
    .bind(agora_s)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM eventos_outbox WHERE seq_global = ?1 AND nome = ?2")
        .bind(seq)
        .bind(NOME_CUTUCAO)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(u64::try_from(seq).unwrap_or(0))
}

async fn pendentes_antes(pool_n: &SqlitePool, alvo: u64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM eventos_outbox WHERE copiado_em IS NULL AND seq_global < ?1",
    )
    .bind(i64::try_from(alvo).unwrap_or(i64::MAX))
    .fetch_one(pool_n)
    .await
}

/// Roda `f` numa tarefa própria, com prazo. `None` em pânico ou prazo vencido (já registrado).
async fn com_prazo<F, T>(rotulo: String, f: F) -> Option<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut tarefa = tokio::spawn(f);
    match tokio::time::timeout(PRAZO_POR_MODULO, &mut tarefa).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            util::registrar(&format!("manutenção I-2: {rotulo} falhou: {e}"));
            None
        }
        Err(_) => {
            tarefa.abort();
            util::registrar(&format!(
                "manutenção I-2: {rotulo} passou de {} s e foi interrompido",
                PRAZO_POR_MODULO.as_secs()
            ));
            None
        }
    }
}

async fn subir_um<F>(modulo: &'static str, f: F)
where
    F: Future<Output = Result<(), Recusa>> + Send + 'static,
{
    if let Some(Err(e)) = com_prazo(format!("{modulo}::ao_subir"), f).await {
        util::registrar(&format!(
            "manutenção I-2: {modulo}::ao_subir recusou ({}): {}",
            e.status, e.mensagem
        ));
    }
}

async fn manter_um<F>(modulo: &'static str, f: F)
where
    F: Future<Output = Vec<(String, u64)>> + Send + 'static,
{
    let Some(contagens) = com_prazo(format!("{modulo}::manutencao"), f).await else {
        return;
    };
    for (rotulo, n) in contagens {
        if n > 0 {
            util::registrar(&format!("manutenção I-2: {modulo}.{rotulo} = {n}"));
        }
    }
}

/// Um `ao_subir` por módulo, na ordem da lista (os do C6 e do C11 reconciliam estado da partida).
macro_rules! subir {
    ($srv:expr, $nucleo:expr, $($m:ident),+ $(,)?) => {
        $({
            let s = Arc::clone($srv);
            let n = Arc::clone($nucleo);
            subir_um(stringify!($m), async move { crate::$m::ao_subir(&s, &n).await }).await;
        })+
    };
}

/// Um `manutencao` por módulo, na ordem da lista.
macro_rules! manter {
    ($srv:expr, $nucleo:expr, $agora:expr, $($m:ident),+ $(,)?) => {
        $({
            let s = Arc::clone($srv);
            let n = Arc::clone($nucleo);
            let agora: i64 = $agora;
            manter_um(stringify!($m), async move { crate::$m::manutencao(&s, &n, agora).await }).await;
        })+
    };
}

async fn subir_todos(srv: &Arc<Srv>, nucleo: &Arc<NucleoDominio>) {
    subir!(
        srv,
        nucleo,
        c3_pessoas,
        c3_conta,
        c3_admin,
        c4_apps,
        c4_ponte,
        c4_plugins,
        c4_plugins_n3,
        c5_conteudo,
        c5_cofres,
        c5_ditado,
        c5_versoes,
        terminal,
        c6_agenda,
        c6_avisos,
        c7_conexoes,
        c7_extensao,
        c11_rede,
        nuvem_rotas,
        colab_rotas,
        proxies_rotas,
    );
}

async fn uma_volta(srv: &Arc<Srv>, nucleo: &Arc<NucleoDominio>, agora_ms: i64) {
    manter!(
        srv,
        nucleo,
        agora_ms,
        c3_pessoas,
        c3_conta,
        c3_admin,
        c4_apps,
        c4_ponte,
        c4_plugins,
        c4_plugins_n3,
        c5_conteudo,
        c5_cofres,
        c5_ditado,
        c5_versoes,
        terminal,
        c6_agenda,
        c6_avisos,
        c7_conexoes,
        c7_extensao,
        c11_rede,
        nuvem_rotas,
        colab_rotas,
        proxies_rotas,
    );
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn recuo_dobra_ate_o_teto_e_volta_ao_pulso() {
        assert_eq!(recuo_dreno(0), None);
        assert_eq!(recuo_dreno(1), Some(Duration::from_secs(1)));
        assert_eq!(recuo_dreno(2), Some(Duration::from_secs(2)));
        assert_eq!(recuo_dreno(3), Some(Duration::from_secs(4)));
        assert_eq!(recuo_dreno(4), Some(Duration::from_secs(8)));
        assert_eq!(recuo_dreno(TENTATIVAS_DRENO + 1), None);
        assert_eq!(recuo_dreno(u32::MAX), None);
        // Nenhuma espera abaixo de 1 s (sem laço quente) nem acima do pulso.
        for f in 1..=TENTATIVAS_DRENO {
            let d = recuo_dreno(f).unwrap_or_default();
            assert!(
                d >= Duration::from_secs(1) && d < INTERVALO,
                "falha {f}: {d:?}"
            );
        }
    }

    #[test]
    fn serie_de_falhas_rearma_e_depois_desiste() {
        let mut marca = 7u64;
        let mut falhas = 0u32;
        for n in 1..=TENTATIVAS_DRENO {
            let t = apos_dreno(Err("x".to_owned()), &mut marca, &mut falhas);
            assert!(t.is_some(), "tentativa {n} devia rearmar");
            assert_eq!(falhas, n);
            assert_eq!(marca, 7, "falha não mexe na marca");
        }
        let t = apos_dreno(Err("x".to_owned()), &mut marca, &mut falhas);
        assert!(t.is_none(), "depois do teto, só o pulso");
        assert_eq!(falhas, 0, "a próxima falha abre série nova");
    }

    #[test]
    fn sucesso_zera_a_serie_e_anda_a_marca() {
        let mut marca = 7u64;
        let mut falhas = 0u32;
        let _ = apos_dreno(Err("x".to_owned()), &mut marca, &mut falhas);
        let _ = apos_dreno(Err("x".to_owned()), &mut marca, &mut falhas);
        assert_eq!(falhas, 2);
        let t = apos_dreno(Ok(42), &mut marca, &mut falhas);
        assert!(t.is_none());
        assert_eq!((marca, falhas), (42, 0));
    }
}
