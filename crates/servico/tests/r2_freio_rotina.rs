//! R2 (P0 da virada): o freio da rotina de agente.
//!
//! - pula a execução se a anterior ainda roda (item da fila não entregue ou conversa em turno);
//! - desliga a rotina, com aviso `atencao` no sino, na 5ª falha seguida (um turno que acaba
//!   bem zera a conta); o turno do agente que termina em erro conta como falha, a interrupção
//!   que não é culpa da rotina (cancelado, limite do turno ou da conta) não;
//! - desliga na 101ª execução do agente em 24 h (a execução barrada não despacha);
//! - religar pela tela (`rotinas_so.alternar`) ou pela importação em lote zera as falhas e
//!   recomeça o teto; pausar desliga o item A6 também.
//!
//! : `POST /api/v1/agenda/rotinas/{id}/pausar|ligar` muda o item do motor novo (e o
//! espelho `rotinas_so`) na mesma regra: pausar para o disparo; ligar zera o freio e grava o
//! marco; `etag_base` velho é `409`.
//!
//! O `checar` que sai sem novidade não conta: está em `c6_executor_e_importar.rs`
//! (`r2_checar_vazio_nao_conta_no_teto_da_rotina`), que já tem o gate aprovado por Nível 3.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use i2_comum::{Ambiente, TOK_ADM, TOK_BOB, acao, bearer, origem, pedir, subir_com};
use nucleo_agenda::agendados::PessoaAgenda;
use nucleo_agenda::c6::avisos::PoliticaAviso;
use nucleo_agenda::c6::execucao::{
    CODIGO_SAIDA_ALERTA_VIGIA, CODIGO_SAIDA_ITEM_ERRO, CODIGO_SAIDA_RELIGADA,
    CODIGO_SAIDA_TURNO_FALHOU, ModoExecScript, PoliticaConcorrencia, PoliticaMisfire,
};
use nucleo_agenda::c6::fontes_e_bastidores::{
    AutoridadeAgenda, DonoMotor, FonteAgenda, QuandoAgenda,
};
use nucleo_agenda::c6::redacao::RedatorSegredos;
use nucleo_agenda::c6::repositorio::{
    DisparoAdquiridoA6, FiltroAvisosPorTi, ItemAgendaRegistro, NovoItemAgendaC6, NovoScriptC6,
};
use nucleo_agenda::rotinas_so::{EntradaCriarRotina, EntradaImportarLote, ItemCatalogoRotina};
use serde_json::json;
use servico::banco::{NOS, SESSOES};
use servico::c6_executor::{
    CODIGO_SAIDA_FREIO_TETO, CODIGO_SAIDA_PULADA_ANTERIOR, DespachanteAgenteA6,
    DespachanteAgenteNucleo, EstadoExecutorA6, FutDespachoAgente, OpcoesExecutorA6,
    ResultadoDespachoAgente, executar_passo_a6, registrar_falha_item_rotina,
};
use servico::nucleo::NucleoDominio;

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

async fn subir_a6() -> Ambiente {
    subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = true;
    })
    .await
}

fn pessoa_tela() -> PessoaAgenda {
    PessoaAgenda {
        email: "adm".to_owned(),
        nome: "Admin".to_owned(),
        via: "tela".to_owned(),
        usuario: "adm".to_owned(),
        eh_ponte: false,
    }
}

/// Rotina de agente ligada, espelhada numa rotina legada (`rotinas_so`) como a tela mostra.
async fn criar_rotina(amb: &Ambiente, slug: &str) -> (ItemAgendaRegistro, i64) {
    let t = agora_s();
    let (rso, _, _, _) = amb
        .nucleo
        .rotinas_so
        .criar(
            &pessoa_tela(),
            &EntradaCriarRotina {
                slug: Some(slug.to_owned()),
                nome: format!("Legado {slug}"),
                modo: "script".to_owned(),
                cron: "*/5 * * * *".to_owned(),
                comando: "echo r2".to_owned(),
                ligada: Some(true),
                ..Default::default()
            },
            "trabalho",
            t * 1000,
        )
        .await
        .expect("criar rotina legada");
    let item = amb
        .nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::RotinaAgente,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: slug.to_owned(),
            nome: format!("Rotina {slug}"),
            descricao: format!("Descrição da rotina {slug}"),
            rotina_so_id: Some(rso),
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            quando: QuandoAgenda::Cron {
                expressao: "*/5 * * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            // Cada passo do teste usa um slot de minuto diferente no passado recente.
            tolerancia_misfire_s: 3600,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: None,
            agora_s: t,
        })
        .await
        .expect("criar rotina");
    (item, rso)
}

/// Despachante de roteiro: devolve, em ordem, sucesso (`true`) ou falha (`false`); vazio é
/// sucesso. No sucesso, ou finge (`item:0`, que não existe na fila e então nunca "ainda roda"),
/// ou despacha de verdade pelo despachante do núcleo (`real`), para o turno ser ligado à execução.
#[derive(Default)]
struct Roteiro {
    passos: Mutex<VecDeque<bool>>,
    chamadas: AtomicI64,
    real: bool,
}

impl Roteiro {
    fn com(passos: &[bool]) -> Arc<Self> {
        Arc::new(Self {
            passos: Mutex::new(passos.iter().copied().collect()),
            chamadas: AtomicI64::new(0),
            real: false,
        })
    }
    fn com_real(passos: &[bool]) -> Arc<Self> {
        Arc::new(Self {
            passos: Mutex::new(passos.iter().copied().collect()),
            chamadas: AtomicI64::new(0),
            real: true,
        })
    }
    fn chamadas(&self) -> i64 {
        self.chamadas.load(Ordering::SeqCst)
    }
}

impl DespachanteAgenteA6 for Roteiro {
    fn despachar<'a>(
        &'a self,
        nucleo: &'a NucleoDominio,
        item: &'a ItemAgendaRegistro,
        disparo: &'a DisparoAdquiridoA6,
        payload: Option<&'a str>,
    ) -> FutDespachoAgente<'a> {
        Box::pin(async move {
            self.chamadas.fetch_add(1, Ordering::SeqCst);
            let ok = self.passos.lock().unwrap().pop_front().unwrap_or(true);
            if !ok {
                return Err("despacho recusado (teste)".to_owned());
            }
            if self.real {
                return DespachanteAgenteNucleo
                    .despachar(nucleo, item, disparo, payload)
                    .await;
            }
            Ok(ResultadoDespachoAgente {
                referencia: "item:0".to_owned(),
            })
        })
    }
}

const NO: &str = "no-r2-adm";

/// O nó de `adm` e a sessão da conversa que atende a rotina.
async fn preparar_no(amb: &Ambiente, sessao: &str) {
    amb.srv
        .banco
        .gravar(
            NOS,
            NO,
            &json!({
                "no": NO, "chave_publica": "x", "impressao_digital": "x",
                "dono": "adm", "autorizados": [], "estado": "ativo",
                "maquina": "m", "usuario": "u", "criado_em": servico::util::agora()
            }),
        )
        .unwrap();
    let pasta = amb.raiz_trabalho.to_string_lossy().into_owned();
    amb.srv
        .banco
        .gravar(
            SESSOES,
            sessao,
            &json!({
                "sessao": sessao, "no": NO, "dono_sessao": "adm", "area": "trabalho",
                "pasta": pasta, "agente": "claude", "perfil": "padrao", "estado": "ativa",
                "criada_em": servico::util::agora(), "ultima_atividade": servico::util::agora()
            }),
        )
        .unwrap();
}

/// O item mais novo que a rotina pôs na fila (o `texto` traz a descrição, com o slug).
async fn ultimo_item_da_fila(amb: &Ambiente, slug: &str) -> (i64, String) {
    sqlx::query_as(
        "SELECT id, email FROM itens WHERE origem = 'rotina' AND texto LIKE ?1 \
          ORDER BY id DESC LIMIT 1",
    )
    .bind(format!("%{slug}%"))
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("item da fila da rotina")
}

/// A conversa (reaproveitada) que atende os itens da rotina, parada entre os turnos.
async fn conversa_de_teste(amb: &Ambiente, email: &str, sessao: &str) -> i64 {
    let pasta = amb.raiz_trabalho.to_string_lossy().into_owned();
    let t = servico::nucleo::agora_ms();
    sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em) \
         VALUES (?1, 'claude', ?2, 'Rotina · R2', 'trabalho', 'trabalho', 'ativa', 1, ?3, \
         'concluida', ?4, 'app', ?4, ?4, ?4) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(&pasta)
    .bind(t)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

/// Manda um evento de turno (`turno.inicio`/`turno.fim`) da sessão pelo mesmo despacho do canal.
async fn evento_de_turno(amb: &Ambiente, sessao: &str, nome: &str, motivo: &str) {
    let ev = json!({"nome": nome, "no": NO, "sessao": sessao,
        "dados": {"turno": "t-r2", "motivo": motivo}});
    servico::agentes_contas::processar_eventos_lote_no(&amb.srv, NO, &[ev]).await;
}

async fn rodando(amb: &Ambiente, conversa: i64) -> i64 {
    sqlx::query_scalar("SELECT rodando FROM conversas WHERE id = ?1")
        .bind(conversa)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

/// O turno que a entrega abriu: `turno.inicio` e `turno.fim` com `motivo`, pelo canal. No
/// limite do turno, a retomada automática reabriria e concluiria o turno; aqui ela só se
/// resolve, para a próxima execução não esperar por ela.
async fn fim_de_turno(amb: &Ambiente, conversa: i64, sessao: &str, motivo: &str) {
    evento_de_turno(amb, sessao, "turno.inicio", "").await;
    assert_eq!(rodando(amb, conversa).await, 1, "turno.inicio abre o turno");
    evento_de_turno(amb, sessao, "turno.fim", motivo).await;
    if motivo.starts_with("limite_de_") {
        sqlx::query("UPDATE retomadas SET estado = 'resolvida' WHERE conversa_id = ?1")
            .bind(conversa)
            .execute(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
        sqlx::query("UPDATE conversas SET rodando = 0 WHERE id = ?1")
            .bind(conversa)
            .execute(amb.nucleo.pool_nucleo())
            .await
            .unwrap();
    }
    assert_eq!(
        rodando(amb, conversa).await,
        0,
        "turno.fim solta o turno ({motivo})"
    );
}

/// Entrega o item da fila à conversa como `marcar_entregue` faz (item `entregue`, conversa
/// `trabalhando` com a atividade na entrega), 1 s atrás. Devolve o `entregue_em`.
async fn entregar(amb: &Ambiente, fila: i64, conversa: i64) -> i64 {
    let t = servico::nucleo::agora_ms() - 1_000;
    sqlx::query(
        "UPDATE itens SET estado = 'entregue', conversa_id = ?1, entregue_em = ?2 WHERE id = ?3",
    )
    .bind(conversa)
    .bind(t)
    .bind(fila)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE conversas SET situacao = 'trabalhando', ultima_atividade = ?1 WHERE id = ?2",
    )
    .bind(t)
    .bind(conversa)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    t
}

/// O item mais novo da rotina é entregue à conversa e o turno dele fecha com `motivo`.
async fn turno_da_rotina(amb: &Ambiente, slug: &str, conversa: i64, sessao: &str, motivo: &str) {
    let (fila, _) = ultimo_item_da_fila(amb, slug).await;
    entregar(amb, fila, conversa).await;
    fim_de_turno(amb, conversa, sessao, motivo).await;
}

/// Um passo do agendador. O agendador dispara o slot de cron mais recente até o `agora` do
/// passo (`*/5`): cada passo usa um `agora` 5 min depois do anterior, sempre no passado (o fim
/// da execução é gravado pelo relógio real e não pode ficar antes do início), com o item
/// vencido exatamente no slot. Devolve quantos disparou (0 se a rotina está desligada).
async fn rodar(amb: &Ambiente, item_id: &str, desp: Arc<dyn DespachanteAgenteA6>) -> usize {
    static PASSO: AtomicI64 = AtomicI64::new(1);
    let k = PASSO.fetch_add(1, Ordering::SeqCst);
    assert!(k < 80, "passos demais para o relógio do teste");
    let t = agora_s() - 300 * 80 + 300 * k;
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(t - t.rem_euclid(300))
        .bind(item_id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::new(EstadoExecutorA6::novo(4)),
        &opcoes,
        desp,
        t,
        true,
    )
    .await
    .disparados
}

async fn estado_item(amb: &Ambiente, item_id: &str) -> (i64, String, i64) {
    sqlx::query_as("SELECT ligada, suspensa_por, falhas_seguidas FROM agenda_itens WHERE id = ?1")
        .bind(item_id)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn ligada_na_tela(amb: &Ambiente, rso: i64) -> i64 {
    sqlx::query_scalar("SELECT ligada FROM rotinas_so WHERE id = ?1")
        .bind(rso)
        .fetch_one(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
}

async fn ultima_execucao(amb: &Ambiente, item_id: &str) -> (String, Option<i64>, String) {
    sqlx::query_as(
        "SELECT estado, codigo_saida, resumo_redigido FROM agenda_execucoes_hist \
          WHERE item_id = ?1 ORDER BY rowid DESC LIMIT 1",
    )
    .bind(item_id)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

/// Avisos do freio (`agenda.freio:*`) da rotina: gravidade, título, rota.
async fn avisos_do_freio(amb: &Ambiente, item_id: &str) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT gravidade, titulo, rota_destino FROM avisos_central \
          WHERE origem_id = ?1 AND chave_dedupe LIKE 'agenda.freio:%' AND lido_em IS NULL \
          ORDER BY criado_em",
    )
    .bind(item_id)
    .fetch_all(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

/// Execuções já feitas (`estado`), `n` linhas a partir de `desde`, 10 s entre elas.
async fn semear(amb: &Ambiente, item_id: &str, estado: &str, n: i64, desde: i64) {
    for i in 0..n {
        let inicio = desde + i * 10;
        let resumo = if estado == "ok" {
            "Rotina despachada (item:0)."
        } else {
            ""
        };
        sqlx::query(
            "INSERT INTO agenda_execucoes_hist \
               (id, item_id, chave_disparo, fencing_token, origem_disparo, estado, codigo_saida, \
                resumo_redigido, inicio_em, fim_em, duracao_ms) \
             VALUES (?1, ?2, ?3, 1, 'cron', ?4, 0, ?5, ?6, ?6, 1)",
        )
        .bind(format!("semeada-{estado}-{desde}-{i:04}"))
        .bind(item_id)
        .bind(format!("semeada:{estado}:{desde}:{i}"))
        .bind(estado)
        .bind(resumo)
        .bind(inicio)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinta_falha_seguida_desliga_e_sucesso_no_meio_zera() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "r2-falhas").await;
    preparar_no(&amb, "s-r2-falhas").await;
    // 98 execuções do agente na janela: o sucesso do meio é a 99ª (as falhas não contam no
    // teto), longe da barrada da 101ª.
    semear(&amb, &item.id, "ok", 98, agora_s() - 3000).await;
    // 4 falhas, 1 sucesso, 4 falhas: 8 falhas sem desligar. A 5ª seguida depois desliga.
    let desp = Roteiro::com_real(&[
        false, false, false, false, true, false, false, false, false, false,
    ]);

    for _ in 0..4 {
        assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    }
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 4));
    // O despacho `ok` sozinho não prova nada: quem zera é o turno do agente que acaba bem.
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(estado_item(&amb, &item.id).await.2, 4);
    let (_, email) = ultimo_item_da_fila(&amb, "r2-falhas").await;
    let conversa = conversa_de_teste(&amb, &email, "s-r2-falhas").await;
    turno_da_rotina(&amb, "r2-falhas", conversa, "s-r2-falhas", "fim").await;
    assert_eq!(
        estado_item(&amb, &item.id).await.2,
        0,
        "turno que acaba bem zera as falhas seguidas"
    );
    for _ in 0..4 {
        assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    }
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 4));
    assert!(avisos_do_freio(&amb, &item.id).await.is_empty());

    // 5ª falha seguida: põe o item em pausa pelo freio (`suspensa_por = 'freio'`) com recuo +1 h
    // e 1 aviso único no sino.
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (1, "freio".to_owned(), 5)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    let prox_freio = amb
        .nucleo
        .c6
        .obter_item(&item.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em do recuo +1 h");
    let av = avisos_do_freio(&amb, &item.id).await;
    assert_eq!(av.len(), 1, "{av:?}");
    assert_eq!(av[0].0, "atencao");
    assert_eq!(av[0].1, "Rotina 'Rotina r2-falhas' pausada pelo freio");
    assert_eq!(av[0].2, format!("/agenda/rotinas/{}", item.id));

    // Em pausa pelo freio não dispara antes da janela de recuo (+1 h).
    assert_eq!(rodar_em(&amb, prox_freio - 1, desp.clone()).await, 0);
    assert_eq!(desp.chamadas(), 10);

    // Mais uma execução na janela (100): sem religar, a próxima seria a 101ª e barrada.
    semear(&amb, &item.id, "ok", 1, agora_s() - 100).await;

    // Religar pela tela limpa o freio, zera as falhas e recomeça o teto: roda de novo, mesmo
    // sendo a 101ª execução do agente na janela de 24 h.
    let (ligada, _) = amb
        .nucleo
        .rotinas_so
        .alternar(&pessoa_tela(), rso, Some(true), agora_s() * 1000)
        .await
        .expect("religar pela tela");
    assert!(ligada);
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(&amb, &item.id).await.0, "ok");

    // Pausar pela tela desliga o item A6 também.
    amb.nucleo
        .rotinas_so
        .alternar(&pessoa_tela(), rso, Some(false), agora_s() * 1000)
        .await
        .expect("pausar pela tela");
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (0, "manual".to_owned(), 0)
    );
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 0);

    // Suspensão estrutural (área arquivada) não se religa pela tela nem vira `manual`.
    sqlx::query("UPDATE agenda_itens SET suspensa_por = 'area_arquivada' WHERE id = ?1")
        .bind(&item.id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    amb.nucleo
        .rotinas_so
        .alternar(&pessoa_tela(), rso, Some(true), agora_s() * 1000)
        .await
        .expect("ligar pela tela");
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (0, "area_arquivada".to_owned(), 0)
    );
    amb.nucleo
        .rotinas_so
        .alternar(&pessoa_tela(), rso, Some(false), agora_s() * 1000)
        .await
        .expect("pausar pela tela");
    assert_eq!(estado_item(&amb, &item.id).await.1, "area_arquivada");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execucao_101_do_agente_em_24h_desliga_e_religar_recomeca() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "r2-teto").await;
    let t = agora_s();
    // 99 execuções do agente na última hora, 40 `checar` vazios (não contam) e 60 execuções
    // de 40 h atrás (fora da janela).
    semear(&amb, &item.id, "ok", 99, t - 3000).await;
    semear(&amb, &item.id, "vazia", 40, t - 1500).await;
    semear(&amb, &item.id, "ok", 60, t - 40 * 3600).await;
    let desp = Roteiro::com(&[]);

    // A 100ª passa.
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(&amb, &item.id).await.0, "ok");
    assert_eq!(desp.chamadas(), 1);
    assert_eq!(estado_item(&amb, &item.id).await.0, 1);

    // A 101ª não despacha: termina `cancelada` com o código do teto e desliga a rotina.
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    let (estado, codigo, resumo) = ultima_execucao(&amb, &item.id).await;
    assert_eq!(estado, "cancelada");
    assert_eq!(codigo, Some(i64::from(CODIGO_SAIDA_FREIO_TETO)));
    assert!(
        resumo.contains("100 execuções do agente em 24 h"),
        "{resumo}"
    );
    assert_eq!(desp.chamadas(), 1, "a barrada não chama o agente");
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (0, "manual".to_owned(), 0)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 0);
    let av = avisos_do_freio(&amb, &item.id).await;
    assert_eq!(av.len(), 1, "{av:?}");
    assert_eq!(av[0].0, "atencao");
    assert_eq!(av[0].1, "Rotina 'Rotina r2-teto' foi desligada");

    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 0);

    // Religar pela tela recomeça a contagem: roda de novo mesmo com 100 na janela.
    amb.nucleo
        .rotinas_so
        .alternar(&pessoa_tela(), rso, Some(true), agora_s() * 1000)
        .await
        .expect("religar pela tela");
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(&amb, &item.id).await.0, "ok");
    assert_eq!(desp.chamadas(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anterior_ainda_rodando_pula_sem_contar_falha() {
    let amb = subir_a6().await;
    preparar_no(&amb, "s-r2-pula").await;
    let (item, _) = criar_rotina(&amb, "r2-pula").await;
    let desp: Arc<dyn DespachanteAgenteA6> = Arc::new(DespachanteAgenteNucleo);

    // 1ª: despacha de verdade (item `pendente` na fila).
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(&amb, &item.id).await.0, "ok");
    let fila = || async {
        sqlx::query_as::<_, (i64, String)>(
            "SELECT id, email FROM itens WHERE origem = 'rotina' AND texto LIKE '%r2-pula%' \
              ORDER BY id",
        )
        .fetch_all(amb.nucleo.pool_nucleo())
        .await
        .unwrap()
    };
    let itens = fila().await;
    assert_eq!(itens.len(), 1);
    let (item_fila, email) = itens[0].clone();
    // Sem nó de verdade o dreno do teste não entrega: o item fica na fila, como numa fila cheia.
    sqlx::query("UPDATE itens SET estado = 'pendente', erro = '' WHERE id = ?1")
        .bind(item_fila)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    // 2ª com o item ainda na fila: pulada, sem despacho, sem falha.
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    let (estado, codigo, resumo) = ultima_execucao(&amb, &item.id).await;
    assert_eq!(estado, "cancelada");
    assert_eq!(codigo, Some(i64::from(CODIGO_SAIDA_PULADA_ANTERIOR)));
    assert_eq!(resumo, "Pulada: a execução anterior ainda roda.");
    assert_eq!(fila().await.len(), 1);
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));

    // Entregue e o turno ainda não abriu (a entrega marcou `trabalhando`, nada depois): pula.
    let conversa = conversa_de_teste(&amb, &email, "s-r2-pula").await;
    entregar(&amb, item_fila, conversa).await;
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(
        codigo_da_ultima(&amb, &item.id).await,
        Some(i64::from(CODIGO_SAIDA_PULADA_ANTERIOR))
    );

    // O turno abriu (`turno.inicio` do nó): segue pulando.
    evento_de_turno(&amb, "s-r2-pula", "turno.inicio", "").await;
    assert_eq!(rodando(&amb, conversa).await, 1);
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(
        codigo_da_ultima(&amb, &item.id).await,
        Some(i64::from(CODIGO_SAIDA_PULADA_ANTERIOR))
    );

    // Parou no limite do turno e a retomada automática ainda vai reabri-lo: segue pulando.
    evento_de_turno(&amb, "s-r2-pula", "turno.fim", "limite_de_tokens").await;
    let agora = servico::nucleo::agora_ms();
    sqlx::query(
        "INSERT INTO retomadas (email, item_id, conversa_id, motivo, estado, criado_em, \
         atualizado_em) VALUES (?1, ?2, ?3, 'limite', 'retomada', ?4, ?4) \
         ON CONFLICT(item_id) DO UPDATE SET estado = 'retomada'",
    )
    .bind(&email)
    .bind(item_fila)
    .bind(conversa)
    .bind(agora)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query("UPDATE conversas SET rodando = 0 WHERE id = ?1")
        .bind(conversa)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(
        codigo_da_ultima(&amb, &item.id).await,
        Some(i64::from(CODIGO_SAIDA_PULADA_ANTERIOR))
    );
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));

    // A retomada reabriu e o turno acabou bem, pelo fim de turno real (a `situacao` de rotina
    // pode seguir `trabalhando`): a próxima roda e põe outro item na fila.
    sqlx::query("UPDATE retomadas SET estado = 'resolvida' WHERE item_id = ?1")
        .bind(item_fila)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    fim_de_turno(&amb, conversa, "s-r2-pula", "fim").await;
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(&amb, &item.id).await.0, "ok");
    assert_eq!(fila().await.len(), 2);
    assert!(avisos_do_freio(&amb, &item.id).await.is_empty());
}

/// Código de saída da execução mais nova da rotina.
async fn codigo_da_ultima(amb: &Ambiente, item_id: &str) -> Option<i64> {
    ultima_execucao(amb, item_id).await.1
}

/// Uma execução da rotina `r2-turno` (despacho real) e o turno dela fechando com `motivo`.
async fn roda_e_fecha(
    amb: &Ambiente,
    item_id: &str,
    desp: &Arc<Roteiro>,
    conversa: &mut Option<i64>,
    motivo: &str,
) {
    assert_eq!(rodar(amb, item_id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(amb, item_id).await.0, "ok");
    let c = match *conversa {
        Some(c) => c,
        None => {
            let (_, email) = ultimo_item_da_fila(amb, "r2-turno").await;
            let c = conversa_de_teste(amb, &email, "s-r2-turno").await;
            *conversa = Some(c);
            c
        }
    };
    turno_da_rotina(amb, "r2-turno", c, "s-r2-turno", motivo).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turno_do_agente_com_erro_conta_como_falha_e_interrupcao_nao() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "r2-turno").await;
    preparar_no(&amb, "s-r2-turno").await;
    let desp = Roteiro::com_real(&[]);

    let mut conversa = None;
    // Interrupção que não é culpa da rotina: não conta.
    for motivo in [
        "cancelado",
        "limite_de_tokens",
        "limite_de_passos",
        "limite_conta",
    ] {
        roda_e_fecha(&amb, &item.id, &desp, &mut conversa, motivo).await;
        assert_eq!(
            estado_item(&amb, &item.id).await,
            (1, String::new(), 0),
            "{motivo}"
        );
        assert_eq!(codigo_da_ultima(&amb, &item.id).await, Some(0), "{motivo}");
    }

    // Erro do agente conta, e o mesmo turno repetido conta uma vez só.
    for (n, motivo) in ["recusa", "erro", "motivo_novo_x"].into_iter().enumerate() {
        roda_e_fecha(&amb, &item.id, &desp, &mut conversa, motivo).await;
        assert_eq!(
            estado_item(&amb, &item.id).await,
            (1, String::new(), n as i64 + 1),
            "{motivo}"
        );
        assert_eq!(
            codigo_da_ultima(&amb, &item.id).await,
            Some(i64::from(CODIGO_SAIDA_TURNO_FALHOU)),
            "{motivo}"
        );
    }
    // O mesmo `turno.fim` repetido (sem novo `turno.inicio`) não conta de novo.
    evento_de_turno(&amb, "s-r2-turno", "turno.fim", "erro").await;
    assert_eq!(
        estado_item(&amb, &item.id).await.2,
        3,
        "turno repetido não conta de novo"
    );

    // Turno que acaba bem zera.
    roda_e_fecha(&amb, &item.id, &desp, &mut conversa, "fim").await;
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));
    assert_eq!(codigo_da_ultima(&amb, &item.id).await, Some(0));

    // Cinco turnos com erro seguidos: o 5º põe em pausa pelo freio, com o motivo no aviso.
    for _ in 0..4 {
        roda_e_fecha(&amb, &item.id, &desp, &mut conversa, "erro").await;
    }
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 4));
    assert!(avisos_do_freio(&amb, &item.id).await.is_empty());
    roda_e_fecha(&amb, &item.id, &desp, &mut conversa, "recusa").await;
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (1, "freio".to_owned(), 5)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    let prox_freio = amb
        .nucleo
        .c6
        .obter_item(&item.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em do recuo +1 h");
    let av: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT gravidade, titulo, detalhe FROM avisos_central \
          WHERE origem_id = ?1 AND chave_dedupe LIKE 'agenda.freio:%' AND lido_em IS NULL",
    )
    .bind(&item.id)
    .fetch_all(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    assert_eq!(av.len(), 1, "{av:?}");
    assert_eq!(av[0].0, "atencao");
    assert_eq!(av[0].1, "Rotina 'Rotina r2-turno' pausada pelo freio");
    assert!(av[0].2.contains("'recusa'"), "{}", av[0].2);
    assert_eq!(rodar_em(&amb, prox_freio - 1, desp.clone()).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn importacao_em_lote_religa_e_pausa_o_item_a6() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "r2-lote").await;
    // Como o freio deixa: item e rotina da tela desligados, 5 falhas seguidas.
    sqlx::query(
        "UPDATE agenda_itens SET ligada = 0, suspensa_por = 'manual', falhas_seguidas = 5 \
          WHERE id = ?1",
    )
    .bind(&item.id)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query("UPDATE rotinas_so SET ligada = 0 WHERE id = ?1")
        .bind(rso)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let lote = |ligar: bool| EntradaImportarLote {
        rotinas: vec![ItemCatalogoRotina {
            slug: "r2-lote".to_owned(),
            nome: "Legado r2-lote".to_owned(),
            modo: "script".to_owned(),
            cron: "*/5 * * * *".to_owned(),
            comando: "echo r2".to_owned(),
            ..Default::default()
        }],
        ligar,
        atualizar_existentes: true,
    };

    // Religar pelo lote: liga o item A6, zera as falhas e grava o marco de religada.
    let (_, atualizadas, _, conflitos) = amb
        .nucleo
        .rotinas_so
        .importar_lote(&pessoa_tela(), &lote(true), "trabalho", agora_s() * 1000)
        .await
        .expect("religar pelo lote");
    assert_eq!(atualizadas, vec!["r2-lote".to_owned()], "{conflitos:?}");
    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));
    assert_eq!(
        codigo_da_ultima(&amb, &item.id).await,
        Some(i64::from(CODIGO_SAIDA_RELIGADA))
    );

    // Pausar pelo lote desliga o item A6 também, e ele não dispara.
    amb.nucleo
        .rotinas_so
        .importar_lote(&pessoa_tela(), &lote(false), "trabalho", agora_s() * 1000)
        .await
        .expect("pausar pelo lote");
    assert_eq!(ligada_na_tela(&amb, rso).await, 0);
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (0, "manual".to_owned(), 0)
    );
    assert_eq!(rodar(&amb, &item.id, Roteiro::com(&[])).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn suspensao_estrutural_no_meio_do_turno_nao_vira_manual() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "r2-estrut").await;
    preparar_no(&amb, "s-r2-estrut").await;
    let desp = Roteiro::com_real(&[]);
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    let (fila, email) = ultimo_item_da_fila(&amb, "r2-estrut").await;
    let conversa = conversa_de_teste(&amb, &email, "s-r2-estrut").await;
    sqlx::query("UPDATE agenda_itens SET falhas_seguidas = 4 WHERE id = ?1")
        .bind(&item.id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    entregar(&amb, fila, conversa).await;
    evento_de_turno(&amb, "s-r2-estrut", "turno.inicio", "").await;
    // Com o turno no meio, a área é arquivada: a cascata deixa o item ligado e suspenso.
    sqlx::query("UPDATE agenda_itens SET suspensa_por = 'area_arquivada' WHERE id = ?1")
        .bind(&item.id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    // O turno termina com erro: a 5ª falha conta, mas a suspensão estrutural fica como está,
    // sem virar `manual` (que a tela religaria) e sem aviso de rotina desligada.
    evento_de_turno(&amb, "s-r2-estrut", "turno.fim", "recusa").await;
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (1, "area_arquivada".to_owned(), 5)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    assert!(avisos_do_freio(&amb, &item.id).await.is_empty());
}

/// `POST /api/v1/agenda/rotinas/{id}/{acao}` com `If-Match` (vazio: sem etag).
async fn pausar_ou_ligar(
    amb: &Ambiente,
    tok: &str,
    id: &str,
    acao_rota: &str,
    etag: &str,
) -> i2_comum::Resp {
    let mut cab = vec![bearer(tok), origem(), acao()];
    if !etag.is_empty() {
        cab.push(("If-Match", format!("\"{etag}\"")));
    }
    pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/rotinas/{id}/{acao_rota}"),
        &cab,
        None,
    )
    .await
}

async fn etag_atual(amb: &Ambiente, item_id: &str) -> String {
    amb.nucleo
        .c6
        .obter_item(item_id)
        .await
        .unwrap()
        .unwrap()
        .etag
}

async fn registro_do_item(amb: &Ambiente, item_id: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT acao, via FROM registro WHERE alvo = ?1 ORDER BY id")
        .bind(item_id)
        .fetch_all(amb.nucleo.pool_eventos())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_pausar_para_o_disparo_e_ligar_zera_o_freio_pela_rota() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "c6-pl").await;
    let desp = Roteiro::com(&[]);

    // Sem etag: 428; etag velho: 409 e nada muda; alheio (bob): 404, sem oráculo.
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "pausar", "").await;
    assert_eq!(r.status, 428, "{:?}", r.json());
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "pausar", "etag-velho").await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.etag_divergente");
    let r = pausar_ou_ligar(&amb, TOK_BOB, &item.id, "pausar", &item.etag).await;
    assert_eq!(r.status, 404, "{:?}", r.json());
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));

    // Pausar: o item e a rotina espelhada param, e o executor não despacha.
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "pausar", &item.etag).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let j = r.json();
    assert_eq!(j["ligada"], false);
    assert_eq!(j["suspensa_por"], "manual");
    assert_eq!(j["muda"], true);
    let etag_pausado = j["etag"].as_str().unwrap().to_owned();
    assert_ne!(etag_pausado, item.etag);
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (0, "manual".to_owned(), 0)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 0);
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 0);
    assert_eq!(desp.chamadas(), 0, "item pausado não despacha");

    // Pausar de novo: nada muda.
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "pausar", &etag_pausado).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    assert_eq!(r.json()["muda"], false);

    // Freio cheio (4 falhas seguidas e 100 execuções do agente na última hora): ligar zera as
    // falhas, grava o marco 77 e o teto recomeça dali.
    sqlx::query("UPDATE agenda_itens SET falhas_seguidas = 4 WHERE id = ?1")
        .bind(&item.id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    semear(&amb, &item.id, "ok", 100, agora_s() - 3000).await;
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "ligar", &etag_pausado).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    let j = r.json();
    assert_eq!(j["ligada"], true);
    assert_eq!(j["suspensa_por"], "");
    assert_eq!(j["falhas_seguidas"], 0);
    assert_eq!(j["muda"], true);
    assert!(j["proxima_em"].is_i64(), "{j}");
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));
    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    assert_eq!(
        ultima_execucao(&amb, &item.id).await,
        (
            "cancelada".to_owned(),
            Some(i64::from(CODIGO_SAIDA_RELIGADA)),
            nucleo_agenda::rotinas_so::RESUMO_RELIGADA_TELA.to_owned()
        )
    );
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    assert_eq!(ultima_execucao(&amb, &item.id).await.0, "ok");
    assert_eq!(desp.chamadas(), 1);

    // O etag de antes de ligar ficou velho.
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "pausar", &etag_pausado).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(estado_item(&amb, &item.id).await.0, 1);

    assert_eq!(
        registro_do_item(&amb, &item.id).await,
        vec![
            ("agenda.item_pausado".to_owned(), "agenda".to_owned()),
            ("agenda.item_religado".to_owned(), "agenda".to_owned()),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c6_ligar_nao_religa_suspensao_estrutural() {
    let amb = subir_a6().await;
    let (item, rso) = criar_rotina(&amb, "c6-estrut").await;
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "pausar", &item.etag).await;
    assert_eq!(r.status, 200, "{:?}", r.json());
    // A área foi arquivada depois: o motivo deixa de ser `manual` e ligar recusa.
    sqlx::query("UPDATE agenda_itens SET suspensa_por = 'area_arquivada' WHERE id = ?1")
        .bind(&item.id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();
    let etag = etag_atual(&amb, &item.id).await;
    let r = pausar_ou_ligar(&amb, TOK_ADM, &item.id, "ligar", &etag).await;
    assert_eq!(r.status, 409, "{:?}", r.json());
    assert_eq!(r.codigo(), "agenda.item_suspenso");
    assert_eq!(
        estado_item(&amb, &item.id).await,
        (0, "area_arquivada".to_owned(), 0)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 0);
}

/// Nó falso conectado ao canal de `amb.srv` que imita o motor real ao exigir `/perfil` em
/// `sessao.abrir` (`src/sessao.rs:2596`) enquanto `conta_pronta` for `false`, e entrega o
/// pedido com sucesso quando `conta_pronta` vira `true`.
async fn ligar_no_motor_exige_perfil(
    amb: &Ambiente,
    no_id: &str,
    dono: &str,
    conta_pronta: Arc<AtomicBool>,
) {
    let reg = json!({
        "no": no_id,
        "chave_publica": "kpub-r2-6016",
        "impressao_digital": servico::util::sha256_hex(no_id.as_bytes()),
        "dono": dono,
        "autorizados": [],
        "estado": "ativo",
        "maquina": format!("maq-{no_id}"),
        "usuario": dono,
        "criado_em": servico::util::agora(),
    });
    amb.srv.banco.gravar(NOS, no_id, &reg).unwrap();
    servico::agentes_contas::garantir_no_em_nos_usuarios_so(&amb.srv, no_id)
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (ftx, frx) = tokio::sync::watch::channel(false);
    let con = Arc::new(servico::Conexao {
        no: no_id.to_owned(),
        geracao: 1,
        saida: tx,
        pendentes: Default::default(),
        fechada: frx,
        compativel: true,
    });
    servico::travar(&amb.srv.conexoes).insert(no_id.to_owned(), con.clone());
    tokio::spawn(async move {
        let _manter = ftx;
        while let Some(msg) = rx.recv().await {
            let servico::Saida::Texto(txt) = msg else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else {
                continue;
            };
            let id = v["id"].as_str().unwrap_or_default().to_owned();
            let nome = v["nome"].as_str().unwrap_or_default();
            let mut resp = if nome == "sessao.abrir" {
                if !conta_pronta.load(Ordering::SeqCst)
                    && v["dados"]["perfil"]
                        .as_str()
                        .is_none_or(|s| s.trim().is_empty())
                {
                    json!({
                        "v": 1,
                        "tipo": "resposta",
                        "ok": false,
                        "erro": {
                            "codigo": "contrato.campo_invalido",
                            "mensagem": "Campo ausente ou inválido: /perfil.",
                            "pode_repetir": false,
                            "detalhes": { "campo": "/perfil" }
                        }
                    })
                } else {
                    json!({
                        "v": 1,
                        "tipo": "resposta",
                        "ok": true,
                        "resultado": {
                            "sessao": "s-conta-voltou",
                            "agente": "claude",
                            "primeiro_pedido": {
                                "situacao": "entregue_agora",
                                "item": "p-conta-voltou"
                            }
                        }
                    })
                }
            } else {
                json!({
                    "v": 1,
                    "tipo": "resposta",
                    "ok": true,
                    "resultado": {}
                })
            };
            resp["id"] = json!(id);
            if let Some(p) = servico::travar(&con.pendentes).remove(&id) {
                let _ = p.resposta.send(resp);
            }
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_6016_seis_disparos_sem_conta_nao_contam_no_freio_e_setimo_com_conta_roda() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();
    let conta_pronta = Arc::new(AtomicBool::new(false));
    ligar_no_motor_exige_perfil(&amb, "no-r2-sem-conta", "adm", conta_pronta.clone()).await;

    // Liga entrega pelo servidor para `adm` (sem nenhuma conta Claude pronta no início).
    let r_cfg = pedir(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(r#"{"entrega_servidor":true,"considerar_abertas":false}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200, "configurar adm: {:?}", r_cfg.json());

    let (item, rso) = criar_rotina(&amb, "r2-sem-conta-6016").await;
    let desp: Arc<dyn DespachanteAgenteA6> = Arc::new(DespachanteAgenteNucleo);

    // 6x sem conta elegível: erro claro sem /perfil, zero conversas presas em `nascendo`,
    // `falhas_seguidas = 0`, rotina segue ligada e gera 1 aviso consolidado de causa.
    for passo in 1..=6_i64 {
        assert_eq!(
            rodar(&amb, &item.id, desp.clone()).await,
            1,
            "disparo #{passo} deve seguir rodando sem ser bloqueado pelo freio"
        );
        let (item_fila, email_item) = ultimo_item_da_fila(&amb, "r2-sem-conta-6016").await;
        let t_ms = servico::nucleo::agora_ms();
        let pasta = amb.raiz_trabalho.to_string_lossy().into_owned();
        let conv_id: i64 = sqlx::query_scalar(
            "INSERT INTO conversas (email, agente, titulo, area, area_trabalho, cwd, estado, \
             orquestrada, item_origem, criado_em, atualizado_em) \
             VALUES (?1, 'claude', 'Rotina sem conta', 'trabalho', 'trabalho', ?2, \
                     'nascendo', 1, ?3, ?4, ?4) RETURNING id",
        )
        .bind(&email_item)
        .bind(&pasta)
        .bind(item_fila)
        .bind(t_ms)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE itens SET estado = 'decidido', destino = 'nova', conversa_id = ?1, \
             decidido_em = ?2 WHERE id = ?3",
        )
        .bind(conv_id)
        .bind(t_ms)
        .bind(item_fila)
        .execute(pool)
        .await
        .unwrap();

        let rel = servico::nucleo::passo::drenar_caixa_passo(&amb.nucleo, t_ms).await;
        assert!(
            rel.caixa_erros >= 1,
            "disparo #{passo} deveria falhar entrega sem conta: {rel:?}"
        );

        let (est_item, erro_item): (String, String) =
            sqlx::query_as("SELECT estado, erro FROM itens WHERE id = ?1")
                .bind(item_fila)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(est_item, "erro", "item #{passo} deve terminar em erro");
        assert!(
            erro_item.contains("Sem conta disponível para o agente 'claude'"),
            "erro deve explicar falta de conta em vez de /perfil: {erro_item:?}"
        );
        assert!(
            !erro_item.contains("/perfil"),
            "erro não pode vazar detalhe interno /perfil: {erro_item:?}"
        );

        let (est_exec, cod_exec, resumo_exec) = ultima_execucao(&amb, &item.id).await;
        assert_eq!(est_exec, "falhou", "execução #{passo} deve virar falhou");
        assert_eq!(cod_exec, Some(i64::from(CODIGO_SAIDA_ITEM_ERRO)));
        assert!(
            resumo_exec.contains("Problema da casa antes do turno"),
            "resumo deve identificar problema da casa: {resumo_exec:?}"
        );

        let vivas: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conversas WHERE estado IN ('ativa', 'nascendo')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(vivas, 0, "não pode sobrar conversa presa em nascendo");

        assert_eq!(
            estado_item(&amb, &item.id).await,
            (1, String::new(), 0),
            "falha sem conta não pode somar em falhas_seguidas nem pausar a rotina"
        );
    }

    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    assert!(
        avisos_do_freio(&amb, &item.id).await.is_empty(),
        "não pode abrir aviso de freio por falta de conta"
    );
    let avisos_infra: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT origem_tipo, chave_dedupe, ocorrencias FROM avisos_central \
          WHERE chave_dedupe = 'agenda.infra:sem_conta_elegivel' AND lido_em IS NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        avisos_infra,
        vec![("sistema".to_owned(), "agenda.infra:sem_conta_elegivel".to_owned(), 6)],
        "6 falhas sem conta devem consolidar em 1 único aviso de causa"
    );

    // 7ª rodada com a conta de volta: dispara e entrega normalmente sem ação manual.
    conta_pronta.store(true, Ordering::SeqCst);
    assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
    let (item7, email7) = ultimo_item_da_fila(&amb, "r2-sem-conta-6016").await;
    let t_ms7 = servico::nucleo::agora_ms();
    let pasta = amb.raiz_trabalho.to_string_lossy().into_owned();
    let conv7: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, titulo, area, area_trabalho, cwd, estado, \
         orquestrada, item_origem, criado_em, atualizado_em) \
         VALUES (?1, 'claude', 'Rotina conta voltou', 'trabalho', 'trabalho', ?2, \
                 'nascendo', 1, ?3, ?4, ?4) RETURNING id",
    )
    .bind(&email7)
    .bind(&pasta)
    .bind(item7)
    .bind(t_ms7)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE itens SET estado = 'decidido', destino = 'nova', conversa_id = ?1, \
         decidido_em = ?2 WHERE id = ?3",
    )
    .bind(conv7)
    .bind(t_ms7)
    .bind(item7)
    .execute(pool)
    .await
    .unwrap();
    let rel7 = servico::nucleo::passo::drenar_caixa_passo(&amb.nucleo, t_ms7).await;
    assert_eq!(rel7.caixa_entregues, 1, "7ª rodada com conta deve entregar: {rel7:?}");
    let est7: String = sqlx::query_scalar("SELECT estado FROM itens WHERE id = ?1")
        .bind(item7)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(est7, "entregue");
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_6016_item_expirado_15min_conta_no_disjuntor_e_desliga_rotina() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();

    let r_cfg = pedir(
        amb.porta,
        "POST",
        "/api/orq/configurar",
        &[bearer(TOK_ADM), origem(), acao()],
        Some(r#"{"entrega_servidor":true,"considerar_abertas":false}"#),
    )
    .await;
    assert_eq!(r_cfg.status, 200, "configurar adm: {:?}", r_cfg.json());

    let (item, rso) = criar_rotina(&amb, "r2-expira-15m-6016").await;
    let desp: Arc<dyn DespachanteAgenteA6> = Arc::new(DespachanteAgenteNucleo);

    for passo in 1..=5_i64 {
        assert_eq!(rodar(&amb, &item.id, desp.clone()).await, 1);
        let (item_fila, email_item) = ultimo_item_da_fila(&amb, "r2-expira-15m-6016").await;
        let t_antigo = servico::nucleo::agora_ms() - 16 * 60 * 1000;
        let pasta = amb.raiz_trabalho.to_string_lossy().into_owned();
        let conv_id: i64 = sqlx::query_scalar(
            "INSERT INTO conversas (email, agente, titulo, area, area_trabalho, cwd, estado, \
             orquestrada, item_origem, criado_em, atualizado_em) \
             VALUES (?1, 'claude', 'Rotina expira 15m', 'trabalho', 'trabalho', ?2, \
                     'nascendo', 1, ?3, ?4, ?4) RETURNING id",
        )
        .bind(&email_item)
        .bind(&pasta)
        .bind(item_fila)
        .bind(t_antigo)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE itens SET estado = 'decidido', destino = 'nova', conversa_id = ?1, \
             decidido_em = ?2 WHERE id = ?3",
        )
        .bind(conv_id)
        .bind(t_antigo)
        .bind(item_fila)
        .execute(pool)
        .await
        .unwrap();

        let rel =
            servico::nucleo::passo::drenar_caixa_passo(&amb.nucleo, servico::nucleo::agora_ms())
                .await;
        assert_eq!(rel.caixa_expirados, 1);

        let (est_exec, cod_exec, _) = ultima_execucao(&amb, &item.id).await;
        assert_eq!(est_exec, "falhou");
        assert_eq!(cod_exec, Some(i64::from(CODIGO_SAIDA_ITEM_ERRO)));

        let vivas: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conversas WHERE estado IN ('ativa', 'nascendo')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(vivas, 0);
        assert_eq!(estado_item(&amb, &item.id).await.2, passo);
    }

    assert_eq!(
        estado_item(&amb, &item.id).await,
        (1, "freio".to_owned(), 5)
    );
    assert_eq!(ligada_na_tela(&amb, rso).await, 1);
    assert_eq!(avisos_do_freio(&amb, &item.id).await.len(), 1);
    let prox_freio = amb
        .nucleo
        .c6
        .obter_item(&item.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em do recuo +1 h");
    assert_eq!(rodar_em(&amb, prox_freio - 1, desp.clone()).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r2_exit_75_executor_duvida_nao_abre_freio_e_script_religa_por_rota() {
    use std::collections::BTreeMap;
    use nucleo_agenda::c6::execucao::{ChaveDisparo, EstadoExecucaoC6, OrigemDisparoC6};
    use nucleo_agenda::c6::redacao::RedatorSegredos;
    use nucleo_agenda::c6::repositorio::{
        DesfechoExecucaoA6, NovoScriptC6, RequisicaoDisparoA6, ResultadoDisparoA6,
    };
    use nucleo_agenda::c6::execucao::ModoExecScript;

    let amb = subir_a6().await;
    let t = agora_s();
    let item = amb
        .nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::Script,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: "r2-executor-duvida-exit75".to_owned(),
            nome: "Executor resposta suporte".to_owned(),
            descricao: "Testa exit 75 sem abrir freio e religar via /agenda/scripts/{id}/ligar"
                .to_owned(),
            rotina_so_id: None,
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            quando: QuandoAgenda::Evento {
                nome_evento: "duvida.respondida.suporte-nota-plantao".to_owned(),
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 3600,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: None,
            agora_s: t,
        })
        .await
        .expect("criar script de evento");

    use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
    use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
    use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
    use nucleo_equipe::c3::{
        EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
    };

    let red = RedatorSegredos::novo();
    let prop = amb
        .nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Shell,
                executavel: String::new(),
                args: Vec::new(),
                comando_shell: "true".to_owned(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            t,
        )
        .await
        .expect("salvar proposta script");
    let des_id = servico::util::sha256_hex(b"r2-exit75-n3");
    let alvo = json!({
        "item_id": item.id,
        "hash_exec_sha256": prop.hash_exec_sha256,
    });
    let resumo = servico::agentes_contas::json_canonico(&json!({
        "acao": "agenda.script.aprovar",
        "alvo": alvo,
    }));
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &des_id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo: "agenda.script.aprovar",
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: t,
        })
        .await
        .expect("criar desafio n3");
    let conta = EstadoContaAuth {
        pessoa: "adm".to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &des_id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: "agenda.script.aprovar",
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio n3");
    amb.nucleo
        .c6
        .aprovar_script_nivel3_com_prova(
            &item.id,
            "adm",
            &des_id,
            &d.acao_hash_sha256,
            &prop.hash_exec_sha256,
            &amb.nucleo.chave_aprovacao,
            t,
            &red,
        )
        .await
        .expect("aprovar script n3");

    // 1. 6 recusas limpas (exit 75) em executor de dúvida não podem somar falhas nem abrir freio.
    for i in 1..=6_i64 {
        let chave = ChaveDisparo::evento("duvida", &format!("d-{i}")).unwrap();
        let ResultadoDisparoA6::Adquirido(disp) = amb
            .nucleo
            .c6
            .adquirir_disparo_a6(
                &RequisicaoDisparoA6 {
                    item_id: &item.id,
                    detentor_id: "teste-a6",
                    chave_disparo: &chave,
                    origem_disparo: OrigemDisparoC6::Evento,
                    juntados: 1,
                    sessao_id: None,
                    agora_s: t + i,
                    lease_ttl_s: 60,
                    limpar_enfileirado: false,
                    chave_aprovacao: Some(&amb.nucleo.chave_aprovacao),
                },
                &red,
            )
            .await
            .expect("adquirir 75")
        else {
            panic!("esperava adquirido no passo 75 #{i}");
        };
        let conc = amb
            .nucleo
            .c6
            .concluir_execucao_a6(
                &DesfechoExecucaoA6 {
                    execucao_id: &disp.execucao_id,
                    item_id: &item.id,
                    fencing_token: disp.fencing_token,
                    estado: EstadoExecucaoC6::Falhou,
                    codigo_saida: Some(75),
                    resumo_bruto: "O rascunho mudou; não mandei.",
                    aviso_emitido: false,
                    fim_em: t + i + 1,
                    duracao_ms: 100,
                    proxima_em_normal: None,
                    periodicidade_min: None,
                    eh_oneshot_transitorio: false,
                    disjuntor_max_falhas: Some(5),
                },
                &red,
            )
            .await
            .expect("concluir 75");
        assert!(!conc.disjuntor_aberto, "exit 75 não deve abrir disjuntor");
        assert_eq!(conc.falhas_seguidas, 0);
    }
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));

    // 2. 5 falhas técnicas reais (exit 1) continuam abrindo o freio.
    for i in 1..=5_i64 {
        let chave = ChaveDisparo::evento("duvida", &format!("err-{i}")).unwrap();
        let ResultadoDisparoA6::Adquirido(disp) = amb
            .nucleo
            .c6
            .adquirir_disparo_a6(
                &RequisicaoDisparoA6 {
                    item_id: &item.id,
                    detentor_id: "teste-a6",
                    chave_disparo: &chave,
                    origem_disparo: OrigemDisparoC6::Evento,
                    juntados: 1,
                    sessao_id: None,
                    agora_s: t + 20 + i,
                    lease_ttl_s: 60,
                    limpar_enfileirado: false,
                    chave_aprovacao: Some(&amb.nucleo.chave_aprovacao),
                },
                &red,
            )
            .await
            .expect("adquirir err")
        else {
            panic!("esperava adquirido no passo err #{i}");
        };
        let conc = amb
            .nucleo
            .c6
            .concluir_execucao_a6(
                &DesfechoExecucaoA6 {
                    execucao_id: &disp.execucao_id,
                    item_id: &item.id,
                    fencing_token: disp.fencing_token,
                    estado: EstadoExecucaoC6::Falhou,
                    codigo_saida: Some(1),
                    resumo_bruto: "erro real",
                    aviso_emitido: false,
                    fim_em: t + 20 + i + 1,
                    duracao_ms: 100,
                    proxima_em_normal: None,
                    periodicidade_min: None,
                    eh_oneshot_transitorio: false,
                    disjuntor_max_falhas: Some(5),
                },
                &red,
            )
            .await
            .expect("concluir err");
        assert_eq!(conc.disjuntor_aberto, i == 5);
    }
    assert_eq!(estado_item(&amb, &item.id).await, (1, "freio".to_owned(), 5));

    // 3. POST /api/v1/agenda/scripts/{id}/ligar limpa o freio e zera falhas_seguidas;
    //    usuário não-admin recebe 403.
    let atual = amb.nucleo.c6.obter_item(&item.id).await.unwrap().unwrap();
    let r_bob = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/scripts/{}/ligar?etag_base={}", item.id, atual.etag),
        &[bearer(TOK_BOB), origem(), acao()],
        None,
    )
    .await;
    assert_eq!(r_bob.status, 403);

    let r_ok = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/scripts/{}/ligar?etag_base={}", item.id, atual.etag),
        &[bearer(TOK_ADM), origem(), acao()],
        None,
    )
    .await;
    let corpo = r_ok.json();
    assert_eq!(r_ok.status, 200, "ligar script: {corpo}");
    assert_eq!(corpo["ligada"], true);
    assert_eq!(corpo["falhas_seguidas"], 0);
    assert_eq!(estado_item(&amb, &item.id).await, (1, String::new(), 0));

    let novo_etag = corpo["etag"].as_str().unwrap().to_owned();
    let r_pausa = pedir(
        amb.porta,
        "POST",
        &format!("/api/v1/agenda/scripts/{}/pausar?etag_base={}", item.id, novo_etag),
        &[bearer(TOK_ADM), origem(), acao()],
        None,
    )
    .await;
    let corpo_p = r_pausa.json();
    assert_eq!(r_pausa.status, 200, "pausar script: {corpo_p}");
    assert_eq!(corpo_p["ligada"], false);
    assert_eq!(estado_item(&amb, &item.id).await, (0, "manual".to_owned(), 0));
}

/// Roda um passo do agendador no relógio simulado `agora_s` SEM sobrescrever `proxima_em`.
async fn rodar_em(amb: &Ambiente, agora_s: i64, desp: Arc<dyn DespachanteAgenteA6>) -> usize {
    let opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::new(EstadoExecutorA6::novo(4)),
        &opcoes,
        desp,
        agora_s,
        true,
    )
    .await
    .disparados
}

/// Cria e aprova (Nível 3) um script `cron */5` em `agenda_itens` pronto para execução.
async fn criar_script_cron_aprovado(
    amb: &Ambiente,
    slug: &str,
    comando_shell: &str,
    proxima_em: i64,
) -> ItemAgendaRegistro {
    use nucleo_equipe::c3::autenticacao_2fa::PedidoConfirmarDesafio;
    use nucleo_equipe::c3::middleware_e_ip::{EstadoContaAuth, MetodoConfirmacao};
    use nucleo_equipe::c3::repositorio::NovoDesafioConfirmacaoDb;
    use nucleo_equipe::c3::{
        EscopoAcesso, EstadoConta, PapelContaS4, TipoAtor as TipoAtorC3, TipoDesafioConfirmacao,
    };

    let t = proxima_em - 600;
    let item = amb
        .nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::Script,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: slug.to_owned(),
            nome: format!("Script {slug}"),
            descricao: format!("Script de teste {slug}"),
            rotina_so_id: None,
            agendado_id: None,
            app_slug: None,
            no_id: None,
            dono_motor: DonoMotor::Novo,
            ligada: true,
            quando: QuandoAgenda::Cron {
                expressao: "*/5 * * * *".to_owned(),
            },
            fuso: "UTC".to_owned(),
            politica_misfire: PoliticaMisfire::Pular,
            tolerancia_misfire_s: 3600,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: PoliticaAviso::QuandoPrecisar,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: Some(proxima_em),
            agora_s: t,
        })
        .await
        .expect("criar script cron");

    let red = RedatorSegredos::novo();
    let prop = amb
        .nucleo
        .c6
        .salvar_proposta_script(
            &NovoScriptC6 {
                item_id: item.id.clone(),
                modo_exec: ModoExecScript::Shell,
                executavel: String::new(),
                args: Vec::new(),
                comando_shell: comando_shell.to_owned(),
                cwd_rel: String::new(),
                env_nao_secreto: BTreeMap::new(),
                chaves_refs: Vec::new(),
                codigo_vazia: None,
            },
            t,
        )
        .await
        .expect("salvar proposta script cron");

    let des_id = servico::util::sha256_hex(format!("n3-{slug}-{proxima_em}").as_bytes());
    let alvo = json!({
        "item_id": item.id,
        "hash_exec_sha256": prop.hash_exec_sha256,
    });
    let resumo = servico::agentes_contas::json_canonico(&json!({
        "acao": "agenda.script.aprovar",
        "alvo": alvo,
    }));
    amb.nucleo
        .c3
        .criar_desafio_confirmacao(&NovoDesafioConfirmacaoDb {
            id_opaco: &des_id,
            tipo: TipoDesafioConfirmacao::AdminNivel3,
            pessoa_titular: "adm",
            acao_codigo: "agenda.script.aprovar",
            resumo_canonico_json: &resumo,
            ttl_s: 120,
            agora_s: t,
        })
        .await
        .expect("criar desafio n3");
    let conta = EstadoContaAuth {
        pessoa: "adm".to_owned(),
        tipo_ator: TipoAtorC3::Pessoa,
        papel: PapelContaS4::Administrador,
        escopo_acesso: EscopoAcesso::Completo,
        estado: EstadoConta::Ativa,
        versao_seguranca: 1,
        epoca_seguranca_global: 0,
        epoca_aparelhos: 0,
        totp_ativo: false,
        tem_passkey: true,
    };
    let d = amb
        .nucleo
        .c3
        .confirmar_e_consumir_desafio_confirmacao(
            &des_id,
            &PedidoConfirmarDesafio {
                tipo_exigido: TipoDesafioConfirmacao::AdminNivel3,
                conta: &conta,
                eh_cookie_web: true,
                escopo_aparelho: None,
                acao_codigo_esperado: "agenda.script.aprovar",
                resumo_canonico_esperado: &resumo,
                metodo: MetodoConfirmacao::Passkey { uv: true, up: true },
                em_primeiro_plano: true,
                agora_s: t,
            },
        )
        .await
        .expect("confirmar desafio n3");
    amb.nucleo
        .c6
        .aprovar_script_nivel3_com_prova(
            &item.id,
            "adm",
            &des_id,
            &d.acao_hash_sha256,
            &prop.hash_exec_sha256,
            &amb.nucleo.chave_aprovacao,
            t,
            &red,
        )
        .await
        .expect("aprovar script cron n3");

    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(proxima_em)
        .bind(&item.id)
        .execute(amb.nucleo.pool_nucleo())
        .await
        .unwrap();

    amb.nucleo.c6.obter_item(&item.id).await.unwrap().unwrap()
}

/// Tarefa 2: 5ª falha pausa com `suspensa_por = 'freio'` e recuo automático (+1 h → +6 h → +24 h
/// → diário +24 h), emite exatamente 1 aviso único em Por ti/sino durante toda a pausa, e volta
/// automaticamente na primeira rodada boa zerando `falhas_seguidas` e fechando o aviso.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_freio_pausa_recuo_1h_6h_24h_aviso_unico_e_volta_automatica() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();
    let base = (agora_s() / 300) * 300;
    let scr = criar_script_cron_aprovado(
        &amb,
        "t2-recuo-freio",
        "test -f ./voltar_ok || { echo quebrou; exit 1; }; echo recuperou",
        base,
    )
    .await;
    let desp = Roteiro::com(&[]);

    // 5 falhas seguidas no cron normal (*/5): a 5ª abre pausa pelo freio (+1 h).
    for i in 0..5_i64 {
        let t_i = base + i * 300;
        assert_eq!(rodar_em(&amb, t_i, desp.clone()).await, 1, "falha #{}", i + 1);
    }
    let t5 = base + 4 * 300;
    assert_eq!(estado_item(&amb, &scr.id).await, (1, "freio".to_owned(), 5));
    let p5 = amb
        .nucleo
        .c6
        .obter_item(&scr.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em +1 h");
    assert!(
        p5 >= t5 + 3_600 && p5 <= t5 + 3_605,
        "5ª falha deve agendar +1 h (esperado ~{}, veio {p5})",
        t5 + 3_600
    );

    // Exatamente 1 aviso não lido em Por ti / sino (avisos antigos de falha foram fechados).
    let por_ti = amb
        .nucleo
        .c6
        .listar_avisos_por_ti("adm", false, FiltroAvisosPorTi::PrecisaDeTi, None, 50)
        .await
        .unwrap();
    assert_eq!(por_ti.itens.len(), 1, "deve haver exatamente 1 aviso em Precisa de ti: {:?}", por_ti.itens);
    assert_eq!(por_ti.contadores.nao_lidos_total, 1);
    assert_eq!(por_ti.itens[0].chave_dedupe, format!("agenda.freio:pausa:{}", scr.id));

    // 1 s antes de +1 h: não dispara.
    assert_eq!(rodar_em(&amb, p5 - 1, desp.clone()).await, 0);

    // Em +1 h (falha #6): dispara, falha, recua para +6 h, sem aviso novo.
    assert_eq!(rodar_em(&amb, p5, desp.clone()).await, 1);
    assert_eq!(estado_item(&amb, &scr.id).await, (1, "freio".to_owned(), 6));
    let p6 = amb
        .nucleo
        .c6
        .obter_item(&scr.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em +6 h");
    assert!(
        p6 >= p5 + 6 * 3_600 && p6 <= p5 + 6 * 3_600 + 5,
        "6ª falha deve agendar +6 h (esperado ~{}, veio {p6})",
        p5 + 6 * 3_600
    );
    let total_avisos_freio_6: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central WHERE origem_id = ?1 AND chave_dedupe LIKE 'agenda.freio:%'",
    )
    .bind(&scr.id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(total_avisos_freio_6, 1, "retentativa +1 h não pode gerar segundo aviso");
    assert_eq!(
        amb.nucleo
            .c6
            .listar_avisos_por_ti("adm", false, FiltroAvisosPorTi::PrecisaDeTi, None, 50)
            .await
            .unwrap()
            .itens
            .len(),
        1
    );

    // 1 s antes de +6 h: não dispara.
    assert_eq!(rodar_em(&amb, p6 - 1, desp.clone()).await, 0);

    // Em +6 h (falha #7): dispara, falha, recua para +24 h, sem aviso novo.
    assert_eq!(rodar_em(&amb, p6, desp.clone()).await, 1);
    assert_eq!(estado_item(&amb, &scr.id).await, (1, "freio".to_owned(), 7));
    let p7 = amb
        .nucleo
        .c6
        .obter_item(&scr.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em +24 h");
    assert!(
        p7 >= p6 + 24 * 3_600 && p7 <= p6 + 24 * 3_600 + 5,
        "7ª falha deve agendar +24 h (esperado ~{}, veio {p7})",
        p6 + 24 * 3_600
    );

    // 1 s antes de +24 h: não dispara.
    assert_eq!(rodar_em(&amb, p7 - 1, desp.clone()).await, 0);

    // Em +24 h (falha #8): mantém recuo diário (+24 h) e ainda exatamente 1 aviso.
    assert_eq!(rodar_em(&amb, p7, desp.clone()).await, 1);
    assert_eq!(estado_item(&amb, &scr.id).await, (1, "freio".to_owned(), 8));
    let p8 = amb
        .nucleo
        .c6
        .obter_item(&scr.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em diário +24 h");
    assert!(
        p8 >= p7 + 24 * 3_600 && p8 <= p7 + 24 * 3_600 + 5,
        "8ª falha deve manter +24 h diário (esperado ~{}, veio {p8})",
        p7 + 24 * 3_600
    );
    let total_avisos_freio_8: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM avisos_central WHERE origem_id = ?1 AND chave_dedupe LIKE 'agenda.freio:%'",
    )
    .bind(&scr.id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(total_avisos_freio_8, 1);

    // Causa resolvida: na retentativa seguinte (`p8`), a primeira rodada boa volta sozinha,
    // zera `falhas_seguidas`, limpa `suspensa_por`, restaura o cron normal e fecha o aviso.
    std::fs::write(amb.raiz_trabalho.join("voltar_ok"), b"ok").unwrap();
    assert_eq!(rodar_em(&amb, p8, desp.clone()).await, 1);
    let (est_rec, cod_rec, res_rec) = ultima_execucao(&amb, &scr.id).await;
    assert_eq!(est_rec, "ok");
    assert_eq!(cod_rec, Some(0));
    assert_eq!(res_rec, "recuperou");
    assert_eq!(estado_item(&amb, &scr.id).await, (1, String::new(), 0));
    let p_volta = amb
        .nucleo
        .c6
        .obter_item(&scr.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em normal restaurado");
    assert!(
        p_volta > p8 && p_volta <= p8 + 305,
        "após voltar ao normal, próxima execução deve retornar ao cron */5 (veio {p_volta}, p8={p8})"
    );
    assert!(avisos_do_freio(&amb, &scr.id).await.is_empty());
    let por_ti_final = amb
        .nucleo
        .c6
        .listar_avisos_por_ti("adm", false, FiltroAvisosPorTi::PrecisaDeTi, None, 50)
        .await
        .unwrap();
    assert!(
        por_ti_final.itens.is_empty(),
        "aviso do freio deve fechar/sumir de Precisa de ti ao voltar: {:?}",
        por_ti_final.itens
    );
    assert_eq!(por_ti_final.contadores.nao_lidos_total, 0);
}

/// Tarefa 3: 6× `Permissões inseguras na pasta do perfil` (inclusive em rotinas diferentes) →
/// `falhas_seguidas = 0`, rotinas continuam ligadas e sai apenas 1 aviso consolidado por causa.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_seis_erros_permissao_perfil_nao_contam_e_emitem_um_aviso_de_causa() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();
    let (item_a, rso_a) = criar_rotina(&amb, "t3-perm-a").await;
    let desp: Arc<dyn DespachanteAgenteA6> = Arc::new(DespachanteAgenteNucleo);

    for i in 1..=6_i64 {
        assert_eq!(rodar(&amb, &item_a.id, desp.clone()).await, 1);
        let (fila_a, _) = ultimo_item_da_fila(&amb, "t3-perm-a").await;
        let desligou = registrar_falha_item_rotina(
            &amb.nucleo,
            fila_a,
            "Permissões inseguras na pasta do perfil: bits_grupo_ou_outros.",
            agora_s() + i,
        )
        .await
        .expect("registrar infra perm a");
        assert!(!desligou);
        assert_eq!(estado_item(&amb, &item_a.id).await, (1, String::new(), 0));
    }

    // Empurra a próxima janela de `item_a` para o futuro para disparar somente `item_b` abaixo.
    sqlx::query("UPDATE agenda_itens SET proxima_em = ?1 WHERE id = ?2")
        .bind(agora_s() + 86_400)
        .bind(&item_a.id)
        .execute(pool)
        .await
        .unwrap();
    let (item_b, rso_b) = criar_rotina(&amb, "t3-perm-b").await;

    // Mais 2 falhas da mesma causa em outra rotina devem consolidar no MESMO aviso de causa.
    for i in 1..=2_i64 {
        assert_eq!(rodar(&amb, &item_b.id, desp.clone()).await, 1);
        let (fila_b, _) = ultimo_item_da_fila(&amb, "t3-perm-b").await;
        let desligou = registrar_falha_item_rotina(
            &amb.nucleo,
            fila_b,
            "Permissões inseguras na pasta do perfil: bits_grupo_ou_outros.",
            agora_s() + 10 + i,
        )
        .await
        .expect("registrar infra perm b");
        assert!(!desligou);
        assert_eq!(estado_item(&amb, &item_b.id).await, (1, String::new(), 0));
    }

    assert_eq!(ligada_na_tela(&amb, rso_a).await, 1);
    assert_eq!(ligada_na_tela(&amb, rso_b).await, 1);
    assert!(avisos_do_freio(&amb, &item_a.id).await.is_empty());
    assert!(avisos_do_freio(&amb, &item_b.id).await.is_empty());

    let avisos_causa: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT origem_tipo, origem_id, chave_dedupe, ocorrencias FROM avisos_central \
          WHERE lido_em IS NULL",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        avisos_causa,
        vec![(
            "sistema".to_owned(),
            "infra:permissao_perfil".to_owned(),
            "agenda.infra:permissao_perfil".to_owned(),
            8,
        )],
        "6+2 falhas de permissão de perfil devem gerar exatamente 1 aviso consolidado de causa"
    );
}

/// Tarefa 3: 6× código de alerta do vigia (`CODIGO_SAIDA_ALERTA_VIGIA = 20`) → emite 1 aviso a
/// cada achado (6 avisos), mantém `falhas_seguidas = 0` e a rotina ligada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_seis_alertas_vigia_emitem_seis_avisos_sem_contar_falha() {
    let amb = subir_a6().await;
    let pool = amb.nucleo.pool_nucleo();
    let base = (agora_s() / 300) * 300;
    let scr = criar_script_cron_aprovado(
        &amb,
        "t3-vigia-alerta",
        &format!("echo \"achado do vigia\"; exit {CODIGO_SAIDA_ALERTA_VIGIA}"),
        base,
    )
    .await;
    let desp = Roteiro::com(&[]);

    for i in 0..6_i64 {
        let t_i = base + i * 300;
        assert_eq!(rodar_em(&amb, t_i, desp.clone()).await, 1, "alerta #{}", i + 1);
        let (est, cod, res) = ultima_execucao(&amb, &scr.id).await;
        assert_eq!(est, "ok");
        assert_eq!(cod, Some(i64::from(CODIGO_SAIDA_ALERTA_VIGIA)));
        assert_eq!(res, "achado do vigia");
        assert_eq!(estado_item(&amb, &scr.id).await, (1, String::new(), 0));
    }

    assert!(avisos_do_freio(&amb, &scr.id).await.is_empty());
    let alertas: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT gravidade, chave_dedupe, detalhe FROM avisos_central \
          WHERE origem_id = ?1 AND chave_dedupe LIKE 'agenda.alerta:%' AND lido_em IS NULL \
          ORDER BY criado_em, id",
    )
    .bind(&scr.id)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(alertas.len(), 6, "6 achados do vigia devem gerar 6 avisos: {alertas:?}");
    for (grav, _, det) in &alertas {
        assert_eq!(grav, "atencao");
        assert!(det.contains("achado do vigia"), "{det}");
    }
}

/// Tarefa 3: falha real (saída `1` 5×) continua contando normalmente até acionar a pausa pelo freio.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_cinco_saidas_1_acionam_pausa_pelo_freio() {
    let amb = subir_a6().await;
    let base = (agora_s() / 300) * 300;
    let scr = criar_script_cron_aprovado(
        &amb,
        "t3-saida-1-freio",
        "echo erro real; exit 1",
        base,
    )
    .await;
    let desp = Roteiro::com(&[]);

    for i in 0..4_i64 {
        assert_eq!(rodar_em(&amb, base + i * 300, desp.clone()).await, 1);
        assert_eq!(estado_item(&amb, &scr.id).await, (1, String::new(), i + 1));
    }
    let t5 = base + 4 * 300;
    assert_eq!(rodar_em(&amb, t5, desp.clone()).await, 1);
    assert_eq!(estado_item(&amb, &scr.id).await, (1, "freio".to_owned(), 5));
    let p5 = amb
        .nucleo
        .c6
        .obter_item(&scr.id)
        .await
        .unwrap()
        .unwrap()
        .proxima_em
        .expect("proxima_em +1 h");
    assert!(p5 >= t5 + 3_600 && p5 <= t5 + 3_605);
    assert_eq!(avisos_do_freio(&amb, &scr.id).await.len(), 1);
    assert_eq!(rodar_em(&amb, p5 - 1, desp.clone()).await, 0);
}
