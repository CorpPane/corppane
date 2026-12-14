//! R3 (P0 da virada, `C6-15.3`): `[avisar] <pergunta>` no fim do turno da conversa aberta por
//! uma rotina de agente vira aviso `atencao` no sino ("Precisa de ti"), com `rota_destino` para a
//! conversa e `criado_em` em segundos, como a tela lê. Ponta a ponta:
//!
//! 1. o executor A6 despacha a rotina pelo despachante real (item `origem = 'rotina'` na fila);
//! 2. a conversa que atende o item fala por último `[avisar] …`;
//! 3. o `turno.fim` do nó entra pelo mesmo despacho do canal (`processar_eventos_lote_no`).
//!
//! Rotina sem a linha não gera aviso; `so_erro` silencia mesmo com a linha; `turno.fim` repetido
//! não cria um segundo aviso (soma `ocorrencias`).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod i2_comum;

use std::sync::Arc;

use i2_comum::{Ambiente, TOK_ADM, bearer, pedir, subir_com};
use nucleo_agenda::c6::avisos::PoliticaAviso;
use nucleo_agenda::c6::execucao::{PoliticaConcorrencia, PoliticaMisfire};
use nucleo_agenda::c6::fontes_e_bastidores::{
    AutoridadeAgenda, DonoMotor, FonteAgenda, QuandoAgenda,
};
use nucleo_agenda::c6::repositorio::{ItemAgendaRegistro, NovoItemAgendaC6};
use serde_json::json;
use servico::banco::{NOS, SESSOES};
use servico::c6_executor::{
    DespachanteAgenteNucleo, EstadoExecutorA6, OpcoesExecutorA6, executar_passo_a6,
};

const NO: &str = "no-r3-adm";

fn agora_s() -> i64 {
    servico::util::agora_unix()
}

async fn subir_a6() -> Ambiente {
    subir_com(|cfg| {
        cfg.cadernos.c6_agenda.agendador_ligado = true;
    })
    .await
}

async fn criar_rotina(amb: &Ambiente, slug: &str, politica: PoliticaAviso) -> ItemAgendaRegistro {
    let t = agora_s();
    amb.nucleo
        .c6
        .criar_ou_atualizar_item(&NovoItemAgendaC6 {
            id: None,
            tipo: FonteAgenda::RotinaAgente,
            pessoa: "adm".to_owned(),
            area_id: Some("trabalho".to_owned()),
            slug: slug.to_owned(),
            nome: format!("Rotina {slug}"),
            descricao: format!("Descrição da rotina {slug}"),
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
            tolerancia_misfire_s: 300,
            concorrencia: PoliticaConcorrencia::PularSeRodando,
            teto_min: Some(5),
            politica_aviso: politica,
            autoridade: AutoridadeAgenda::Rotina,
            de_agente: false,
            arquivo_md_rel: None,
            arquivo_md_sha256: None,
            proxima_em: Some(t - 5),
            agora_s: t,
        })
        .await
        .expect("criar rotina")
}

/// O item que o despachante real pôs na fila para a rotina (o `texto` traz a descrição, com o
/// slug).
async fn item_da_fila(amb: &Ambiente, slug: &str) -> (i64, String) {
    sqlx::query_as(
        "SELECT id, email FROM itens WHERE origem = 'rotina' AND texto LIKE ?1 \
         ORDER BY id DESC LIMIT 1",
    )
    .bind(format!("%{slug}%"))
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .expect("item da fila da rotina")
}

/// Sessão do nó de `adm` e a conversa do Orquestrador que atende o item da fila.
async fn conversa_da_rotina(amb: &Ambiente, item_fila: i64, email: &str, sessao: &str) -> i64 {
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
    let t = servico::nucleo::agora_ms();
    let conversa: i64 = sqlx::query_scalar(
        "INSERT INTO conversas (email, agente, sessao, titulo, area, area_trabalho, estado, \
         orquestrada, cwd, situacao, situacao_em, situacao_de, ultima_atividade, criado_em, \
         atualizado_em, rodando, rodando_desde) \
         VALUES (?, 'claude', ?, 'Rotina · R3', 'trabalho', 'trabalho', 'ativa', 1, ?, \
         'trabalhando', ?, 'app', ?, ?, ?, 1, ?) RETURNING id",
    )
    .bind(email)
    .bind(sessao)
    .bind(&pasta)
    .bind(t)
    .bind(t)
    .bind(t)
    .bind(t)
    // O turno começa logo depois da entrega do item da rotina.
    .bind(t + 1)
    .fetch_one(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE itens SET estado = 'entregue', conversa_id = ?1, entregue_em = ?2 WHERE id = ?3",
    )
    .bind(conversa)
    .bind(t)
    .bind(item_fila)
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    conversa
}

/// A última fala do agente na sessão (o texto final do turno).
async fn fala_final(amb: &Ambiente, sessao: &str, texto: &str, evento_id: i64) {
    let env = json!({"nome": "mensagem.pedaco", "no": NO, "sessao": sessao,
        "dados": {"de": "agente", "texto": texto, "mensagem": format!("m-{evento_id}")}});
    sqlx::query(
        "INSERT INTO eventos_consumo (evento_id, sessao_id, no_id, nome, envelope_json, criado_em) \
         VALUES (?, ?, ?, 'mensagem.pedaco', ?, 0)",
    )
    .bind(evento_id)
    .bind(sessao)
    .bind(NO)
    .bind(env.to_string())
    .execute(amb.srv.banco.pool_eventos())
    .await
    .unwrap();
}

/// O `turno.fim` do nó, pelo mesmo despacho que o canal usa depois de gravar o lote.
async fn turno_fim(amb: &Ambiente, sessao: &str) {
    let ev = json!({"nome": "turno.fim", "no": NO, "sessao": sessao,
        "dados": {"turno": "t-r3", "motivo": "fim"}});
    servico::agentes_contas::processar_eventos_lote_no(&amb.srv, NO, &[ev]).await;
}

type LinhaAviso = (String, String, String, String, i64, i64);

async fn avisos_da_rotina(amb: &Ambiente, item_id: &str) -> Vec<LinhaAviso> {
    sqlx::query_as(
        "SELECT gravidade, titulo, detalhe, rota_destino, criado_em, ocorrencias \
           FROM avisos_central WHERE origem_tipo = 'rotina' AND origem_id = ?1 ORDER BY criado_em",
    )
    .bind(item_id)
    .fetch_all(amb.nucleo.pool_nucleo())
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn avisar_da_rotina_vai_ao_sino_em_precisa_de_ti_e_sem_a_linha_nao() {
    let amb = subir_a6().await;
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

    let com = criar_rotina(&amb, "r3-com-avisar", PoliticaAviso::QuandoPrecisar).await;
    let sem = criar_rotina(&amb, "r3-sem-avisar", PoliticaAviso::QuandoPrecisar).await;
    let so_erro = criar_rotina(&amb, "r3-so-erro", PoliticaAviso::SoErro).await;

    // 1. O executor despacha as três pelo despachante real.
    let opcoes = OpcoesExecutorA6::de_srv(&amb.srv);
    let res = executar_passo_a6(
        Some(Arc::clone(&amb.srv)),
        Arc::clone(&amb.nucleo),
        Arc::new(EstadoExecutorA6::novo(4)),
        &opcoes,
        Arc::new(DespachanteAgenteNucleo),
        agora_s(),
        true,
    )
    .await;
    assert_eq!(res.disparados, 3);
    for it in [&com, &sem, &so_erro] {
        // O despacho não avisa nada sozinho em `quando_precisar`/`so_erro`.
        assert!(
            avisos_da_rotina(&amb, &it.id).await.is_empty(),
            "{}",
            it.slug
        );
    }

    // 2. Cada item da fila ganha a sua conversa e a fala final do agente.
    let pergunta = "Posso pagar o boleto de R$ 120 que venceu ontem?";
    let casos = [
        (
            &com,
            "s-r3-com",
            format!("Conferi as contas.\n\n[avisar] {pergunta}"),
            930_001,
        ),
        (
            &sem,
            "s-r3-sem",
            "Conferi as contas. Nada pendente hoje.".to_owned(),
            930_002,
        ),
        (
            &so_erro,
            "s-r3-soerro",
            format!("Conferi.\n[avisar] {pergunta}"),
            930_003,
        ),
    ];
    for (it, sessao, texto, ev_id) in &casos {
        let (fila, email) = item_da_fila(&amb, &it.slug).await;
        conversa_da_rotina(&amb, fila, &email, sessao).await;
        fala_final(&amb, sessao, texto, *ev_id).await;
        turno_fim(&amb, sessao).await;
    }

    // 3. Com `[avisar]`: um aviso `atencao`, rota para a conversa, `criado_em` em segundos.
    let av = avisos_da_rotina(&amb, &com.id).await;
    assert_eq!(av.len(), 1, "{av:?}");
    let (gravidade, titulo, detalhe, rota, criado_em, ocorrencias) = &av[0];
    assert_eq!(gravidade, "atencao");
    assert_eq!(titulo, "Rotina 'Rotina r3-com-avisar' precisa de ti");
    assert_eq!(detalhe, pergunta);
    assert_eq!(rota, "/conversas/s-r3-com");
    assert!(
        (criado_em - agora_s()).abs() < 120,
        "criado_em em segundos: {criado_em}"
    );
    assert_eq!(*ocorrencias, 1);

    // Sem a linha, e em `so_erro` mesmo com ela: nenhum aviso.
    assert!(avisos_da_rotina(&amb, &sem.id).await.is_empty());
    assert!(avisos_da_rotina(&amb, &so_erro.id).await.is_empty());

    // 4. A tela: o aviso aparece em "Precisa de ti".
    let r = pedir(
        amb.porta,
        "GET",
        "/api/v1/por-ti/avisos?filtro=precisa_de_ti",
        &[bearer(TOK_ADM)],
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.json());
    let itens = r.json()["itens"].as_array().cloned().unwrap_or_default();
    let achado = itens
        .iter()
        .find(|a| a["origem_id"] == com.id.as_str())
        .unwrap_or_else(|| panic!("aviso fora de precisa_de_ti: {itens:?}"));
    assert_eq!(achado["gravidade"], "atencao");
    assert_eq!(achado["rota_destino"], "/conversas/s-r3-com");
    assert!(achado["criado_em"].is_i64(), "{achado}");

    // 5. `turno.fim` repetido: o mesmo aviso, sem um segundo.
    turno_fim(&amb, "s-r3-com").await;
    let av2 = avisos_da_rotina(&amb, &com.id).await;
    assert_eq!(av2.len(), 1, "{av2:?}");

    // 6. Mesma conversa reaproveitada (`conversa: mesma`): a pessoa escreve e a resposta do
    //    agente traz `[avisar]`. O turno é dela, não da execução da rotina: nenhum aviso novo.
    let t_pessoa = servico::nucleo::agora_ms() + 5;
    sqlx::query(
        "UPDATE conversas SET pessoa_em = ?1, rodando = 1, rodando_desde = ?1 WHERE sessao = ?2",
    )
    .bind(t_pessoa)
    .bind("s-r3-com")
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    fala_final(
        &amb,
        "s-r3-com",
        "Respondi tua pergunta.\n[avisar] Quer que eu pague também a conta de luz?",
        930_004,
    )
    .await;
    turno_fim(&amb, "s-r3-com").await;
    let av3 = avisos_da_rotina(&amb, &com.id).await;
    assert_eq!(
        av3.len(),
        1,
        "turno da pessoa não vira aviso de rotina: {av3:?}"
    );

    // O mesmo vale quando a pessoa fala pelo portal sem que o turno conte como dela na sessão
    // (`pessoa_em` antes do início): a última entrega ainda é anterior à fala dela.
    let t2 = servico::nucleo::agora_ms() + 10;
    sqlx::query(
        "UPDATE conversas SET pessoa_em = ?1, rodando = 1, rodando_desde = ?2 WHERE sessao = ?3",
    )
    .bind(t2)
    .bind(t2 + 1)
    .bind("s-r3-com")
    .execute(amb.nucleo.pool_nucleo())
    .await
    .unwrap();
    fala_final(
        &amb,
        "s-r3-com",
        "Feito.\n[avisar] Mais alguma coisa?",
        930_005,
    )
    .await;
    turno_fim(&amb, "s-r3-com").await;
    assert_eq!(avisos_da_rotina(&amb, &com.id).await.len(), 1);
}
